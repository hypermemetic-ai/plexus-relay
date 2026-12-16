import { Codec, Connection, type Channel } from "./plexus-rt.ts";
import { EchoClient } from "./echo.plexus.ts";
import { PrivateLink } from "./paired.ts";
import { bindProvisioning, bindTerminals } from "./terminals.ts";

// Every field below is inside one MLS private message. Only a complete
// reassembled frame is passed to the Plexus codec.
const prefix = new Uint8Array([0xff, 0x50, 0x58, 1]);
const OPEN = 1, READY = 2, FRAME = 3, ENDED = 4, CLOSE = 5, ACK = 6, BATCH = 7, WINDOW = 8;
const fragmentLimit = 900 * 1024;
const frameLimit = 32 * 1024 * 1024;
const windowBytes = 4 * 1024 * 1024, windowEntries = 16;
const header = prefix.length + 1 + 16;
const timeout = 15000;

export function isChannelPacket(bytes: Uint8Array) {
  return prefix.every((byte, i) => bytes[i] === byte);
}

function join(parts: Uint8Array[]): Uint8Array {
  const bytes = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) { bytes.set(part, at); at += part.length; }
  return bytes;
}

function packet(op: number, ...parts: Uint8Array[]) {
  return join([prefix, Uint8Array.of(op), ...parts]);
}

// An op 3 fragment may continue a frame. An op 7 batch always starts and
// ends on a frame boundary. Lengths count bytes and are network byte order.
function unpack(body: Uint8Array): Uint8Array[] {
  const frames = [], view = new DataView(body.buffer, body.byteOffset, body.length);
  for (let at = 0; at < body.length;) {
    if (at + 4 > body.length) throw new Error("truncated channel batch");
    const length = view.getUint32(at);
    at += 4;
    if (!length || length > body.length - at) throw new Error("invalid batched frame size");
    frames.push(body.subarray(at, at + length));
    at += length;
  }
  if (frames.length < 2) throw new Error("invalid channel batch");
  return frames;
}

class Outgoing {
  private frames: Uint8Array[] = [];
  private start = 0;

  push(frame: Uint8Array) {
    if (!frame.length || frame.length > frameLimit) throw new Error("Plexus frame size out of bounds");
    this.frames.push(frame);
  }

  clear() {
    this.frames.length = 0;
    this.start = 0;
  }

  take(session: Uint8Array, room: number, batch: boolean) {
    const first = this.frames[0];
    if (!first || room <= header + 1) return;
    if (batch && !this.start) {
      const cap = Math.min(fragmentLimit, room - header);
      let size = 0, count = 0;
      for (const frame of this.frames) {
        if (size + 4 + frame.length > cap) break;
        size += 4 + frame.length;
        count++;
      }
      if (count >= 2) {
        const body = new Uint8Array(size), view = new DataView(body.buffer);
        let at = 0;
        for (const frame of this.frames.splice(0, count)) {
          view.setUint32(at, frame.length);
          body.set(frame, at + 4);
          at += 4 + frame.length;
        }
        return packet(BATCH, session, body);
      }
    }
    const part = first.subarray(this.start, this.start + Math.min(fragmentLimit, room - header - 1));
    this.start += part.length;
    const final = this.start === first.length;
    if (final) { this.frames.shift(); this.start = 0; }
    return packet(FRAME, session, Uint8Array.of(Number(final)), part);
  }
}

type InFlight = {
  size: number;
  timer: ReturnType<typeof setTimeout>;
  offset?: bigint;
  receipt?: bigint;
};
type Packet = { bytes?: Uint8Array; offset: bigint };
type Logs = {
  read(signal: AbortSignal): AsyncIterable<Packet>;
  post(bytes: Uint8Array): Promise<bigint>;
  connected(): Promise<boolean>;
};

export async function openLocal(
  logs: Logs, identity: Uint8Array, key: Uint8Array, signal: AbortSignal, machine: string,
) {
  const codec = await Codec.load();
  signal.throwIfAborted();
  const abort = new AbortController();
  const inner = new PrivateLink(machine, key);
  const nonce = crypto.getRandomValues(new Uint8Array(16));
  let session: Uint8Array | undefined;
  let receive!: (frame: Uint8Array) => void;
  let closed!: (reason: string) => void;
  const outgoing = new Outgoing();
  const flight: InFlight[] = [];
  let used = 0, writing = false, windowed = false;
  let pieces: Uint8Array[] = [], size = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let monitor: ReturnType<typeof setTimeout> | undefined;

  function end(reason: string) {
    if (abort.signal.aborted) return;
    abort.abort();
    signal.removeEventListener("abort", stop);
    clearTimeout(timer);
    clearTimeout(monitor);
    for (const entry of flight) clearTimeout(entry.timer);
    flight.length = 0;
    outgoing.clear();
    inner.free();
    pieces = [];
    closed("Local call outcome unknown (" + reason + ")");
  }

  let closing: Promise<void> | undefined;
  function stop() {
    if (abort.signal.aborted) return;
    end("page closed the channel");
    if (session) {
      closing = logs.post(packet(CLOSE, session)).then(() => {});
      // AbortSignal listeners have no awaiting caller. close() still reports a
      // failed final append when the caller explicitly waits for completion.
      closing.catch(() => {});
    }
  }
  const failed = (error: unknown) => end(error instanceof Error ? error.message : String(error));
  async function checkConnection() {
    try {
      if (abort.signal.aborted) return;
      if (!await logs.connected()) return end("local relay disconnected");
      if (!abort.signal.aborted) monitor = setTimeout(checkConnection, 2000);
    } catch (err) { failed(err); }
  }

  function release() {
    const entry = flight[0];
    if (!entry || entry.offset === undefined || entry.receipt === undefined) return;
    if (entry.offset !== entry.receipt) throw new Error("incorrect inbox receipt");
    clearTimeout(entry.timer);
    used -= entry.size;
    flight.shift();
  }

  // Append in frame order. Only the confirmed consumption of a specific
  // offset releases its slot, even if the receipt beats the append answer.
  async function pump() {
    if (writing || !session || abort.signal.aborted) return;
    writing = true;
    try {
      // Let synchronous calls share the first sealed append. Take the writer
      // first so only one pump drains this turn, even if an ACK also arrives.
      if (windowed) await Promise.resolve();
      while (!abort.signal.aborted && flight.length < (windowed ? windowEntries : 1)) {
        const bytes = outgoing.take(session, windowBytes - used, windowed);
        if (!bytes) break;
        const entry: InFlight = { size: bytes.length,
          timer: setTimeout(() => end("inbox receipt timed out"), timeout) };
        used += entry.size;
        flight.push(entry);
        entry.offset = await logs.post(bytes);
        release();
      }
    } catch (err) { failed(err); }
    finally { writing = false; }
  }

  const channel: Channel = {
    // Sample the first four items at the reader's pace. For a sustained
    // stream scale the credit window to the largest observed item.
    streamWindow(method, taken, largest) {
      // PTY output chunks are bounded at the source. Start prefetching as
      // soon as its first screen or replay record has been consumed.
      if (!windowed || (method !== "dispatch.watch" && taken < 4)) return 1;
      return Math.max(1, Math.min(256, Math.floor(fragmentLimit / largest)));
    },
    receive(on) { receive = frame => inner.receive(frame, on); },
    closed(on) { closed = on; },
    protocolError: end,
    send(frame) {
      if (abort.signal.aborted) return;
      try { inner.send(frame, part => outgoing.push(part)); void pump(); }
      catch (err) { failed(err); }
    },
  };
  const connection = new Connection(channel, codec, EchoClient.interface);
  signal.addEventListener("abort", stop, { once: true });

  async function read() {
    for await (const { bytes, offset } of logs.read(abort.signal)) {
      if (abort.signal.aborted) break;
      if (!bytes) {
        if (session) return end("outbox entry failed MLS authentication");
        continue;
      }
      const op = bytes[4], id = bytes.subarray(5, 21);
      if (op === READY && bytes.length === 37 && !session && nonce.every((b, i) => b === id[i])) {
        session = bytes.slice(21);
        outgoing.push(inner.request());
        void pump();
        // Older machines ignore this offer and keep sending single fragments.
        void logs.post(packet(WINDOW, session)).catch(failed);
        continue;
      }
      if (!session || !session.every((b, i) => b === id[i])) continue;
      if (op === WINDOW && bytes.length === header) {
        windowed = true;
        void pump();
        continue;
      }
      if (op === ENDED && bytes.length === 21) return end("local relay ended the channel");
      if (op === ACK && bytes.length === 29) {
        const entry = flight[0];
        if (!entry || entry.receipt !== undefined) throw new Error("unexpected inbox receipt");
        entry.receipt = new DataView(bytes.buffer, bytes.byteOffset).getBigUint64(header);
        release();
        void pump();
        continue;
      }
      if (op === BATCH && windowed && !size && bytes.length <= header + fragmentLimit) {
        for (const frame of unpack(bytes.subarray(header))) receive(frame);
      } else {
        if (op !== FRAME || bytes.length < 23 || bytes.length > 22 + fragmentLimit || bytes[21] > 1) {
          throw new Error("invalid channel fragment");
        }
        const part = bytes.subarray(22);
        size += part.length;
        if (size > frameLimit) throw new Error("Plexus frame size out of bounds");
        pieces.push(part);
        if (bytes[21]) {
          const frame = pieces.length === 1 ? part : join(pieces);
          pieces = [];
          size = 0;
          receive(frame);
        }
      }
      const ack = new Uint8Array(8);
      new DataView(ack.buffer).setBigUint64(0, offset);
      // Opening the row already committed the cursor and MLS state. The
      // ordered send lock posts receipts while the watch opens the next row.
      void logs.post(packet(ACK, session, ack)).catch(failed);
    }
    end("outbox watch ended");
  }

  timer = setTimeout(() => end("channel handshake timed out"), timeout);
  const reader = read().catch(failed);
  try {
    void logs.post(packet(OPEN, nonce, key, identity)).catch(failed);
    await connection.ready;
    const access = await connection.call("computer.access", {});
    clearTimeout(timer);
    monitor = setTimeout(checkConnection, 2000);
    return {
      trace: access && typeof access === "object" && "trace" in access && typeof access.trace === "string" ? access.trace : undefined,
      canWrite: !!access && typeof access === "object" && "canWrite" in access && access.canWrite === true,
      choices: access && typeof access === "object" && "choices" in access ? access.choices : undefined,
      echo: new EchoClient(connection),
      signaling: connection,
      // Fresh rights are required before opening protected history and
      // when an already-open view regains focus or handles a request.
      readAccess: () => connection.call("computer.access", {}),
      signal: abort.signal,
      async routes(): Promise<RTCConfiguration> {
        const { TurnClient } = await import("./turn.plexus.ts");
        const client = new TurnClient(connection);
        try { await client.bind(); }
        catch (error) {
          // Pre-TURN hosts don't have this mount. Never downgrade a denial,
          // an interface mismatch or a failure after the mount was found.
          if ((error as {code?:string}).code === "not-found") return {};
          throw error;
        }
        const routes = await client.issue();
        return { iceServers: routes.servers, iceTransportPolicy: routes.relayOnly ? "relay" : "all" };
      },
      async transfers() {
        const { TransferClient } = await import("./transfer.plexus.ts");
        return new TransferClient(connection).bind();
      },
      async desktop() {
        const { DesktopClient } = await import("./desktop.plexus.ts");
        return new DesktopClient(connection).bind();
      },
      canReadHistory: !!access && typeof access === "object" && "canReadHistory" in access && access.canReadHistory === true,
      canProvision: !!access && typeof access === "object" && "canProvision" in access && access.canProvision === true,
      provisioning: () => bindProvisioning(connection, access),
      terminals: () => bindTerminals(connection, access),
      async close() {
        stop();
        await Promise.all([closing, reader]);
      },
    };
  } catch (error) {
    failed(error);
    await reader;
    throw error;
  }
}
