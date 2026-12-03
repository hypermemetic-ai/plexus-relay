import { Codec, Connection, type Channel } from "./plexus-rt.ts";
import { EchoClient } from "./echo.plexus.ts";
import { Terminals } from "./terminals.ts";

// Every field below is inside one MLS private message. Only a complete
// reassembled frame is passed to the Plexus codec.
const prefix = new Uint8Array([0xff, 0x50, 0x58, 1]);
const OPEN = 1, READY = 2, FRAME = 3, ENDED = 4, CLOSE = 5, ACK = 6;
const fragmentLimit = 900 * 1024;
const frameLimit = 32 * 1024 * 1024;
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

type Packet = { bytes?: Uint8Array; offset: bigint };
type Logs = {
  read(signal: AbortSignal): AsyncIterable<Packet>;
  post(bytes: Uint8Array): Promise<bigint>;
  connected(): Promise<boolean>;
};

export async function openLocal(
  logs: Logs, identity: Uint8Array, key: Uint8Array, signal: AbortSignal,
) {
  const codec = await Codec.load();
  signal.throwIfAborted();
  const abort = new AbortController();
  const nonce = crypto.getRandomValues(new Uint8Array(16));
  let session: Uint8Array | undefined;
  let receive!: (frame: Uint8Array) => void;
  let closed!: (reason: string) => void;
  let acknowledge: ((offset: bigint) => void) | undefined;
  let writes = Promise.resolve();
  let pieces: Uint8Array[] = [], size = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let monitor: ReturnType<typeof setTimeout> | undefined;

  function end(reason: string) {
    if (abort.signal.aborted) return;
    abort.abort();
    signal.removeEventListener("abort", stop);
    clearTimeout(timer);
    clearTimeout(monitor);
    // Release an in-flight writer even when its confirmation can never arrive.
    acknowledge?.(-1n);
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

  const channel: Channel = {
    receive(on) { receive = on; },
    closed(on) { closed = on; },
    protocolError: end,
    send(frame) {
      // All calls share this window. A receipt names the committed log offset,
      // so an append response alone can never release another fragment.
      writes = writes.then(async () => {
        if (!session || abort.signal.aborted) return;
        if (!frame.length || frame.length > frameLimit) throw new Error("Plexus frame size out of bounds");
        for (let start = 0; start < frame.length; start += fragmentLimit) {
          if (abort.signal.aborted) return;
          const part = frame.subarray(start, start + fragmentLimit);
          const final = start + part.length === frame.length;
          const receipt = new Promise<bigint>(resolve => { acknowledge = resolve; });
          timer = setTimeout(() => end("inbox receipt timed out"), timeout);
          const offset = await logs.post(packet(FRAME, session, Uint8Array.of(Number(final)), part));
          const kept = await receipt;
          clearTimeout(timer);
          acknowledge = undefined;
          if (abort.signal.aborted) return;
          if (offset !== kept) throw new Error("incorrect inbox receipt");
        }
      }).catch(failed);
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
        continue;
      }
      if (!session || !session.every((b, i) => b === id[i])) continue;
      if (op === ENDED && bytes.length === 21) return end("local relay ended the channel");
      if (op === ACK && bytes.length === 29) {
        acknowledge?.(new DataView(bytes.buffer, bytes.byteOffset).getBigUint64(21));
        continue;
      }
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
      const ack = new Uint8Array(8);
      new DataView(ack.buffer).setBigUint64(0, offset);
      await logs.post(packet(ACK, session, ack));
    }
    end("outbox watch ended");
  }

  timer = setTimeout(() => end("channel handshake timed out"), timeout);
  const reader = read().catch(failed);
  try {
    void logs.post(packet(OPEN, nonce, key, identity)).catch(failed);
    await connection.ready;
    clearTimeout(timer);
    monitor = setTimeout(checkConnection, 2000);
    return {
      echo: new EchoClient(connection),
      terminals: () => new Terminals(connection).bind(),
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
