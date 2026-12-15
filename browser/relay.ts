import init, { Client } from "./pkg/plexus_mls_browser.js";
import { mountNative } from "./host.js";
import { Connection, PlexusFailure } from "./plexus-rt.ts";
import { SimpleRelayClient } from "./simple-relay.plexus.ts";
import type { Entry, ReadError } from "./outbox.plexus.ts";
import {
  PairingOutdated, askRecord, assertJoin, decode, encode, formatCard, invitation, isPrivateMessage, isReload,
  isWelcome, joinRecord, joinStatement, openChallenge, type PromptRegistration, pairingRequest, parseCard, NotTheMachine,
} from "./pairing.ts";
import { isChannelPacket, openLocal } from "./channel.ts";
import { DeviceStore, type StoredMessage } from "./storage.ts";

export { Codec, Connection, socketChannel } from "./plexus-rt.ts";
export { NotTheMachine, PairingOutdated, formatCard, parseCard } from "./pairing.ts";

const utf8 = new TextEncoder();

export class RelayGap extends Error {
  constructor(readonly after: bigint, readonly first: bigint) {
    super(`Outbox offsets ${after + 1n} through ${first - 1n} expired`);
  }
}

function record(user: string, destination: string, saved: StoredMessage) {
  const sealed = decode(saved.sealed);
  // Group IDs issued by relay pair are 32 bytes. This is the MLS 1.0 TLS
  // PrivateMessage header, visible to the service without opening the payload.
  if (sealed.length < 46 || sealed[0] !== 0 || sealed[1] !== 1 ||
      sealed[2] !== 0 || sealed[3] !== 2 || sealed[4] !== 32) throw new Error("Invalid MLS private message");
  return {
    user, destination, direction: saved.direction, offset: BigInt(saved.offset),
    at: saved.at === null ? null : BigInt(saved.at), sealed, text: saved.text,
    size: sealed.length, group: sealed.slice(5, 37), epoch: new DataView(sealed.buffer).getBigUint64(37),
    contentType: sealed[45],
  };
}

async function* watch(entries: AsyncIterable<Entry>, signal?: AbortSignal) {
  signal?.throwIfAborted();
  const source = entries[Symbol.asyncIterator]();
  const stop = () => { void source.return?.(); };
  signal?.addEventListener("abort", stop, { once: true });
  try {
    for (;;) {
      const item = await source.next();
      signal?.throwIfAborted();
      if (item.done) return;
      yield item.value;
    }
  } finally {
    signal?.removeEventListener("abort", stop);
    await source.return?.();
  }
}

// Whether this endpoint is still in its group: a throwaway copy seals, as an
// evicted member's cannot (OpenMLS refuses to use a group it was removed from).
function stillMember(client: Client) {
  const snapshot = client.snapshot();
  let copy: Client | undefined;
  try {
    copy = Client.restore(snapshot);
    copy.seal_bytes(new Uint8Array(0));
    return true;
  } catch { return false; }
  finally { copy?.free(); snapshot.fill(0); }
}

function same(a: Uint8Array, b: Uint8Array) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

function head(client: Client) {
  const message = client.next_outgoing();
  if (!message) return;
  try { return message.bytes; }
  finally { message.free(); }
}

// The embedding page supplies its already authenticated connection. The only
// test sign-in lives in the service fixture. Mounting renders no elements.
export async function openDevice(connection: Connection, user: string, destination: string) {
  await init();
  const key = (s: string) => s.replace(/[%\[\],=]/g, c => "%" + c.charCodeAt(0).toString(16).toUpperCase());
  const child = `simple_relay.outbox[user=${key(user)},destination=${key(destination)}]`;
  const uses = ["simple_relay.accept", "simple_relay.send", "simple_relay.find", child + ".read", child + ".tail", child + ".watch"];
  let relay!: SimpleRelayClient;
  const mounted = mountNative<SimpleRelayClient>({
    mount(_target, { bus }) {
      relay = bus.services.relay;
      return { destroy() {} };
    },
  }, null, {
    connection, entry: { uses }, allow: uses,
    // This version of plexus-gen types its stub constructor as a full
    // Connection. Its generated methods use the scoped call/stream pair.
    services: { relay: conn => new SimpleRelayClient(conn as Connection, "simple_relay") },
  });
  const outbox = relay.outbox({ user, destination });
  const store = new DeviceStore(user, destination);
  // Only an authenticated commit applied to the durable ratchet can signal
  // removal. Socket errors and forged outbox rows are not membership changes.
  const removed = new AbortController();

  async function joinWelcome(entry: Entry) {
    await store.run((endpoint, s) => {
      if (!s.group || !s.mlsKey || !s.request) throw new Error("No pending pairing");
      endpoint().join_destination(decode(s.group), utf8.encode("relay"), decode(s.mlsKey), entry.sealed);
      s.joined = true;
      s.cursor = entry.offset.toString();
      delete s.request;
      delete s.requestId;
      delete s.expires;
      delete s.fingerprint;
      return { result: undefined, save: true };
    });
  }

  // What the machine answers an earlier version's request with: that
  // request is dropped, and the page has to pair again.
  async function outdated(entry: Entry, request: Uint8Array) {
    if (!await isReload(entry.sealed, request)) return false;
    await store.run((_client, s) => {
      delete s.request;
      delete s.requestId;
      delete s.expires;
      delete s.fingerprint;
      s.cursor = entry.offset.toString();
      return { result: undefined, save: true };
    });
    throw new PairingOutdated();
  }

  async function resumePair(signal?: AbortSignal, shown?: (fingerprint: string) => void) {
    const state = await store.run((_client, s) => ({ result: {
      request: s.request, cursor: BigInt(s.cursor), expires: s.expires, fingerprint: s.fingerprint,
    } }));
    if (!state.request || !state.expires) throw new Error("No pending pairing");
    if (state.fingerprint) shown?.(state.fingerprint);
    const request = decode(state.request);
    if (state.expires * 1000 <= Date.now()) {
      // The machine may have consumed the secret and posted its Welcome
      // before this tab crashed. Only read what the service already kept.
      const page = await outbox.read(state.cursor, 1);
      if (!page.items.length) throw new Error("Pairing secret expired");
      await outdated(page.items[0], request);
      await joinWelcome(page.items[0]);
      return;
    }
    // A lost acceptance reply can only resend these exact saved bytes.
    await relay.send(destination, request);
    const timeout = AbortSignal.timeout(Math.max(1, Math.min(2147483647, state.expires * 1000 - Date.now())));
    const until = signal ? AbortSignal.any([timeout, signal]) : timeout;
    for await (const entry of watch(outbox.watch(state.cursor), until)) {
      // Another device's join, or the reload record for another page's request.
      if (!isWelcome(entry.sealed) && !(await outdated(entry, request))) continue;
      await joinWelcome(entry);
      return;
    }
    throw new Error("Outbox closed before Welcome");
  }

  // The first pairing. `shown` is given the fingerprint a machine started
  // `--confirm` shows: the person compares the two before the keystroke.
  // A reservation can pin a destination. Verify its pin
  // before saving the invitation or opening a WebAuthn prompt. Interactive
  // pairing keeps its local confirmation callback.
  async function pair(input: string, signal?: AbortSignal, confirmation?: string | ((fingerprint: string) => void), localName?: string, prompt?: PromptRegistration) {
    const token = await invitation(input, destination);
    const shown = typeof confirmation === "function" ? confirmation : undefined;
    const reserved = typeof confirmation === "string";
    if (reserved && token.key !== confirmation) throw new Error("Host pin mismatch");
    const requestId = encode(new Uint8Array(await crypto.subtle.digest("SHA-256", decode(token.secret))));
    await store.lock("pair", async () => {
      const status = await store.run((_client, s) => {
        if (s.joined) throw new Error("Device already paired");
        if (s.admissionKey && (s.admissionKey !== token.key || s.group !== token.group || s.mlsKey !== token.mlsKey)) {
          throw new Error("Pairing destination changed");
        }
        const previous = !!s.admissionKey;
        s.group = token.group;
        s.mlsKey = token.mlsKey;
        s.admissionKey = token.key;
        return { result: { previous, admitted: s.admitted, pending: !!s.request && s.requestId === requestId }, save: true };
      });
      if (!status.admitted && !reserved) {
        try {
          const accepted = await relay.accept(destination, token.key);
          if (accepted.user !== user || accepted.destination !== destination) throw new Error("Unexpected admission");
        } catch (err) {
          // A lost accept response leaves a reservation. The pinned Welcome
          // still authenticates the machine in that reservation on retry.
          if (!status.previous || !(err instanceof PlexusFailure) || err.code !== "name-taken") throw err;
        }
        await store.run((_client, s) => { s.admitted = true; return { result: undefined, save: true }; });
      }
      if (!status.pending) {
        const device = await store.run((endpoint, s) => ({
          result: { identity: decode(s.identity), key: endpoint().key(), package: endpoint().key_package() }, save: true,
        }));
        const { packet, fingerprint } = await pairingRequest(token, device.identity, device.key, device.package, localName, undefined, signal, prompt);
        await store.run((_client, s) => {
          s.request = encode(packet);
          s.requestId = requestId;
          s.expires = token.expires;
          s.fingerprint = fingerprint;
          return { result: undefined, save: true };
        });
      }
      await resumePair(signal, shown);
    });
  }

  // A further device (PASSKEY-4): given the machine's card, not through the
  // relay, it asks for a challenge, refuses one the card's key did not
  // sign, registers a fresh passkey (legacy cards use an assertion), and
  // joins on a Welcome from the card's key alone.
  async function joinMachine(text: string, signal?: AbortSignal, approval?: {name:string; secret:string; hardware?:boolean}, prompt?: PromptRegistration) {
    const card = parseCard(text);
    if (card.name !== destination) throw new Error("This card is for another destination");
    await store.lock("pair", async () => {
      async function acceptWelcome(entry: Entry) {
        if (!isWelcome(entry.sealed)) return false;
        return store.run((endpoint, s) => {
          try {
            endpoint().join_destination(decode(card.group), utf8.encode("relay"), decode(card.mlsKey), entry.sealed);
          } catch (err) {
            // Another device's Welcome is passed over; one for this device's
            // key package from any key but the card's is refused.
            if (/pinned credential or signature key/.test(String(err))) {
              throw new NotTheMachine("A Welcome not signed by the machine on the card was refused");
            }
            return { result: false };
          }
          s.joined = true;
          s.cursor = entry.offset.toString();
          delete s.joinFrom;
          delete s.joinSubmitted;
          return { result: true, save: true };
        });
      }

      const pending = await store.run((_, s) => {
        if (s.joined) throw new Error("Device already paired");
        if (s.admissionKey && (s.admissionKey !== card.key || s.group !== card.group || s.mlsKey !== card.mlsKey)) {
          throw new Error("Pairing destination changed");
        }
        return {result: {from: s.joinFrom, submitted: s.joinSubmitted}};
      });
      const latest = await outbox.tail();
      // A replacement host code supersedes the old approval. First collect
      // any Welcome committed for that attempt, including older browsers
      // which did not distinguish cancellation from submission.
      if (approval && pending.from !== undefined && pending.submitted !== false) {
        let cursor = BigInt(pending.from);
        while (cursor < latest) {
          signal?.throwIfAborted();
          let page;
          try { page = await outbox.read(cursor, 8); }
          catch (e) {
            if (!(e instanceof PlexusFailure) || e.code !== "gap") throw e;
            const gap: ReadError = e.payload;
            if (gap.tag !== "gap" || gap.val.first <= cursor + 1n) throw e;
            cursor = gap.val.first - 1n;
            continue;
          }
          if (!page.items.length) break;
          for (const entry of page.items) {
            if (await acceptWelcome(entry)) return;
            cursor = entry.offset;
          }
        }
      }
      signal?.throwIfAborted();
      const device = await store.run((endpoint, s) => {
        if (s.joined) throw new Error("Device already paired");
        // An identical ask would only return its original receipt, even
        // after the host challenge expired. Renew unjoined keys only.
        if (approval && s.joinFrom !== undefined) {
          s.snapshot = "";
          s.identity = encode(crypto.getRandomValues(new Uint8Array(32)));
        }
        if (approval || s.joinFrom === undefined) s.joinFrom = latest.toString();
        if (approval) s.joinSubmitted = false;
        s.admissionKey = card.key;
        s.group = card.group;
        s.mlsKey = card.mlsKey;
        s.admitted = true;
        return { result: {
          identity: decode(s.identity), key: new Uint8Array(endpoint().key()),
          package: new Uint8Array(endpoint().key_package()), from: BigInt(s.joinFrom),
        }, save: true };
      });
      signal?.throwIfAborted();
      await relay.send(destination, askRecord(device.key, device.identity));
      const timeout = AbortSignal.timeout(300000);
      const until = signal ? AbortSignal.any([timeout, signal]) : timeout;
      let answered = false;
      for await (const entry of watch(outbox.watch(device.from), until)) {
        const challenged = await openChallenge(entry.sealed, card, device.key);
        // Recovery replays from the original cursor to collect a lost Welcome.
        // Never prompt for a registration on an already expired challenge.
        if (challenged && !answered && challenged.expires * 1000 > Date.now()) {
          const statement = joinStatement(challenged.nonce, device.key, card);
          if (approval) {
            const fingerprint = encode(new Uint8Array(await crypto.subtle.digest("SHA-256", decode(card.mlsKey))));
            const {packet} = await pairingRequest({
              ...card, fingerprint, expires: challenged.expires, origin: location.origin,
              secret: approval.secret, hardware: approval.hardware,
            }, device.identity, device.key, device.package, approval.name, {nonce: challenged.nonce, statement}, until, prompt);
            await store.run((_, s) => {
              s.joinSubmitted = true;
              return { result: undefined, save: true };
            });
            await relay.send(destination, packet);
          } else {
            const proof = await assertJoin(challenged, statement);
            await relay.send(destination, joinRecord(challenged.nonce, device.package, proof.credentialId,
              proof.authenticatorData, proof.clientDataJSON, proof.signature));
          }
          answered = true;
          continue;
        }
        if (await acceptWelcome(entry)) return;
      }
      throw new Error("Outbox closed before Welcome");
    });
  }

  // This paired device's card, for the next device: from its own pins.
  async function card() {
    const pins = await store.run((_client, s) => {
      if (!s.joined || !s.admissionKey || !s.mlsKey || !s.group) throw new Error("Device has not joined");
      return { result: { key: s.admissionKey, mlsKey: s.mlsKey, group: s.group } };
    });
    return formatCard({ ...pins, name: destination });
  }

  async function deliverPending() {
    const pending = await store.run((endpoint, s) => ({ result: s.pendingText === undefined ? undefined : head(endpoint()) }));
    if (!pending) return;
    const offset = await relay.send(destination, pending);
    const message = await store.run((endpoint, s) => {
      if (s.pendingText === undefined) throw new Error("Pending message text is missing");
      endpoint().acknowledge(pending);
      const message: StoredMessage = { direction: "inbox", at: null, offset: offset.toString(), sealed: encode(pending), text: s.pendingText };
      delete s.pendingText;
      return { result: message, save: true, message };
    });
    return record(user, destination, message);
  }

  const flush = () => store.lock("send", deliverPending);
  async function send(text: string) {
    if (typeof text !== "string") throw new TypeError("Expected message text");
    return store.lock("send", async () => {
      await deliverPending();
      await store.run((endpoint, s) => {
        if (!s.joined) throw new Error("Device has not joined");
        const sealed = endpoint().seal_bytes(utf8.encode(text));
        if (sealed.length > 1024 * 1024) throw new Error("Message exceeds the relay limit");
        s.pendingText = text;
        return { result: undefined, save: true };
      });
      return (await deliverPending())!;
    });
  }

  async function gap(first: bigint) {
    const after = await store.run((_client, s) => {
      const after = BigInt(s.cursor);
      if (first > after + 1n) s.cursor = (first - 1n).toString();
      return { result: after, save: first > after + 1n };
    });
    if (first > after + 1n) throw new RelayGap(after, first);
  }

  type Opened = { bytes?: Uint8Array; offset: bigint } | { message: StoredMessage } | { removed: true };

  async function* messages(signal?: AbortSignal, channel = false) {
    let cursor = await store.run((_client, s) => {
      if (!s.joined) throw new Error("Device has not joined");
      return { result: BigInt(s.cursor) };
    });
    try {
      for await (const entry of watch(outbox.watch(cursor), signal)) {
        // This reader owns the cursor. Only a discontinuity needs a separate
        // transaction to persist and report the missing range.
        if (entry.offset > cursor + 1n) await gap(entry.offset);
        const opened = await store.run<Opened | undefined>((endpoint, s) => {
          if (entry.offset <= BigInt(s.cursor)) return { result: undefined };
          // A Welcome, a challenge or another record of a device's joining:
          // not this device's to open.
          if (!isPrivateMessage(entry.sealed)) {
            s.cursor = entry.offset.toString();
            return { result: undefined, save: true };
          }
          const client = endpoint();
          // PASSKEY-6: the outbox is the machine's alone. An entry that does
          // not open as a message the machine's leaf sealed (the card's MLS
          // key) is dropped and counted: one another member sealed (another
          // device's inbox entry, copied here by the relay), and one that
          // opens as nothing (this device's own, a replay, a forgery). The
          // log position is consumed, so no row can hold the reader; on the
          // channel a session it falls in ends, as an unauthenticated one did.
          const drop = (): { result: Opened | undefined; save: true } => {
            s.cursor = entry.offset.toString();
            s.dropped = (s.dropped ?? 0) + 1;
            return { result: channel ? { offset: entry.offset } : undefined, save: true };
          };
          let opened: Uint8Array;
          try {
            const sealed = client.open_from_at(entry.sealed, entry.offset);
            const sender = sealed.sender;
            try {
              opened = sealed.plaintext;
              if (!s.mlsKey || !same(sender.signature_key, decode(s.mlsKey))) {
                opened.fill(0);
                return drop();
              }
            } finally { sender.free(); sealed.free(); }
          }
          catch {
            // A commit adds a further device or removes one. The endpoint
            // takes it only from the machine's leaf (the pin the Welcome was
            // joined with); then a copy is asked whether this device can
            // still seal: a removed one cannot.
            try {
              client.apply_commit_at(entry.sealed, entry.offset);
              s.cursor = entry.offset.toString();
              if (stillMember(client)) return { result: undefined, save: true };
              s.joined = false;
              delete s.pendingText;
              return { result: { removed: true }, save: true };
            } catch { /* A forged or replayed commit cannot change membership. */ }
            // A rejected MLS open leaves the ratchet intact.
            return drop();
          }
          s.cursor = entry.offset.toString();
          if (isChannelPacket(opened)) {
            return { result: { bytes: opened, offset: entry.offset }, save: true };
          }
          let text;
          try { text = new TextDecoder("utf-8", { fatal: true }).decode(opened); }
          catch (err) {
            if (!channel) throw err;
            return { result: undefined, save: true };
          } finally { opened.fill(0); }
          const message: StoredMessage = { direction: "outbox", offset: entry.offset.toString(), at: entry.at.toString(),
            sealed: encode(entry.sealed), text };
          return { result: { message }, message, save: true };
        });
        if (entry.offset > cursor) cursor = entry.offset;
        if (opened && "removed" in opened) {
          removed.abort();
          throw new Error("This device was removed by the machine");
        }
        if (opened) yield opened;
      }
    } catch (err) {
      if (err instanceof PlexusFailure && err.code === "gap") {
        const payload: ReadError = err.payload;
        if (payload.tag === "gap") await gap(payload.val.first);
      }
      throw err;
    }
  }

  async function* follow(signal?: AbortSignal) {
    const release = await store.reader();
    try {
      for await (const row of messages(signal)) {
        if ("message" in row) yield record(user, destination, row.message);
      }
    } finally { release(); }
  }

  // An uncertain RPC ends its channel. Persist the advanced sender ratchet
  // before posting, without leaving an RPC frame for a later page to resend.
  function post(bytes: Uint8Array) {
    return store.lock("send", async () => {
      const seal = () => store.run((endpoint, state) => {
        if (!state.joined) throw new Error("Device has not joined");
        if (state.pendingText !== undefined) return { result: undefined };
        const client = endpoint();
        const sealed = client.seal_bytes(bytes);
        client.acknowledge(sealed);
        return { result: sealed, save: true };
      });
      let sealed = await seal();
      if (!sealed) {
        await deliverPending();
        sealed = await seal();
        if (!sealed) throw new Error("Pending text send did not complete");
      }
      return relay.send(destination, sealed);
    });
  }

  const lifetime = new AbortController();
  async function connect(signal?: AbortSignal) {
    const until = signal ? AbortSignal.any([signal, lifetime.signal]) : lifetime.signal;
    const release = await store.reader();
    try {
      const { identity, key, machine } = await store.run((endpoint, state) => {
        if (!state.joined || !state.admissionKey) throw new Error("Device has not joined");
        return { result: { identity: decode(state.identity), key: endpoint().key(), machine:state.admissionKey } };
      });
      return await openLocal({
        post,
        async *read(signal) {
          try {
            for await (const row of messages(signal, true)) {
              if ("offset" in row) yield row;
            }
          } finally { release(); }
        },
        async connected() {
          const page = await relay.find(user, destination, undefined, 1);
          return page.items[0]?.connected === true;
        },
      }, identity, key, until, machine);
    } catch (err) {
      release();
      throw err;
    }
  }

  // How many outbox messages opened as another member's, not the machine's,
  // and were dropped (PASSKEY-6). Kept with the device's state.
  const dropped = () => store.run((_client, s) => ({ result: s.dropped ?? 0 }));

  return {
    pair, send, flush, follow, connect, card, dropped, join: joinMachine,
    removed: removed.signal,
    principal: () => store.run((endpoint, state) => ({
      result: state.joined ? "key:" + Array.from(endpoint().key(), b => b.toString(16).padStart(2,"0")).join("") : undefined,
    })),
    pending: () => store.run((_endpoint, state) => ({ result: !!state.request })),
    joined: () => store.run((_endpoint, state) => ({ result: state.joined === true })),
    resumePair: (signal?: AbortSignal, shown?: (fingerprint: string) => void) =>
      store.lock("pair", () => resumePair(signal, shown)),
    drafts: () => store.drafts(),
    history: async () => (await store.history()).map(message => record(user, destination, message)),
    destroy: () => { lifetime.abort(); mounted.destroy(); },
  };
}
