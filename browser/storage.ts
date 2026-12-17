import { Client } from "./pkg/plexus_mls_browser.js";
import { encode, decode } from "./pairing.ts";

const utf8 = new TextEncoder();
const dbName = "simple-relay-device-v1";
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

export interface DeviceState {
  identity: string;
  group?: string;
  mlsKey?: string;
  admissionKey?: string;
  admitted?: boolean;
  joined?: boolean;
  request?: string;
  requestId?: string;
  expires?: number;
  /** The first pairing's confirmation fingerprint, shown while it waits. */
  fingerprint?: string;
  /** A joining device reads the outbox after this offset (PASSKEY-4). */
  joinFrom?: string;
  joinSubmitted?: boolean;
  /** Outbox messages another member sealed, dropped as not the machine's (PASSKEY-6). */
  dropped?: number;
  pendingText?: string;
  cursor: string;
  sequence: number;
  snapshot: string;
}

export interface StoredMessage {
  direction: "inbox" | "outbox";
  offset: string;
  at: string | null;
  text: string;
  sealed: string;
}

function request<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function database() {
  const req = indexedDB.open(dbName, 1);
  req.onupgradeneeded = () => {
    req.result.createObjectStore("state");
    req.result.createObjectStore("messages");
  };
  return request(req);
}

type Envelope = { iv: Uint8Array<ArrayBuffer>; data: ArrayBuffer };
type StateRow = Envelope & { key: CryptoKey };

async function fileKey(id: string, create: boolean) {
  const root = await navigator.storage.getDirectory();
  const digest = encode(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(id))));
  const file = await root.getFileHandle(dbName + "-" + digest, { create });
  if (create) {
    const key = random(32);
    try {
      const stream = await file.createWritable();
      await stream.write(key);
      await stream.close();
    } finally { key.fill(0); }
  }
  const raw = new Uint8Array(await (await file.getFile()).arrayBuffer());
  try {
    if (raw.length !== 32) throw new Error("Device wrapping key is damaged");
    return await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  } finally { raw.fill(0); }
}

function encryption(inner: CryptoKey, outer: CryptoKey, id: string) {
  const params = (iv: Uint8Array<ArrayBuffer>, label: string) => ({
    name: "AES-GCM", iv, additionalData: utf8.encode(JSON.stringify([id, label])),
  });
  return {
    async seal(label: string, value: unknown): Promise<Envelope> {
      const clear = utf8.encode(JSON.stringify(value));
      try {
        const iv = random(24);
        const wrapped = await crypto.subtle.encrypt(params(iv.subarray(0, 12), label), inner, clear);
        return { iv, data: await crypto.subtle.encrypt(params(iv.subarray(12), label), outer, wrapped) };
      } finally { clear.fill(0); }
    },
    async open(label: string, { iv, data }: Envelope) {
      const wrapped = await crypto.subtle.decrypt(params(iv.subarray(12), label), outer, data);
      const clear = new Uint8Array(await crypto.subtle.decrypt(params(iv.subarray(0, 12), label), inner, wrapped));
      try { return JSON.parse(new TextDecoder().decode(clear)); }
      finally { clear.fill(0); }
    },
  };
}

// Read the latest ratchet under the device's origin-wide lock. Web Crypto runs
// before opening the strict write transaction, since awaiting it would close IDB.
export class DeviceStore {
  readonly id: string;
  constructor(user: string | readonly string[], name: string) {
    this.id = JSON.stringify([user, name]);
  }
  async lock<T>(name: string, run: () => Promise<T>): Promise<T> {
    return await navigator.locks.request(dbName + "/" + name + "/" + this.id, run);
  }

  // A single outbox consumer owns the cursor and the corresponding MLS
  // receive ratchet, including when another tab has opened the same device.
  reader(): Promise<() => void> {
    return new Promise((resolve, reject) => {
      navigator.locks.request(dbName + "/reader/" + this.id, { ifAvailable: true }, lock => {
        if (!lock) throw new Error("The device outbox already has a reader");
        return new Promise<void>(release => resolve(release));
      }).catch(reject);
    });
  }

  async run<T>(op: (endpoint: () => Client, state: DeviceState) => {
    result: T; save?: boolean; message?: StoredMessage;
  }) {
    return this.lock("state", async () => {
      const db = await database();
      let client: Client | undefined;
      try {
        const row: StateRow | undefined = await request(db.transaction("state").objectStore("state").get(this.id));
        const key = row?.key ?? await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
        const cipher = encryption(key, await fileKey(this.id, !row), this.id);
        const state: DeviceState = row ? await cipher.open("state", row) :
          { identity: encode(random(32)), cursor: "0", sequence: 0, snapshot: "" };
        // Admission and cursor reads need no MLS key. Instantiating on the
        // first key-package operation also keeps key generation after accept.
        const endpoint = () => {
          if (client) return client;
          if (!state.snapshot) return client = new Client(decode(state.identity));
          const snapshot = decode(state.snapshot);
          try { return client = Client.restore(snapshot); }
          finally { snapshot.fill(0); }
        };
        const { result, save, message } = op(endpoint, state);
        if (save || !row) {
          if (client) {
            const snapshot = client.snapshot();
            try { state.snapshot = encode(snapshot); }
            finally { snapshot.fill(0); }
          }
          if (message) state.sequence++;
          const sealedState = await cipher.seal("state", state);
          const sealedMessage = message && await cipher.seal("message/" + state.sequence, message);
          const tx = db.transaction(["state", "messages"], "readwrite", { durability: "strict" });
          const completion = new Promise<void>((resolve, reject) => {
            tx.oncomplete = () => resolve();
            tx.onabort = () => reject(tx.error ?? new Error("Device write aborted"));
          });
          tx.objectStore("state").put({ key, ...sealedState }, this.id);
          if (sealedMessage) tx.objectStore("messages").add(sealedMessage, [this.id, state.sequence]);
          await completion;
        }
        return result;
      } finally {
        client?.free();
        db.close();
      }
    });
  }

  // Only expose the draft namespace. Never give callers a way to open or
  // overwrite MLS state or stored messages with a caller-supplied label.
  async drafts() {
    const db = await database();
    try {
      const row: StateRow | undefined = await request(db.transaction("state").objectStore("state").get(this.id));
      if (!row) throw new Error("Missing device");
      const cipher = encryption(row.key, await fileKey(this.id, false), this.id);
      const state: DeviceState = await cipher.open("state", row);
      const [owner] = JSON.parse(this.id);
      const access = Array.isArray(owner) && owner[0] === "access";
      if (!state.joined && !access) throw new Error("Device is not paired");
      const label = (slot: string) => JSON.stringify([access ? "access-draft" : "draft", state.mlsKey, slot]);
      return {
        async seal(slot: string, value: unknown) {
          const { iv, data } = await cipher.seal(label(slot), value);
          return JSON.stringify([encode(iv), encode(new Uint8Array(data))]);
        },
        async open(slot: string, encoded: string) {
          const [iv, data] = JSON.parse(encoded);
          return cipher.open(label(slot), { iv: decode(iv), data: decode(data).buffer });
        },
      };
    } finally { db.close(); }
  }

  async history(): Promise<StoredMessage[]> {
    return this.lock("state", async () => {
      const db = await database();
      try {
        const tx = db.transaction(["state", "messages"]);
        const [row, messages]: [StateRow | undefined, Envelope[]] = await Promise.all([
          request(tx.objectStore("state").get(this.id)),
          request(tx.objectStore("messages").getAll(IDBKeyRange.bound([this.id, 1], [this.id, Infinity]))),
        ]);
        if (!row) return [];
        const cipher = encryption(row.key, await fileKey(this.id, false), this.id);
        return Promise.all(messages.map((record, i) => cipher.open("message/" + (i + 1), record)));
      } finally { db.close(); }
    });
  }
}
