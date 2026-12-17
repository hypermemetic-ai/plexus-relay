import { Client } from "./pkg/plexus_mls_browser.js";
import { decode, encode } from "./pairing.ts";

const protocol = "plexus/paired/1";
const utf8 = new TextEncoder();
const client = utf8.encode("paired-browser"), host = utf8.encode("paired-host");
const chunk = 768 * 1024, limit = 32 * 1024 * 1024;
const same = (x: Uint8Array, y: Uint8Array) => x.length === y.length && x.every((v, i) => y[i] === v);
const key = (x: Uint8Array) => "key:" + Array.from(x, b => b.toString(16).padStart(2, "0")).join("");
function denied(): never { throw new Error("Computer needs a compatible private Locus session"); }
type Reply = { id: string; key: string; welcome: string };
class Side {
  readonly endpoint = new Client(client);
  readonly id = crypto.getRandomValues(new Uint8Array(32));
  peer?: Uint8Array;
  offer() {
    return { id: encode(this.id), key: encode(this.endpoint.key()), package: encode(this.endpoint.key_package()) };
  }
  join(reply: Reply) {
    if (this.peer || reply.id !== encode(this.id)) denied();
    const pin = decode(reply.key);
    if (pin.length !== 32) denied();
    this.endpoint.join_destination(this.id, host, pin, decode(reply.welcome));
    const members = this.endpoint.members();
    try {
      if (members.length !== 2 ||
          !members.some(m => same(m.signature_key, pin) && same(m.identity, host)) ||
          !members.some(m => same(m.signature_key, this.endpoint.key()) && same(m.identity, client))) denied();
    } finally { for (const m of members) m.free(); }
    this.peer = pin;
  }
}

// Only the paired machine's authenticated outer messages reach this class.
// Fresh keys for both directions are destroyed when the outer stream closes.
export class PrivateLink {
  private read = new Side();
  private write = new Side();
  private offset = 0n;
  private parts: Uint8Array[] = [];
  private size = 0;
  private browser: string;
  constructor(private machine: string, browser: Uint8Array) { this.browser = key(browser); }
  request() {
    return utf8.encode(JSON.stringify({ protocol, host: this.machine, browser: this.browser,
      read: this.read.offer(), write: this.write.offer() }));
  }
  receive(frame: Uint8Array, deliver: (frame: Uint8Array) => void) {
    if (!this.read.peer) {
      if (frame.length > 200000) denied();
      let reply;
      try { reply = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(frame)); }
      catch { denied(); }
      if (reply?.protocol !== protocol || reply.host !== this.machine || reply.browser !== this.browser ||
          !reply.read || !reply.write || reply.read.key === reply.write.key) denied();
      this.read.join(reply.read);
      this.write.join(reply.write);
      return;
    }
    if (frame.length > chunk + 65536) denied();
    const opened = this.read.endpoint.open_from_at(frame, ++this.offset);
    const sender = opened.sender;
    try {
      if (!same(sender.signature_key, this.read.peer) || !same(sender.identity, host)) denied();
      const data = opened.plaintext, last = data[0], part = data.subarray(1);
      if (last > 1 || !part.length || part.length > chunk || (!last && part.length !== chunk)) denied();
      this.size += part.length;
      if (this.size > limit) denied();
      this.parts.push(part);
      if (last) {
        const result = new Uint8Array(this.size);
        let at = 0;
        for (const piece of this.parts) { result.set(piece, at); at += piece.length; }
        this.parts = [];
        this.size = 0;
        deliver(result);
      }
    } finally { sender.free(); opened.free(); }
  }
  send(frame: Uint8Array, append: (part: Uint8Array) => void) {
    if (!this.write.peer || !frame.length || frame.length > limit) denied();
    for (let at = 0; at < frame.length; at += chunk) {
      const part = frame.subarray(at, at + chunk), data = new Uint8Array(1 + part.length);
      data[0] = Number(at + part.length === frame.length);
      data.set(part, 1);
      const msg = this.write.endpoint.seal_bytes(data);
      this.write.endpoint.acknowledge(msg);
      append(msg);
    }
  }
  free() {
    this.parts = [];
    this.read.endpoint.free();
    this.write.endpoint.free();
  }
}
