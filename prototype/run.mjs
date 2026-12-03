// The relay, a local relay and a page on this machine. Loopback only, data thrown away on exit.
// node prototype/run.mjs
import { spawn, execFile } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { once } from "node:events";
import { createWriteStream } from "node:fs";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { promisify } from "node:util";
import { artifacts, encodings, entries } from "../check/evidence.mjs";

const exec = promisify(execFile);
const here = import.meta.dirname, dist = resolve(here, "../browser/dist"), bin = resolve(here, "../target/debug");
const name = "laptop";
async function key(path) {
  const kp = generateKeyPairSync("ed25519");
  await writeFile(path, kp.privateKey.export({type:"pkcs8",format:"der"}).subarray(-32), {mode:0o600});
  return "key:" + kp.publicKey.export({type:"spki",format:"der"}).subarray(-32).toString("hex");
}
const work = await mkdtemp(join(tmpdir(), "relay-prototype-"));
const dir = join(work, "relay"), mine = join(work, name);
await mkdir(dir); await mkdir(mine);
const relayKey = join(work, "relay.key"), seed = join(mine, "local.key"), logPath = join(work, "relay.log");
await key(relayKey); await key(seed);
const person = await key(join(work, "person.key")), control = await key(join(work, "control.key"));

const types = {html:"text/html",css:"text/css",js:"text/javascript",wasm:"application/wasm",woff2:"font/woff2"};
let origin, service, daemon;
const alive = c => c && c.exitCode === null && c.signalCode === null;
async function laptop(on) {
  if (on && !alive(daemon)) {
    const log = createWriteStream(join(mine, "daemon.log"), {flags:"a",mode:0o600});
    await once(log, "open");
    daemon = spawn(join(bin,"relay"), ["--data",mine,"--key-file",seed,"--server-key",service.key,
      "--user",person,"--destination",name,"--url",service.door], {stdio:["ignore","ignore",log]});
    await once(daemon, "spawn");
  } else if (!on && alive(daemon)) { const gone = once(daemon,"exit"); daemon.kill(); await gone; }
}
function search(marks, clear) {
  const {stores, counts} = artifacts(dir, logPath);
  const hit = (chunks, mark) => { const p = encodings(mark); return chunks.some(b => p.some(n => b.includes(n))); };
  return {marks:marks.length, frames:Object.values(counts).reduce((a,b)=>a+b,0),
    places:Object.entries(stores).map(([place,chunks]) => ({place,
      found:marks.filter(m => hit(chunks,m)).length, clear:hit(chunks,clear)}))};
}
async function body(req) {
  let s = ""; for await (const c of req) { s += c; if (s.length > 1e6) throw new Error("too long"); }
  return JSON.parse(s || "{}");
}
const server = createServer(async (req, res) => {
  const send = (code, v) => res.writeHead(code, {"Content-Type":"application/json"}).end(JSON.stringify(v));
  try {
    if (req.headers.host !== new URL(origin).host) return send(403, {});
    const path = new URL(req.url, origin).pathname;
    if (path.startsWith("/api/")) {
      if (req.method !== "POST" || req.headers.origin !== origin) return send(403, {});
      const b = await body(req);
      if (path === "/api/session") return send(200, {url:service.url, person, name, control, on:alive(daemon)});
      if (path === "/api/laptop") { await laptop(!!b.on); return send(200, {on:alive(daemon)}); }
      if (path === "/api/held") return send(200, entries(dir, name).map(e => ({direction:e.direction ? "outbox":"inbox",
        offset:String(e.offset), at:Number(e.at), bytes:e.sealed.toString("hex")})));
      if (path === "/api/check") return send(200, search(b.marks.filter(m => typeof m === "string" && m.length > 7), b.clear));
      return send(404, {});
    }
    const file = path === "/" ? join(here,"index.html")
      : /^\/(app\.js|style\.css|fonts\/[\w-]+\.woff2)$/.test(path) ? join(here, path)
      : /^\/(?:pkg\/)?[\w.-]+\.(?:js|wasm)$/.test(path) ? join(dist, path) : null;
    if (!file) return send(404, {});
    res.writeHead(200, {"Content-Type":types[file.split(".").pop()], "Cache-Control":"no-store",
      "Content-Security-Policy":"default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' ws://127.0.0.1:*; frame-ancestors 'none'"})
      .end(await readFile(file));
  } catch (e) { console.error("page server:", e.message); if (!res.headersSent) send(500, {error:e.message}); }
});
server.listen(0, "127.0.0.1"); await once(server, "listening");
origin = `http://localhost:${server.address().port}`;
const log = createWriteStream(logPath, {mode:0o600}); await once(log, "open");
const relay = spawn(join(bin,"examples/check-service"), [relayKey,person,origin],
  {env:{...process.env,PLEXUS_DATA:dir}, stdio:["ignore","pipe",log]});
service = JSON.parse((await createInterface({input:relay.stdout})[Symbol.asyncIterator]().next()).value);
async function invite() {
  const r = await exec(join(bin,"relay"), ["pair","--data",mine,"--key-file",seed,"--name",name,"--origin",origin])
    .catch(e => { throw new Error(`relay pair failed (${e.code})`); });
  console.log("\nPairing string (one use):\n\n" + r.stdout.trim() + "\n");
}
let ending = false;
async function end() {
  if (ending) return; ending = true;
  await laptop(false); relay.kill(); server.closeAllConnections();
  await rm(work, {recursive:true,force:true}); process.exit(0);
}
process.on("SIGINT", end); process.on("SIGTERM", end);
console.log("Open " + origin);
await invite(); await laptop(true);
console.log("Enter: a new pairing string.  Ctrl-C: stop and delete everything.");
createInterface({input:process.stdin}).on("line", () => invite().catch(e => console.error(e.message)));
