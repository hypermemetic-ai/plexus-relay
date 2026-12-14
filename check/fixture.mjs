import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { once } from "node:events";
import { createWriteStream } from "node:fs";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { promisify } from "node:util";

const run = promisify(execFile);
const require = createRequire(new URL("../browser/package.json", import.meta.url));
export const {chromium} = require(process.env.PLAYWRIGHT_MODULE || "playwright-core");
const dist = resolve(import.meta.dirname, "../browser/dist");
const bin = resolve(process.env.RELAY_BUILD_TARGET ?? resolve(import.meta.dirname, "../target"), "debug");

async function key(path) {
  const kp = generateKeyPairSync("ed25519");
  await writeFile(path, kp.privateKey.export({type:"pkcs8", format:"der"}).subarray(-32), {mode:0o600});
  return "key:" + kp.publicKey.export({type:"spki", format:"der"}).subarray(-32).toString("hex");
}

export async function fixture(t) {
  const work = await mkdtemp(join(tmpdir(), "relay-check-"));
  const dir = join(work, "service");
  await mkdir(dir);
  const keyPath = join(work, "service.key");
  await key(keyPath);
  const person = await key(join(work, "person.key"));
  const stop = [];
  // Reverse creation order keeps the evidence available until all clients stop.
  t.after(async () => {
    for (const fn of stop.reverse()) await fn();
    await rm(work, {recursive:true, force:true});
  });
  const server = createServer(async (req, res) => {
    if (req.url === "/") return res.writeHead(200, {"Content-Type":"text/html"}).end("<!doctype html>");
    if (!/^\/(?:pkg\/|novnc\/(?:[a-zA-Z0-9_-]+\/)+)?[\w.-]+\.(?:js|wasm)$/.test(req.url)) return res.writeHead(404).end();
    try {
      const file = await readFile(join(dist, req.url));
      res.writeHead(200, {"Content-Type":req.url.endsWith(".js") ? "text/javascript" : "application/wasm"}).end(file);
    } catch { res.writeHead(404).end(); }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  stop.push(async () => { server.closeAllConnections(); await promisify(server.close.bind(server))(); });
  const origin = `http://localhost:${server.address().port}`;
  const logPath = join(work, "service.log");

  async function start(program, args, log, options = {}) {
    const stream = createWriteStream(log, {mode:0o600});
    await once(stream, "open");
    const profile = process.env.RELAY_CHECK_SYNC_DIR;
    if (profile) {
      const role = program.endsWith("check-service") ? "service" : "local";
      options.env = {...(options.env ?? process.env), LD_PRELOAD:join(profile, "sync.so"),
        SYNC_TRACE_FILE:join(profile, role)};
    }
    const child = spawn(program, args, {...options, stdio:[options.stdin ?? "ignore","pipe",stream]});
    const exited = once(child, "exit");
    await once(child, "spawn");
    stop.push(async () => {
      if (child.exitCode === null && child.signalCode === null) child.kill();
      await exited;
      await new Promise(resolve => stream.end(resolve));
    });
    return child;
  }
  const svc = await start(join(bin, "examples/check-service"), [keyPath, person, origin], logPath,
    {env:{...process.env, PLEXUS_DATA:dir}});
  const stopService = async () => {
    if (svc.exitCode !== null || svc.signalCode !== null) return;
    const stopped = once(svc, "exit");
    svc.kill();
    await stopped;
  };
  const line = await createInterface({input:svc.stdout})[Symbol.asyncIterator]().next();
  assert.ok(!line.done, "check-service exited before announcing its loopback listener");
  const service = JSON.parse(line.value);
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM || undefined});
  stop.push(() => browser.close());

  async function rotate(name) {
    const path = join(work, name);
    const seed = join(path, "local.key");
    // Pairing output stays in this process and the enrolling page. execFile's
    // rejected Error contains its output, so replace it with a safe diagnostic.
    let result;
    try {
      result = await run(join(bin,"relay"), ["pair","--data",path,"--key-file",seed,
        "--name",name,"--origin",origin]);
    } catch (error) { throw new Error(`relay pair failed (${error.code})`); }
    return result.stdout.trim();
  }

  const daemons = new Map();
  const echoEvents = name => join(work, name, "echo-events");
  // `confirm` starts the machine `--confirm` (PASSKEY-4): its stdin is a
  // pipe the check types into, and its stdout says what waits.
  async function startLocal(name, traceEcho = false, confirm = false) {
    const path = join(work, name);
    const child = await start(join(bin,"relay"), ["--data",path,"--key-file",join(path,"local.key"),
      "--server-key",service.key,"--user",person,"--destination",name,"--url",service.door,
      ...(confirm ? ["--confirm"] : [])],
      join(path,"daemon.log"), {stdin: confirm ? "pipe" : "ignore", env: traceEcho
        ? {...process.env, RELAY_CHECK_ECHO_EVENTS:echoEvents(name), ...(traceEcho === "live" ? {RELAY_CHECK_LIVE_ECHO:"1", RELAY_DESKTOP_STATS:"1"} : {})} : process.env});
    daemons.set(name, child);
    return child;
  }
  async function killLocal(name) {
    const child = daemons.get(name);
    const exited = once(child, "exit");
    assert.ok(child.kill("SIGKILL"));
    const [, signal] = await exited;
    assert.equal(signal, "SIGKILL");
    daemons.delete(name);
  }
  async function local(name, runDaemon = true, traceEcho = false) {
    const path = join(work, name);
    await mkdir(path);
    const seed = join(path, "local.key");
    await key(seed);
    const token = await rotate(name);
    if (runDaemon) await startLocal(name, traceEcho);
    return token;
  }

  // `relay card`: the machine's public keys, as a further device is given them.
  async function card(name) {
    const {stdout} = await run(join(bin,"relay"), ["card","--data",join(work,name)]);
    return stdout.trim();
  }

  async function device(name) {
    const context = await browser.newContext();
    const page = await context.newPage();
    // Using the browser implementation also checks the RP ID and origin.
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const {authenticatorId} = await cdp.send("WebAuthn.addVirtualAuthenticator", {options:{
      protocol:"ctap2", transport:"usb", hasResidentKey:true, hasUserVerification:true,
      isUserVerified:true, automaticPresenceSimulation:true,
    }});
    await context.addInitScript(() => {
      window.ceremonies = {create:0,get:0};
      for (const op of ["create","get"]) {
        const original = CredentialsContainer.prototype[op];
        CredentialsContainer.prototype[op] = function (...args) {
          window.ceremonies[op]++;
          return original.apply(this,args);
        };
      }
    });
    const load = async () => {
      await page.goto(origin);
      await page.evaluate(async ({url, person, name}) => {
        const {Codec,Connection,socketChannel,openDevice} = await import("/relay.js");
        window.conn = new Connection(socketChannel(url), await Codec.load());
        const {SimpleRelayClient} = await import("/simple-relay.plexus.js");
        window.testRelay = new SimpleRelayClient(conn,"simple_relay");
        window.device = await openDevice(conn,person,name);
      }, {url:service.url, person, name});
    };
    await load();
    const pair = async token => {
      // Never surface Playwright arguments (including the token) in TAP output.
      return page.evaluate(async token => { await device.pair(token); }, token);
    };
    return {page, context, cdp, authenticatorId, load, pair};
  }
  return {dir, logPath, keyPath, person, local, startLocal, killLocal, echoEvents, rotate, device, card,
    localDir: name => join(work, name),
    stopService, localDb: name => join(work,name,"mls.db")};
}
