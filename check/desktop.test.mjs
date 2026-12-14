// Real paired Chromium, MLS logs, Rust peer and owner command. Only the private
// screen server is a fixture. No public desktop listener or live OS input.
import assert from "node:assert/strict";
import { createInterface } from "node:readline";
import { readFile, writeFile } from "node:fs/promises";
import { entries } from "./evidence.mjs";
import { execFile, spawn } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:net";
import { join, resolve } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { fixture } from "./fixture.mjs";

const relay = resolve(process.env.RELAY_BUILD_TARGET ?? resolve(import.meta.dirname, "../target"), "debug/relay");

for (const route of ["direct", "relay"]) test("MLS desktop revocation over " + route, {timeout:45000}, async t => {
  const f = await fixture(t);
  const token = await f.local("laptop", true, "live");
  const dir = f.localDir("laptop");
  let rtc = {};
  if (route === "relay") {
    const turn = spawn(resolve(relay,"../examples/check-turn"), [], {stdio:["ignore","pipe","inherit"]});
    t.after(() => turn.kill());
    await once(turn, "spawn");
    const [line] = await once(createInterface({input:turn.stdout}), "line");
    rtc = JSON.parse(line);
    await writeFile(join(dir,"desktop-ice.json"), line, {mode:0o600});
  }
  const owner = (...args) => promisify(execFile)(relay,
    [...args, "--data", dir, "--key-file", join(dir,"local.key")]);
  const {page, pair} = await f.device("laptop");
  await pair(token);
  await page.evaluate(async rtc => {
    window.session = await device.connect();
    const {openPairedDesktop} = await import("/desktop.js");
    const create = RTCPeerConnection.prototype.createDataChannel;
    RTCPeerConnection.prototype.createDataChannel = function(...args) {
      window.pc = this;
      return window.wire = create.apply(this, args);
    };
    window.start = async mode => {
      window.live = await openPairedDesktop(document.body, session, {mode, rtc});
    };
  }, rtc);
  const id = (await owner("devices")).stdout.trim();
  async function verifyRoute() {
    const types = await page.evaluate(async () => {
      const stats = await pc.getStats();
      const transport = [...stats.values()].find(row => row.type === "transport");
      const pair = stats.get(transport.selectedCandidatePairId);
      return [pair.localCandidateId, pair.remoteCandidateId].map(id => stats.get(id).candidateType);
    });
    if (route === "relay") assert.deepEqual(types, ["relay","relay"]);
    else assert.ok(types.every(type => type !== "relay"));
  }
  await t.test("live Echo preserves the MLS caller and cancels a stream", async () => {
    const result = await page.evaluate(async rtc => {
      const { openPlexusChannel } = await import("/webrtc.js");
      const { Connection, Codec } = await import("/plexus-rt.js");
      const { EchoClient } = await import("/echo.plexus.js");
      const codec = await Codec.load();
      window.rpc = await openPlexusChannel(session.signaling, {signal:session.signal, rtc});
      const conn = new Connection(rpc, codec, EchoClient.interface);
      await conn.ready;
      const echo = new EchoClient(conn);
      const text = "live frame ".repeat(12000);
      const reply = await echo.say(text);
      const stream = echo.count(100000, "stream")[Symbol.asyncIterator]();
      const first = await stream.next();
      await stream.return();
      const next = await echo.say("after cancel");
      return [reply.caller, reply.text === text, first.value.index, next.text];
    }, rtc);
    assert.deepEqual(result, [id, true, 1, "after cancel"]);
    await verifyRoute();
    const events = (await readFile(f.echoEvents("laptop"), "utf8")).trim().split("\n");
    const count = events.indexOf("count");
    assert.ok(count >= 0);
    const drop = events.indexOf("drop", count);
    assert.ok(drop > count && drop - count < 100000);
  });
  const set = mode => owner("desktop", id, "--mode", mode);
  const access = () => page.evaluate(async () => (await session.desktop()).access());
  assert.deepEqual(await access(), {device:id,permission:"off"});
  await set("admin");
  assert.deepEqual(await access(), {device:id,permission:"admin"});
  await page.evaluate(async () => (await session.desktop()).revoke());
  assert.deepEqual(await access(), {device:id,permission:"off"});
  const keys = [];
  const sockets = [];
  const server = createServer(socket => {
    sockets.push(socket);
    socket.on("error", () => {});
    socket.write("RFB 003.008\n");
    const handshake = [
      [12, [1,1]], [1, [0,0,0,0]],
      [1, [0,32,0,32, 32,24,0,1, 0,255,0,255,0,255, 16,8,0,0,0,0, 0,0,0,1,75]],
    ];
    let pending = Buffer.alloc(0), sent = false;
    socket.on("data", chunk => {
      pending = Buffer.concat([pending,chunk]);
      while (pending.length) {
        const type = pending[0];
        if (!handshake.length && type === 2 && pending.length < 4) return;
        const n = handshake[0]?.[0] ?? (type === 2 ? 4 + 4 * pending.readUInt16BE(2)
          : ({0:20,3:10,4:8,5:6})[type]);
        assert.ok(n, "unexpected RFB request");
        if (pending.length < n) return;
        if (handshake.length) socket.write(Buffer.from(handshake.shift()[1]));
        else if (type === 3 && !sent) {
          sent = true;
          socket.write(Buffer.from([0,0,0,1, 0,0,0,0,0,1,0,1, 0,0,0,0, 255,0,0,0]));
        } else if (type === 4 && pending[1]) {
          keys.push(String.fromCodePoint(pending.readUInt32BE(4)));
        }
        pending = pending.subarray(n);
      }
    });
  });
  server.listen(join(dir,"desktop.sock"));
  await once(server,"listening");
  t.after(() => { for (const s of sockets) s.destroy(); server.close(); });
  const open = async mode => {
    await page.evaluate(mode => start(mode),mode);
    await page.waitForFunction(() => document.querySelector("canvas")?.getContext("2d")
      .getImageData(0,0,1,1).data[0] === 255);
  };
  await assert.rejects(open("control"), /denied/i);
  assert.equal(sockets.length,0);
  await set("control");
  if (route === "direct") {
    // Substitute the fingerprint after MLS delivers the answer. DTLS must
    // refuse the association before the desktop provider gets a connection.
    const changed = await page.evaluate(async () => {
      const original = RTCPeerConnection.prototype.setRemoteDescription;
      let changed = false;
      RTCPeerConnection.prototype.setRemoteDescription = function(answer) {
        const sdp = answer.sdp.replace(/(a=fingerprint:sha-256 )([0-9a-f])/i, (_, prefix, digit) => {
          changed = true;
          return prefix + (digit === "0" ? "1" : "0");
        });
        return original.call(this, {...answer, sdp});
      };
      try {
        await start("control");
        return false;
      } catch {
        return changed;
      } finally {
        RTCPeerConnection.prototype.setRemoteDescription = original;
      }
    });
    assert.equal(changed, true);
    assert.equal(sockets.length, 0);
  }
  await open("control");
  await verifyRoute();
  const rows = entries(f.dir, "laptop");
  assert.equal(new Set(rows.map(row => row.direction)).size, 2);
  for (const {sealed} of rows) {
    for (const text of ["a=fingerprint:", "a=ice-pwd:", "rtc.open", "live frame ", "desktop.open", "desktop.access", "desktop.revoke", "RFB 003.008"]) {
      assert.equal(sealed.includes(text), false);
    }
  }
  await page.locator("canvas").focus();
  await page.keyboard.press("K");
  await t.test("a K reaches the fixture once", {timeout:3000}, async () => {
    while (!keys.includes("K")) await once(sockets[0], "data");
    assert.deepEqual(keys, ["K"]);
  });
  await set("view");
  await page.keyboard.press("L");
  await page.waitForFunction(() => live.ended.aborted);
  assert.deepEqual(keys, ["K"]);
  assert.equal(await page.evaluate(async () => (await session.echo.say("still here")).text), "still here");
  await assert.rejects(open("control"), /denied/i);
  await open("view");
  // Ignore noVNC's viewOnly flag and try a raw keydown on the wire.
  await page.evaluate(() => wire.send(Uint8Array.of(4,1,0,0,0,0,0,76)));
  await page.waitForFunction(() => live.ended.aborted);
  assert.deepEqual(keys, ["K"]);
  await open("view");
  const closed = once(sockets.at(-1), "close");
  await page.evaluate(() => session.close());
  await closed;
  assert.ok(await page.evaluate(() => rpc.ended.aborted));
  assert.ok(await page.evaluate(() => live.ended.aborted));
});
