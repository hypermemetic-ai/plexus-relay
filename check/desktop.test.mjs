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

for (const native of [true, false])
for (const route of ["direct", "relay"]) test((native ? "VP8" : "RFB") + " MLS desktop revocation over " + route, {timeout:45000}, async t => {
  const f = await fixture(t);
  const token = await f.local("laptop", true, "live");
  const dir = f.localDir("laptop");
  let secret;
  if (route === "relay") {
    const turn = spawn(resolve(relay,"../examples/check-turn"), [], {stdio:["ignore","pipe","inherit"]});
    t.after(() => turn.kill());
    await once(turn, "spawn");
    const [line] = await once(createInterface({input:turn.stdout}), "line");
    const config = JSON.parse(line);
    secret=config.secret;
    delete config.secret;
    await writeFile(join(dir,"turn.secret"),secret,{mode:0o600});
    await writeFile(join(dir,"desktop-ice.json"), JSON.stringify(config), {mode:0o600});
  }
  const owner = (...args) => promisify(execFile)(relay,
    [...args, "--data", dir, "--key-file", join(dir,"local.key")]);
  const {page, pair} = await f.device("laptop");
  await pair(token);
  await page.evaluate(async ({native}) => {
    window.session = await device.connect();
    const {openPairedDesktop} = await import("/desktop.js");
    const create = RTCPeerConnection.prototype.createDataChannel;
    RTCPeerConnection.prototype.createDataChannel = function(...args) {
      window.pc = this;
      return window.wire = create.apply(this, args);
    };
    window.start = async mode => {
      window.live = await openPairedDesktop(document.body, session, {mode, native});
    };
  }, {native});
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
  const set = mode => owner("desktop", id, "--mode", mode);
  const access = () => page.evaluate(async () => (await session.desktop()).access());
  assert.deepEqual(await access(), {device:id,permission:"off"});
  const share = (kind,value) => {
    const child=promisify(execFile)(relay,["share",id,"--mode",kind,"--data",dir,"--key-file",join(dir,"local.key")]);
    child.child.stdin.end(value);
    return child;
  };
  const receive=kind=>page.evaluate(async kind=>(await session.transfers()).receive(kind),kind);
  await assert.rejects(share("clipboard","off"));
  const routes = () => page.evaluate(()=>session.routes());
  await assert.rejects(routes(),/denied/i);
  await set("admin");
  assert.ok(!await receive("file") && !await receive("clipboard"));
  await share("clipboard","a selected item");
  assert.ok(!await receive("file"));
  assert.equal(Buffer.from(await receive("clipboard"),"base64").toString(),"a selected item");
  assert.ok(!await receive("clipboard"));
  await share("file","discard when revoked");
  const rtc = await routes();
  if (route === "relay") {
    assert.equal(rtc.iceTransportPolicy,"relay");
    assert.ok(!JSON.stringify(rtc).includes(secret));
    const [server] = rtc.iceServers;
    assert.notEqual(server.username,(await routes()).iceServers[0].username);
    const ttl=Number(server.username.split(":")[0])-Math.floor(Date.now()/1000);
    assert.ok(ttl>0 && ttl<=300);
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
  assert.deepEqual(await access(), {device:id,permission:"admin"});
  await page.evaluate(async () => (await session.desktop()).revoke());
  assert.deepEqual(await access(), {device:id,permission:"off"});
  const keys = [];
  let marker = 0;
  const pixel = red => {
    const edge = native ? 32 : 1;
    return Buffer.concat([Buffer.from([0,0,0,1, 0,0,0,0,0,edge,0,edge, 0,0,0,0]),
      Buffer.alloc(edge*edge*4, Buffer.from([red,red,red,0]))]);
  };
  const sockets = [];
  const separateCursor = [];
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
        if (handshake.length) {
          const reply = Buffer.from(handshake.shift()[1]);
          // Wayland can pause before ServerInit while the user approves.
          // Delay the first control session beyond the old five-second limit.
          if (native && route === "direct" && sockets.length === 1 && !handshake.length) {
            setTimeout(() => socket.write(reply), 6000);
          } else socket.write(reply);
        } else if (type === 2 && native) {
          const encodings = Array.from({length:pending.readUInt16BE(2)},(_,i)=>pending.readInt32BE(4+i*4));
          separateCursor.push(encodings.includes(-239));
        } else if (type === 3 && !sent) {
          sent = true;
          if (native && separateCursor.at(-1)) {
            // 9 columns require two mask bytes per row. The next update
            // must decode normally without treating cursor data as pixels.
            socket.write(Buffer.concat([
              Buffer.from([0,0,0,1, 0,2,0,1,0,9,0,3, 255,255,255,17]),
              Buffer.alloc(9*3*4 + 2*3,255),
            ]));
          }
          socket.write(pixel(255));
        } else if (type === 4 && pending[1]) {
          const key = String.fromCodePoint(pending.readUInt32BE(4));
          if (key === "x") {
            const value = ++marker;
            const shade = native ? (value%2 ? 32 : 128) : value;
            if (value === 1) {
              socket.write(pixel(200)); // unrelated redraw before the requested marker
              setTimeout(() => socket.write(pixel(shade)), 100);
            } else socket.write(pixel(shade));
          } else keys.push(key);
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
    if (native) {
      await page.waitForFunction(() => document.querySelector("video")?.videoWidth === 32);
      return;
    }
    await page.waitForFunction(() => document.querySelector("canvas")?.getContext("2d")
      .getImageData(0,0,1,1).data[0] === 255);
  };
  await assert.rejects(open("control"), /denied/i);
  assert.equal(sockets.length,0);
  await set("control");
  assert.ok(!await receive("file"));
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
  if (native) assert.deepEqual(separateCursor,[true]);
  await verifyRoute();
  const rows = entries(f.dir, "laptop");
  assert.equal(new Set(rows.map(row => row.direction)).size, 2);
  for (const {sealed} of rows) {
    for (const text of ["a=fingerprint:", "a=ice-pwd:", "rtc.open", "live frame ", "desktop.open", "desktop.access", "desktop.revoke", "RFB 003.008"]) {
      assert.equal(sealed.includes(text), false);
    }
  }
  await page.locator(native ? "video" : "canvas").focus();
  await t.test("time keydown to matching canvas draw", { timeout: 12000 }, async () => {
    await page.evaluate(() => {
      window.reports = [];
      window.stopStats = live.diagnostics(row => reports.push(row));
    });
    const times = [];
    for (let n = 1; n <= 31; n++) {
      await page.evaluate(expected => {
        const video = document.querySelector("video");
        const canvas = video || document.querySelector("canvas");
        const probe = video ? document.createElement("canvas") : canvas;
        window.response = new Promise(resolve => {
          canvas.addEventListener("keydown", () => {
            const start = performance.now();
            const draw = () => {
              const ctx = probe.getContext("2d");
              if (video) ctx.drawImage(video,0,0);
              const value = ctx.getImageData(0,0,1,1).data[0];
              if (video && Math.abs(value - (expected%2 ? 32 : 128)) > 8) {
                video.requestVideoFrameCallback(draw);
                return;
              }
              if (!video && value !== expected) return;
              canvas.removeEventListener("rfb-draw", draw);
              resolve(performance.now() - start);
            };
            if (video) video.requestVideoFrameCallback(draw);
            else canvas.addEventListener("rfb-draw", draw);
          }, {once:true, capture:true});
        });
      }, n);
      await page.keyboard.press("x");
      const elapsed = await page.evaluate(() => response);
      if (n === 1) assert.ok(elapsed >= 99);
      else times.push(elapsed);
    }
    times.sort((a,b) => a-b);
    const quantile = p => times[Math.ceil(times.length*p)-1].toFixed(1);
    t.diagnostic(route+" keydown to matching draw, "+times.length+" samples, median "+quantile(.5)+" ms, p95 "+quantile(.95)+" ms");
    await page.waitForFunction(() => reports.some(row => row.samples && row.drawsPerSec));
    const report = await page.evaluate(() => { stopStats(); return reports[0]; });
    assert.equal(report.route, route === "relay" ? "TURN" : "Direct");
    if (native) {
      assert.ok(report.video.decoded > 0 && report.video.bytes > 0);
      delete report.video;
    }
    assert.deepEqual(Object.keys(report).sort(), ["drawsPerSec","inputQueueBytes","mbps","medianMs","p95Ms","route","rttMs","samples","waitingMs"]);
    assert.ok(report.p95Ms >= report.medianMs);
    await page.evaluate(() => { window.recorded = reports.length; });
  });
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
  if (native) assert.deepEqual(separateCursor,[true,false]);
  const log = await readFile(join(dir, "daemon.log"), "utf8");
  for (const path of native ? ["vp8_encode","video_send","input_write"] : ["screen_enqueue", "rfb_write"]) {
    const line = log.split("\n").find(l => l.startsWith("desktop_stats path=" + path));
    assert.match(line, /^desktop_stats path=[a-z0-9_]+ window_ms=\d+ bytes=\d+ writes=\d+ wait_us=\d+ max_wait_us=\d+$/);
    t.diagnostic(line);
  }
  // Ignore noVNC's viewOnly flag and try a raw keydown on the wire.
  await page.evaluate(() => wire.send(Uint8Array.of(4,1,0,0,0,0,0,76)));
  await page.waitForFunction(() => live.ended.aborted);
  assert.deepEqual(keys, ["K"]);
  await open("view");
  await page.evaluate(() => { window.viewStats = []; live.diagnostics(row => viewStats.push(row)); });
  await page.waitForFunction(() => viewStats.length === 1);
  assert.ok(await page.evaluate(() => reports.length === recorded && !viewStats[0].samples));
  const closed = once(sockets.at(-1), "close");
  if (native) {
    // Keep signaling, Echo and video open together. Removal must terminate
    // both live peers even when the page does not request a disconnect.
    await owner("remove", id);
    await page.waitForFunction(() => device.removed.aborted && rpc.ended.aborted && live.ended.aborted);
    await assert.rejects(page.evaluate(() => device.connect()), /not joined/);
    assert.equal((await owner("devices")).stdout.trim(), "");
  } else {
    await page.evaluate(() => session.close());
  }
  await closed;
  assert.ok(await page.evaluate(() => rpc.ended.aborted));
  assert.ok(await page.evaluate(() => live.ended.aborted));
});
