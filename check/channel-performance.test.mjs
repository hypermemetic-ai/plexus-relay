import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {join} from "node:path";
import {DatabaseSync} from "node:sqlite";
import {setTimeout as delay} from "node:timers/promises";
import test from "node:test";
import {fixture} from "./fixture.mjs";

test("on a 50 ms one-way line a paired stream sustains 200 frames/s and a lone call meets its baseline", {timeout:90000}, async t => {
  const f = await fixture(t);
  const token = await f.local("laptop");
  const d = await f.device("laptop");
  // Give every WebSocket message its own propagation timer. Messages already
  // in transit overlap and retain order in each direction, like a slow line.
  await d.page.routeWebSocket(/.*/, socket => {
    const server = socket.connectToServer();
    socket.onMessage(bytes => setTimeout(() => server.send(bytes), 50));
    server.onMessage(bytes => setTimeout(() => socket.send(bytes), 50));
  });
  await d.load();
  await d.pair(token);
  const {samples, elapsed, frames} = await d.page.evaluate(async () => {
    const session = await device.connect();
    const samples = [];
    for (let i = 0; i < 10; i++) {
      // Let the confirmations for the preceding call drain before timing.
      await new Promise(resolve => setTimeout(resolve, 500));
      const start = performance.now();
      const reply = await session.echo.say("lone");
      if (reply.text !== "lone") throw Error("incorrect lone call result");
      samples.push(performance.now() - start);
    }

    let start, elapsed, frames = 0, index = 0;
    for await (const item of session.echo.count(1000000, "steady")) {
      if (item.index !== ++index || item.text !== "steady") throw Error("lost or reordered stream item " + index);
      if (index === 32) start = performance.now();
      if (index > 32) {
        frames++;
        elapsed = performance.now() - start;
        if (elapsed >= 4000) break;
      }
    }
    await session.close();
    return {samples, elapsed, frames};
  });
  const median = samples.sort((a,b) => a-b)[5];
  const rate = frames * 1000 / elapsed;
  t.diagnostic('lone echo.say median ' + median.toFixed(1) + ' ms; ' + frames + ' ordered stream frames in ' + elapsed.toFixed(1) + ' ms (' + rate.toFixed(1) + ' frames/s)');
  // Upper median of the same ten isolated calls on the original channel.
  assert.ok(median <= 278.1, "lone call exceeded its measured 278.1 ms baseline: " + median);
  assert.ok(rate >= 200, 'stream delivered ' + rate + ' frames/s');
});

for (const limit of ["entries", "bytes"]) {
  test("a paused page keeps the inbox within its " + limit + " window", {timeout:90000}, async t => {
    const f = await fixture(t);
    const token = await f.local("laptop");
    const d = await f.device("laptop");
    await d.pair(token);
    await d.page.evaluate(async () => {
      const {OutboxClient} = await import("/outbox.plexus.js");
      const {Client} = await import("/pkg/plexus_mls_browser.js");
      const watch = OutboxClient.prototype.watch;
      OutboxClient.prototype.watch = async function* (...args) {
        for await (const row of watch.apply(this, args)) {
          if (window.paused) {
            await new Promise(resolve => { window.resume = resolve; });
          }
          yield row;
        }
      };
      const seal = Client.prototype.seal_bytes;
      Client.prototype.seal_bytes = function(bytes) {
        const sealed = seal.call(this, bytes);
        if (window.audit) audit.push({op:bytes[4], plain:bytes.length, sealed:sealed.length});
        return sealed;
      };
      window.session = await device.connect();
      await session.echo.say("warm");
      await new Promise(resolve => setTimeout(resolve, 500));
    });

    const db = new DatabaseSync(join(f.dir, "relay.db"), {readOnly:true});
    t.after(() => db.close());
    const {offset} = db.prepare("SELECT max(offset) AS offset FROM entries WHERE direction=0").get();
    await d.page.evaluate(limit => {
      window.audit = [];
      window.paused = true;
      const say = async text => {
        if ((await session.echo.say(text)).text !== text) throw Error("incomplete reply after resume");
      };
      window.done = (async () => {
        if (limit === "bytes") {
          await say("x".repeat(6 * 1024 * 1024));
        } else {
          const calls = [];
          // Make the first sixteen opens independently ready, so they cannot
          // all share one entry. Then leave more work queued at the full window.
          for (let i = 0; i < 16; i++) {
            calls.push(say("small-" + i));
            while (audit.length <= i) await new Promise(resolve => setTimeout(resolve, 10));
          }
          for (let i = 16; i < 40; i++) calls.push(say("small-" + i));
          await Promise.all(calls);
        }
      })();
      done.catch(() => {});
    }, limit);
    await d.page.waitForFunction(limit => window.resume && (limit === "entries"
      ? audit.length >= 16
      : audit.reduce((total, row) => total + row.plain, 0) >= 4 * 1024 * 1024), limit);
    const sizes = () => db.prepare("SELECT length(sealed) AS n FROM entries WHERE direction=0 AND offset>? ORDER BY offset")
      .all(offset).map(row => row.n);
    const sent = await d.page.evaluate(() => audit);
    // seal_bytes runs before the strict state commit and service append.
    const deadline = Date.now() + 5000;
    while (sizes().length < sent.length && Date.now() < deadline) await delay(25);
    const entries = sizes();
    assert.deepEqual(entries, sent.map(row => row.sealed), "the service must have committed the audited MLS entries");
    assert.ok(sent.every(row => row.op === 3 || row.op === 7), "only data was outstanding");
    const bytes = sent.reduce((total, row) => total + row.plain, 0);
    assert.ok(sent.length <= 16 && bytes <= 4 * 1024 * 1024, "outstanding entries=" + sent.length + " bytes=" + bytes);
    if (limit === "entries") assert.equal(sent.length, 16);
    else assert.ok(bytes > 3 * 1024 * 1024, "the large call never filled the byte window");
    await delay(500);
    assert.deepEqual(sizes(), entries, "writes continued while receipts were held");
    assert.deepEqual(await d.page.evaluate(() => audit), sent, "sender sealed more data without receipts");
    const stored = entries.reduce((total, size) => total + size, 0);
    t.diagnostic(`${sent.length} unacknowledged entries, ${bytes} channel bytes, ${stored} ciphertext bytes`);
    await d.page.evaluate(async () => { paused = false; resume(); await done; await session.close(); });
  });
}

test("a reader that stops after the stream speeds up exhausts its Plexus credit", {timeout:30000}, async t => {
  const f = await fixture(t);
  const token = await f.local("laptop", true, true);
  const d = await f.device("laptop");
  await d.pair(token);
  await d.page.evaluate(async () => {
    window.session = await device.connect();
    window.items = session.echo.count(2000, "credit")[Symbol.asyncIterator]();
    for (let index = 1; index <= 8; index++) {
      if ((await items.next()).value.index !== index) throw Error("lost initial item");
    }
  });
  const produced = async () => (await readFile(f.echoEvents("laptop"), "utf8")).split("\n")
    .filter(event => event === "item").length;
  // Wait for a genuine increase over the initial credit. The page continues
  // opening and acknowledging log entries while its application stops polling.
  const deadline = Date.now() + 5000;
  while (await produced() <= 16 && Date.now() < deadline) await delay(20);
  await delay(500);
  const kept = await produced();
  assert.ok(kept > 16 && kept <= 8 + 256, "native source produced " + kept + " items");
  await delay(500);
  assert.equal(await produced(), kept);
  await d.page.evaluate(async () => {
    if ((await items.next()).value.index !== 9) throw Error("lost item after resuming");
    await items.return();
    await session.close();
  });
  t.diagnostic(`${kept} items produced after eight reads`);
});

test("opening a windowed channel recovers a pending text append before its handshake", async t => {
  const f = await fixture(t);
  const token = await f.local("laptop");
  const d = await f.device("laptop");
  await d.pair(token);
  await d.page.evaluate(() => {
    const proto = Object.getPrototypeOf(testRelay), send = proto.send;
    proto.send = async function (...args) {
      await send.apply(this, args);
      throw Error("lost append response");
    };
  });
  await assert.rejects(d.page.evaluate(() => device.send("pending text")), /lost append response/);
  const db = new DatabaseSync(join(f.dir, "relay.db"), {readOnly:true});
  t.after(() => db.close());
  const {offset, sealed} = db.prepare("SELECT offset,sealed FROM entries WHERE direction=0 ORDER BY offset DESC LIMIT 1").get();
  await d.load();
  const rows = await d.page.evaluate(async () => {
    const session = await device.connect();
    try {
      if ((await session.echo.say("next call")).text !== "next call") throw Error("channel failed after recovery");
      return (await device.history()).map(row => ({
        direction:row.direction, offset:Number(row.offset), sealed:row.sealed.toBase64(), text:row.text,
      }));
    } finally { await session.close(); }
  });
  const incoming = rows.filter(row => row.direction === "inbox");
  assert.deepEqual(incoming, [{direction:"inbox", offset, sealed:Buffer.from(sealed).toString("base64"), text:"pending text"}]);
  assert.deepEqual(rows.filter(row => row.direction === "outbox").map(row => row.text), ["pending text"]);
});
