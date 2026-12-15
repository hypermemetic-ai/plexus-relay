// Real programs, a paired Chromium page, and the actual limits of the service store.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { artifacts, checkPath, entries, inspectMarks } from "./evidence.mjs";
import { fixture } from "./fixture.mjs";

const name = "laptop";
const MiB = 1024 * 1024;
const marker = () => "sealed-" + randomBytes(24).toString("base64url");

async function paired(t) {
  const f = await fixture(t);
  const token = await f.local(name, true, true);
  const d = await f.device(name);
  await d.pair(token);
  return {...f, page:d.page};
}

async function connect(page) {
  await page.evaluate(async () => { window.session = await device.connect(); });
}

function query(path, sql, ...params) {
  const db = new DatabaseSync(path, {readOnly:true});
  try { return db.prepare(sql).get(...params); }
  finally { db.close(); }
}

function stats(f, direction) {
  return query(join(f.dir, "relay.db"),
    `SELECT min(offset) AS first, max(offset) AS last, sum(length(sealed)) AS bytes,
       max(length(sealed)) AS largest, max(byte_start+length(sealed)) AS total
     FROM entries WHERE direction=?`, direction);
}

async function events(f) {
  const data = await readFile(f.echoEvents(name), "utf8");
  return data.trim().split("\n");
}

async function until(label, predicate, timeout = 30000) {
  const end = Date.now() + timeout;
  while (!await predicate()) {
    if (Date.now() >= end) throw Error("timed out waiting for " + label);
    await delay(40);
  }
}

async function stableOutbox(f) {
  let at = stats(f,1).last;
  let since = Date.now();
  await until("the outbox to settle", () => {
    const last = stats(f,1).last;
    if (last !== at) { at = last; since = Date.now(); }
    return Date.now() - since > 700;
  });
  return at;
}

test("sealed echo.say and echo.count return as the MLS caller and leave no clear call data", {timeout:60000}, async t => {
  const f = await paired(t);
  await connect(f.page);
  const [argument, item, clear] = [marker(),marker(),marker()];
  const observed = await f.page.evaluate(async ({argument,item,user,name}) => {
    const {DeviceStore} = await import("/storage.js");
    const {Client} = await import("/pkg/plexus_mls_browser.js");
    const {Codec,Kind} = await import("/plexus-rt.js");
    const {EchoClient} = await import("/echo.plexus.js");
    const {identity,key} = await new DeviceStore(user,name).run((endpoint,s) => ({result:{identity:s.identity,
      key:Array.from(endpoint().key(), b => b.toString(16).padStart(2,"0")).join("")}}));
    const reply = await session.echo.say(argument);
    // Keep the association from the outer row to its inner private
    // message. The inner open runs later and uses its own sequence.
    const codec = await Codec.load(), itemEntries = [], rows = [], outer = new Map();
    const open = Client.prototype.open_from_at;
    Client.prototype.open_from_at = function (ciphertext,offset) {
      const opened = open.call(this,ciphertext,offset);
      const bytes = opened.plaintext;
      if (bytes[0] === 255 && bytes[4] === 3 && bytes[21] === 1) {
        const privateMessage = bytes.subarray(22);
        if (new TextDecoder().decode(privateMessage).includes(item)) throw Error("outer group saw item");
        outer.set(privateMessage.toBase64(), {offset:Number(offset),sealed:ciphertext.toBase64()});
      } else if (bytes[0] === 1 && outer.has(ciphertext.toBase64())) {
        const frame = bytes.subarray(1);
        if (codec.read(frame) === Kind.item && codec.body(frame)?.text === item) {
          itemEntries.push({index:codec.body(frame).index,...outer.get(ciphertext.toBase64())});
        }
      }
      return opened;
    };
    try { for await (const value of session.echo.count(4,item)) rows.push(value); }
    finally { Client.prototype.open_from_at = open; }
    return {identity,key,reply,rows,itemEntries,hash:EchoClient.interface};
  }, {argument,item,user:f.person,name});
  assert.deepEqual(observed.reply, {caller:"key:" + observed.key, text:argument});
  assert.deepEqual(observed.rows, [1,2,3,4].map(index => ({index,text:item})));
  // This control uses the same generated outer client and makes a visible entry.
  // Take the snapshot before sending it so that every checked row must be MLS or pairing.
  const rows = entries(f.dir,name);
  assert.deepEqual(observed.itemEntries.map(e => e.index), [1,2,3,4]);
  assert.equal(new Set(observed.itemEntries.map(e => e.offset)).size,4);
  for (const {offset,sealed} of observed.itemEntries) {
    assert.equal(rows.find(r => r.direction === 1 && r.offset === offset)?.sealed.toString("base64"),sealed);
  }
  for (const {sealed} of rows.filter(r => r.offset > 1)) {
    assert.equal(sealed.readUInt16BE(0), 1);
    assert.equal(sealed.readUInt16BE(2), 2, "expected an MLS PrivateMessage");
  }
  await f.page.evaluate(async ({clear,name}) => { await testRelay.send(name,new TextEncoder().encode(clear)); }, {clear,name});
  await until("delivery of all captured inbox frames", () =>
    query(f.localDb(name), "SELECT position AS n FROM mls").n === stats(f,0).last);
  await f.stopService();
  const {stores,links} = artifacts(f.dir,f.logPath);
  // The directory receives the authenticated browser key on computer.permit.
  // It must still see no service names, interface hash or application content.
  assert.ok(links["door.received"].some(bytes => bytes.includes(observed.reply.caller)));
  inspectMarks(stores, ["echo.say","echo.count",observed.hash,argument,item], clear);
  checkPath(rows,links);
});

test("a stalled reader exhausts Plexus credit and iterator cancellation drops the native stream", {timeout:90000}, async t => {
  const f = await paired(t);
  await connect(f.page);
  const first = await f.page.evaluate(async () => {
    window.items = session.echo.count(2000,"paced")[Symbol.asyncIterator]();
    return (await items.next()).value;
  });
  assert.deepEqual(first,{index:1,text:"paced"});
  const last = await stableOutbox(f);
  const log = await events(f);
  const produced = log.filter(e => e === "item").length;
  assert.ok(produced > 0 && produced <= 3, "source ran beyond the receive window after one read: " + produced);
  assert.ok(!log.includes("drop"), "expected a live stream at the credit boundary");
  await delay(500);
  assert.deepEqual(await events(f), log, "native source kept producing with no reader");
  assert.equal(stats(f,1).last,last, "outbox grew with no reader");
  await f.page.evaluate(() => items.return());
  await until("cancel to drop the source", async () => (await events(f)).includes("drop"));
  const afterCancel = await stableOutbox(f);
  assert.equal((await events(f)).filter(e => e === "item").length,produced);
  await delay(500);
  assert.equal(stats(f,1).last,afterCancel);
  assert.equal((await f.page.evaluate(() => session.echo.say("still connected"))).text,"still connected");
});

test("SIGKILL ends an active call unknown and the restarted machine discards queued old opens", {timeout:90000}, async t => {
  const f = await paired(t);
  await connect(f.page);
  await f.page.evaluate(async () => {
    window.stream = session.echo.count(2000,"before kill")[Symbol.asyncIterator]();
    const first = await stream.next();
    if (first.value.index !== 1) throw Error("missing first item");
  });
  // Wait until all writes have settled, so the only new inbox entry while the
  // machine is off is an open from the previous connection.
  await stableOutbox(f);
  const before = stats(f,0).last;
  await until("previous connection frames to be kept", () =>
    query(f.localDb(name), "SELECT position AS n FROM mls").n === before);
  await f.killLocal(name);
  await f.page.evaluate(() => {
    window.queued = session.echo.say("old open").then(() => "completed", error => error.message);
  });
  await until("an old-session frame to be kept while the machine is off", () => stats(f,0).last > before);
  await f.startLocal(name,true);
  const ending = await f.page.evaluate(async () => {
    try { while (!(await stream.next()).done) {} return "completed"; }
    catch (error) { return error.message; }
  });
  assert.match(ending, /outcome unknown/i);
  assert.match(await f.page.evaluate(() => queued), /outcome unknown/i);
  await connect(f.page);
  const reply = await f.page.evaluate(() => session.echo.say("after restart"));
  assert.equal(reply.text,"after restart");
  const log = await events(f);
  assert.equal(log.filter(e => e === "count").length,1, "running stream reopened after SIGKILL");
  assert.equal(log.filter(e => e === "say").length,1, "an open from the old connection ran");
});

test("a reader receives every large item across the relay entry and retention limits", {timeout:180000}, async t => {
  const f = await paired(t);
  // Hold a real ciphertext before the sealed channel can process it. A fast
  // native producer must leave it in retention until this reader can continue.
  await f.page.evaluate(async () => {
    const {OutboxClient} = await import("/outbox.plexus.js");
    const watch = OutboxClient.prototype.watch;
    OutboxClient.prototype.watch = async function* (...args) {
      for await (const row of watch.apply(this,args)) {
        if (row.sealed.length > 32768 && !window.slowed) {
          window.slowed = true;
          await new Promise(resolve => { window.resumeLarge = resolve; });
        }
        yield row;
      }
    };
  });
  await connect(f.page);
  await f.page.evaluate(() => {
    window.result = (async () => {
      const text = "x".repeat(1024 * 1024 + 128);
      const indices = [];
      for await (const item of session.echo.count(18,text)) {
        if (item.text !== text) throw Error("fragmented value changed");
        indices.push(item.index);
      }
      return indices;
    })();
    result.catch(() => {});
  });
  await f.page.waitForFunction(() => window.slowed);
  const stoppedAt = await stableOutbox(f);
  assert.ok(stats(f,1).total < 16*MiB, "outbox overran a blocked reader");
  await delay(400);
  assert.equal(stats(f,1).last,stoppedAt);
  await f.page.evaluate(() => resumeLarge());
  assert.deepEqual(await f.page.evaluate(() => result),Array.from({length:18},(_,i) => i+1));
  const out = stats(f,1), inbox = stats(f,0);
  assert.ok(out.total > 16*MiB && out.first > 1, "actual retention must have evicted earlier entries");
  assert.ok(out.bytes <= 16*MiB, "retained outbox exceeds the byte budget");
  assert.ok(inbox.total > MiB, "the call's large argument did not cross the inbox");
  assert.ok(inbox.largest <= MiB && out.largest <= MiB, "a stored entry exceeds the real limit");
});

test("unsealed input and MLS ciphertext replayed at fresh offsets open no call", {timeout:60000}, async t => {
  const f = await paired(t);
  await connect(f.page);
  const start = stats(f,0).last;
  assert.equal((await f.page.evaluate(() => session.echo.say("once"))).text,"once");
  const captured = entries(f.dir,name).filter(row => row.direction === 0 && row.offset > start);
  assert.ok(captured.length, "need the sealed frames of a successful call");
  const forged = await f.page.evaluate(async ({name,user}) => {
    const {Codec,Kind} = await import("/plexus-rt.js");
    const open = (await Codec.load()).write(100,Kind.open,["echo.say",{text:"forged"}]);
    await testRelay.send(name,open);
    // Give an independent group the real group's ID and leaf identities.
    // Its signed private message authenticates with its own host's state.
    const {Client} = await import("/pkg/plexus_mls_browser.js");
    const {DeviceStore} = await import("/storage.js");
    const {decode} = await import("/pairing.js");
    const {group,identity} = await new DeviceStore(user,name).run((_endpoint,s) =>
      ({result:{group:decode(s.group),identity:decode(s.identity)}}));
    const hostId = new TextEncoder().encode("relay");
    const host = new Client(hostId), outsider = new Client(identity);
    try {
      const welcome = host.invite_destination(group,identity,outsider.key(),outsider.key_package());
      outsider.join_destination(group,hostId,host.key(),welcome);
      const sealed = outsider.seal_bytes(open);
      const opened = host.open_at(sealed,1n);
      if (!opened.every((b,i) => open[i] === b) || opened.length !== open.length)
        throw Error("invalid independent MLS control");
      return Number(await testRelay.send(name,sealed));
    } finally { host.free(); outsider.free(); }
  }, {name,user:f.person});
  // The service deduplicates an ordinary retry. Model a dishonest log that
  // returns the real old ciphertext again at a new offset. Each distinct
  // carrier goes through the public API and wakes the real delivery task.
  const db = new DatabaseSync(join(f.dir,"relay.db"), {timeout: 5000});
  let last = forged;
  try {
    for (const row of captured) {
      const carrier = randomBytes(32);
      db.exec(`CREATE TRIGGER replay_at_next_offset AFTER INSERT ON entries
        WHEN NEW.direction=0 AND NEW.sealed=x'${carrier.toString("hex")}'
        BEGIN UPDATE entries SET sealed=x'${row.sealed.toString("hex")}'
        WHERE admission=NEW.admission AND direction=0 AND offset=NEW.offset; END`);
      last = await f.page.evaluate(async ({name,bytes}) => Number(await testRelay.send(name,Uint8Array.from(bytes))),
        {name,bytes:Array.from(carrier)});
      assert.ok(last > row.offset);
      db.exec("DROP TRIGGER replay_at_next_offset");
    }
  } finally { db.close(); }
  await until("local relay to consume the forged and replayed entries", () =>
    query(f.localDb(name), "SELECT position AS n FROM mls").n >= last);
  assert.equal((await f.page.evaluate(() => session.echo.say("still valid"))).text,"still valid");
  assert.equal((await events(f)).filter(e => e === "say").length,2,
    "an injected entry opened a call in the local activation");
});

test("paired Chromium sequential echo.say latency and calls per second", {timeout:90000}, async t => {
  const f = await paired(t);
  await connect(f.page);
  const {samples,elapsed} = await f.page.evaluate(async () => {
    await session.echo.say("warmup");
    const samples = [];
    const start = performance.now();
    for (let i=0; i<25; i++) {
      const text = "ping-" + i;
      const sent = performance.now();
      const reply = await session.echo.say(text);
      samples.push(performance.now()-sent);
      if (reply.text !== text) throw Error("incorrect measured call result");
    }
    return {samples,elapsed:performance.now()-start};
  });
  samples.sort((a,b) => a-b);
  t.diagnostic(`25 sequential sealed calls: median ${samples[12].toFixed(1)} ms, p95 ${samples[23].toFixed(1)} ms, ${(25000/elapsed).toFixed(2)} calls/s (${elapsed.toFixed(1)} ms total).`);
});

test("a replay in the outbox ends the call unknown and a new channel passes its offset", {timeout:60000}, async t => {
  const f = await paired(t);
  await connect(f.page);
  await f.page.evaluate(() => session.echo.say("control"));
  const last = await stableOutbox(f);
  const db = new DatabaseSync(join(f.dir, "relay.db"), {timeout: 5000});
  try {
    // The untrusted store substitutes the session's already-consumed READY
    // ciphertext at the next genuine outbox offset.
    db.exec(`CREATE TRIGGER corrupt_receipt AFTER INSERT ON entries
      WHEN NEW.direction=1 AND NEW.offset=${last + 1}
      BEGIN UPDATE entries SET sealed=(SELECT sealed FROM entries
        WHERE admission=NEW.admission AND direction=1 AND offset=2)
        WHERE admission=NEW.admission AND direction=1 AND offset=NEW.offset; END`);
    await assert.rejects(f.page.evaluate(() => session.echo.say("interrupted")), /outcome unknown.*MLS authentication/i);
    await f.page.evaluate(() => session.close());
    await connect(f.page);
    assert.equal((await f.page.evaluate(() => session.echo.say("new channel"))).text, "new channel");
  } finally { db.close(); }
});

test("a same-turn burst shares one sealed batch and replies retain their callers", {timeout:30000}, async t => {
  const f = await paired(t);
  await connect(f.page);
  const { packets, replies, caller } = await f.page.evaluate(async () => {
    const {Client} = await import("/pkg/plexus_mls_browser.js");
    const {caller} = await session.echo.say("warm");
    const packets = [];
    const seal = Client.prototype.seal_bytes;
    Client.prototype.seal_bytes = function (bytes) {
      if (bytes[0] === 255 && (bytes[4] === 3 || bytes[4] === 7)) packets.push(bytes[4]);
      return seal.call(this, bytes);
    };
    try {
      const replies = await Promise.all(Array.from({length:12}, (_,i) => session.echo.say("burst-" + i)));
      return {packets, replies, caller};
    } finally {
      Client.prototype.seal_bytes = seal;
    }
  });
  assert.deepEqual(replies, Array.from({length:12}, (_,i) => ({text:"burst-" + i, caller})));
  assert.deepEqual(packets, [7]);
});
