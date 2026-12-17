// Run after building browser/dist, relay and the debug-only check-service.
import assert from "node:assert/strict";
import { createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { DatabaseSync } from "node:sqlite";
import { join } from "node:path";
import test from "node:test";
import { fixture } from "./fixture.mjs";
import { artifacts, entries, inspectMarks, checkPath } from "./evidence.mjs";
import { checkNonmember } from "./nonmember.mjs";

const decode = value => Buffer.from(value, "base64url");
const tokenData = token => JSON.parse(decode(token.slice("relay1.".length)));
const marker = () => "relay-mark-" + randomBytes(24).toString("base64url");
async function deadline(promise, label, ms = 30000) {
  const timer = AbortSignal.timeout(ms);
  return Promise.race([promise, new Promise((_, reject) =>
    timer.addEventListener("abort", () => reject(Error("timed out: " + label)), {once:true}))]);
}

async function take(page, count) {
  return deadline(page.evaluate(async count => {
    const rows = [];
    const controller = new AbortController();
    try {
      for await (const row of device.follow(controller.signal)) {
        rows.push({text:row.text, offset:Number(row.offset), at:Number(row.at),
          sealed:Uint8Array.from(row.sealed).toBase64(), direction:row.direction});
        if (rows.length === count) break;
      }
    } finally { controller.abort(); }
    return rows;
  }, count), "waiting for " + count + " Echo replies", 90000);
}

test("real pairing, Echo, 100 sends, and inspection of the untrusted relay", async t => {
  const f = await fixture(t);
  const name = "laptop";
  const token = await f.local(name);
  const invite = tokenData(token);
  const d = await f.device(name);
  const {page} = d;
  await t.test("first device: one registration, hello opened from Echo", async () => {
    await deadline(d.pair(token), "first Welcome");
    assert.deepEqual(await page.evaluate(() => ceremonies), {create:1,get:0});
    const {credentials} = await d.cdp.send("WebAuthn.getCredentials", {authenticatorId:d.authenticatorId});
    assert.equal(credentials.length, 1);
    await page.evaluate(() => device.send("hello"));
    const [reply] = await take(page,1);
    assert.equal(reply.text, "hello");
    const wire = entries(f.dir,name).find(r => r.direction === 1 && r.offset === reply.offset);
    assert.equal(reply.sealed, wire.sealed.toString("base64"));
    assert.equal(reply.at, wire.at);
    assert.equal(reply.direction, "outbox");
  });
  const marks = Array.from({length:20}, marker);
  const prompts = [...marks, ...Array.from({length:80}, (_,n) => "message " + n)];
  let replies;
  await t.test("a hundred messages with no further touch", async () => {
    await d.cdp.send("WebAuthn.setAutomaticPresenceSimulation",
      {authenticatorId:d.authenticatorId, enabled:false});
    await deadline(page.evaluate(async prompts => {
      for (const text of prompts) await device.send(text);
    }, prompts), "100 application sends", 90000);
    replies = await take(page,100);
    assert.deepEqual(replies.map(row => row.text), prompts);
    assert.deepEqual(await page.evaluate(() => ceremonies), {create:1,get:0});
  });
  const encrypted = entries(f.dir,name);
  // One pairing payload and one Welcome, then hello and the 100 messages.
  assert.deepEqual([0,1].map(dir => encrypted.filter(row => row.direction === dir).length), [102,102]);
  await t.test("a non-member holding the relay files and service key opens no entry", async () => {
    const result = await checkNonmember({dir:f.dir, logPath:f.logPath, keyPath:f.keyPath, destination:name,
      group:invite.group, mlsKey:invite.mlsKey, fingerprint:invite.fingerprint});
    assert.deepEqual(result, {applications:202, welcomes:1, pairRequests:1});
    t.diagnostic("Non-member refused one pairing request, one Welcome and 202 MLS applications.");
  });
  await t.test("20 marked messages each way are absent; deliberate clear control is visible", async () => {
    const clear = marker();
    await page.evaluate(async ({clear, name}) => {
      await testRelay.send(name,new TextEncoder().encode(clear));
    }, {clear,name});
    await f.stopService();
    const {stores,links,counts} = artifacts(f.dir,f.logPath);
    inspectMarks(stores, [...marks, decode(invite.secret), token], clear);
    checkPath(encrypted,links);
    for (let i = 0; i < marks.length; i++) {
      const reply = replies[i];
      const back = encrypted.find(e => e.direction === 1 && e.offset === reply.offset);
      const sent = encrypted.find(e => e.direction === 0 && e.offset === i + 3);
      assert.equal(back.sealed.toString("base64"),reply.sealed);
      assert.notDeepEqual(sent.sealed,back.sealed,"Echo must encrypt independently on return");
    }
    t.diagnostic("No marked message or pairing secret found; clear control found in database, log and frames.");
    t.diagnostic("Plexus frames searched: " + JSON.stringify(counts));
  });
});

test("aborted open restores the ratchet; committed text survives reload before display", async t => {
  const f = await fixture(t);
  const name = "recovery";
  const token = await f.local(name);
  const d = await f.device(name);
  await deadline(d.pair(token), "recovery fixture Welcome");
  const text = marker();
  await d.page.evaluate(text => device.send(text),text);
  await d.page.evaluate(() => {
    for (const method of ["put","add"]) {
      const saved = IDBObjectStore.prototype[method];
      IDBObjectStore.prototype[method] = function (...args) {
        const req = saved.apply(this,args);
        if (this.name === "messages" && !window.didAbort) {
          window.didAbort = true;
          this.transaction.abort();
        }
        return req;
      };
    }
  });
  await assert.rejects(take(d.page,1), /abort|transaction/i);
  assert.equal(await d.page.evaluate(() => window.didAbort), true);
  await d.load();
  assert.equal(await d.page.evaluate(async () => (await device.history()).some(r => r.direction === "outbox")), false);
  // The consumer exits without displaying the yielded message.
  await take(d.page,1);
  await d.load();
  const recovered = await d.page.evaluate(async () => (await device.history())
    .filter(r => r.direction === "outbox").map(r => r.text));
  assert.deepEqual(recovered,[text]);
  const rows = await d.page.evaluate(async () => {
    const result = req => new Promise((ok,fail) => {
      req.onsuccess = () => ok(req.result);
      req.onerror = () => fail(req.error);
    });
    const db = await result(indexedDB.open("simple-relay-device-v1"));
    try {
      const tx = db.transaction(["state","messages"]);
      const [states,messages] = await Promise.all(["state","messages"].map(
        name => result(tx.objectStore(name).getAll())));
      return [...states,...messages].map(row => ({
        fields:Object.keys(row).sort(), iv:row.iv.length,
        extractable:row.key?.extractable, data:new Uint8Array(row.data).toBase64(),
      }));
    } finally { db.close(); }
  });
  assert.equal(rows.length,3);
  assert.equal(rows[0].extractable,false);
  for (const [i,row] of rows.entries()) {
    assert.deepEqual(row.fields,i === 0 ? ["data","iv","key"] : ["data","iv"]);
    assert.equal(row.iv,24);
    const bytes = Buffer.from(row.data,"base64");
    assert.ok(bytes.length > Buffer.byteLength(text));
    assert.ok(!bytes.includes(Buffer.from(text)),"opened text visible in IndexedDB");
  }
});

test("substituted MLS key and targeted rogue Welcome are refused", async t => {
  const f = await fixture(t);
  const name = "substitute";
  const token = await f.local(name, false);
  const invite = tokenData(token);
  const d = await f.device(name);
  const forged = {...invite, mlsKey:randomBytes(32).toString("base64url")};
  await assert.rejects(deadline(d.pair("relay1." + Buffer.from(JSON.stringify(forged)).toString("base64url")),
    "fingerprint check"), /fingerprint|pin/i);
  assert.deepEqual(await d.page.evaluate(() => ceremonies), {create:0,get:0});

  // Give the forger the device's public KeyPackage so this is a valid Welcome
  // for this exact device and group, even though the service normally lacks it.
  const paired = deadline(d.pair(token),"refusing rogue Welcome");
  const rejected = assert.rejects(paired, /pin|sender|welcome|identity/i);
  let request;
  for (let i=0; i<100 && !request; i++) {
    request = entries(f.dir,name)[0]?.sealed;
    if (!request) await delay(50);
  }
  assert.ok(request, "missing enrollment");
  assert.equal(request.subarray(0,4).toString(),"RLP2");
  const k = hkdfSync("sha256",decode(invite.secret),decode(invite.fingerprint),"simple-relay/pair/v1",32);
  const aes = createDecipheriv("aes-256-gcm",k,request.subarray(4,16));
  aes.setAAD(decode(invite.group));
  aes.setAuthTag(request.subarray(-16));
  const offer = JSON.parse(Buffer.concat([aes.update(request.subarray(16,-16)),aes.final()]));
  const rogue = await d.page.evaluate(async ({group,identity,deviceKey,keyPackage}) => {
    const {default:init, Client} = await import("/pkg/plexus_mls_browser.js");
    await init();
    const decode = s => Uint8Array.fromBase64(s,{alphabet:"base64url"});
    const forger = new Client(new TextEncoder().encode("relay"));
    try {
      return Array.from(forger.invite_destination(decode(group), decode(identity), decode(deviceKey), decode(keyPackage)));
    } finally { forger.free(); }
  }, {group:invite.group, identity:offer.identity, deviceKey:offer.deviceKey, keyPackage:offer.keyPackage});
  const db = new DatabaseSync(join(f.dir,"relay.db"));
  try {
    db.prepare(`INSERT INTO entries(admission,direction,offset,at,byte_start,sealed)
      SELECT id,1,1,unixepoch(),0,? FROM admissions WHERE destination=?`).run(Buffer.from(rogue),name);
  } finally { db.close(); }
  await rejected;
  await d.load();
  await assert.rejects(d.page.evaluate(() => device.send("must have no group")), /pair|group|state|joined/i);
});

test("lost send reply retries identical bytes; retention gap resumes at first survivor", async t => {
  const f = await fixture(t);
  const name = "retry";
  const token = await f.local(name);
  const d = await f.device(name);
  await deadline(d.pair(token),"retry fixture Welcome");
  const text = marker();
  await d.page.evaluate(() => {
    const proto = Object.getPrototypeOf(testRelay);
    const send = proto.send;
    proto.send = async function (...args) {
      await send.apply(this,args);
      throw Error("simulated lost acknowledgement");
    };
  });
  await assert.rejects(d.page.evaluate(text => device.send(text),text), /simulated lost acknowledgement/);
  const first = entries(f.dir,name).filter(row => row.direction === 0 && row.offset === 2);
  assert.equal(first.length,1);
  await d.load();
  const retry = await d.page.evaluate(async () => {
    const row = await device.flush();
    return {offset:Number(row.offset),sealed:row.sealed.toBase64()};
  });
  assert.deepEqual(retry,{offset:2,sealed:first[0].sealed.toString("base64")});
  assert.equal(entries(f.dir,name).filter(row => row.direction === 0).length,2);
  assert.equal((await take(d.page,1))[0].text,text);
  await d.page.evaluate(async () => { await device.send("too old"); await device.send("survives"); });
  await deadline((async () => {
    while (!entries(f.dir,name).some(row => row.direction === 1 && row.offset === 4)) await delay(30);
  })(),"durable Echo before retention");
  const db = new DatabaseSync(join(f.dir,"relay.db"));
  try {
    // Advance the age of these fixture rows; the service performs actual expiry on read.
    db.prepare("UPDATE entries SET at=0 WHERE direction=1 AND offset<=3").run();
  } finally { db.close(); }
  const gap = await deadline(d.page.evaluate(async () => {
    try { await device.follow()[Symbol.asyncIterator]().next(); }
    catch (error) {
      const {RelayGap} = await import("/relay.js");
      if (error instanceof RelayGap) return [Number(error.after),Number(error.first)];
      throw error;
    }
  }),"retention gap");
  assert.deepEqual(gap,[2,4]);
  await d.load();
  const [survivor] = await take(d.page,1);
  assert.deepEqual([survivor.offset,survivor.text],[4,"survives"]);
});

test("fresh registrations under a spent or locally expired secret create no membership", async t => {
  const f = await fixture(t);
  for (const name of ["spent","expired"]) {
    const token = await f.local(name);
    const first = await f.device(name);
    const local = new DatabaseSync(f.localDb(name));
    try {
      if (name === "spent") await deadline(first.pair(token),"owner registration");
      else local.prepare("UPDATE pairing SET expires=unixepoch()-1").run();
      const {state,credential} = local.prepare("SELECT endpoint AS state,credential FROM mls, pairing").get();
      assert.equal(credential !== null, name === "spent");
      const fresh = await f.device(name);
      const accepted = await fresh.page.evaluate(async ({token,name}) => {
        const {invitation,registration} = await import("/pairing.js");
        const {Client} = await import("/pkg/plexus_mls_browser.js");
        const invite = await invitation(token,name);
        if (name === "expired") await testRelay.accept(name,invite.key);
        const identity = crypto.getRandomValues(new Uint8Array(32));
        const member = new Client(identity);
        try {
          const packet = await registration(invite,identity,member.key(),member.key_package());
          return Number(await testRelay.send(name,packet));
        } finally { member.free(); }
      }, {token,name});
      assert.equal(accepted,name === "spent" ? 2 : 1);
      for (let attempt=0; attempt<200; attempt++) {
        const row = local.prepare("SELECT position AS delivered FROM mls").get();
        if (row.delivered === accepted) break;
        await delay(25);
      }
      assert.equal(local.prepare("SELECT position AS delivered FROM mls").get().delivered,accepted);
      const after = local.prepare("SELECT endpoint AS state, credential, secret IS NULL AS spent FROM mls, pairing").get();
      // Never print private endpoint state or credential even on a failed comparison.
      assert.ok(Buffer.from(after.state).equals(state),"MLS snapshot changed");
      assert.ok(credential ? Buffer.from(after.credential).equals(credential) : after.credential === null,
        "credential changed");
      assert.equal(after.spent,1);
      assert.equal(entries(f.dir,name).filter(row => row.direction === 1).length,name === "spent" ? 1 : 0);
    } finally { local.close(); }
  }
});
