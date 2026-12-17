// PASSKEY-4: a further browser joins a machine on its enrolled passkey and the
// machine's card; the relay cannot stand in as the machine; an earlier page's
// pairing request is told to reload; a first pairing confirmed at the machine.
// PASSKEY-6: another device's message offered as the machine's shows nowhere.
// Run after building browser/dist, relay and the debug-only check-service.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { DatabaseSync } from "node:sqlite";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import test from "node:test";
import { entries } from "./evidence.mjs";
import { fixture } from "./fixture.mjs";

const run = promisify(execFile);
const bin = resolve(import.meta.dirname, "../target/debug");
const decode = value => Buffer.from(value, "base64url");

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
        rows.push({text:row.text, offset:Number(row.offset)});
        if (rows.length === count) break;
      }
    } finally { controller.abort(); }
    return rows;
  }, count), "waiting for " + count + " Echo replies", 60000);
}

/** The newest entry of a log that starts with `prefix` (and `when` holds). */
async function awaitEntry(f, name, direction, prefix, when = () => true) {
  return deadline((async () => {
    for (;;) {
      const found = entries(f.dir, name).filter(row => row.direction === direction &&
        row.sealed.subarray(0, 4).toString() === prefix && when(row.sealed)).at(-1);
      if (found) return found;
      await delay(50);
    }
  })(), "a " + prefix + " entry");
}

/** What the relay can do to the machine's outbox: append anything, as its store appends. */
function appendToOutbox(f, name, sealed) {
  const db = new DatabaseSync(join(f.dir, "relay.db"));
  try {
    db.exec("BEGIN IMMEDIATE");
    const {id} = db.prepare("SELECT id FROM admissions WHERE destination=?").get(name);
    const {offset} = db.prepare(`INSERT INTO receipts(admission,direction,offset,digest)
      SELECT ?, 1, coalesce(max(offset),0)+1, ? FROM receipts WHERE admission=? AND direction=1 RETURNING offset`)
      .get(id, createHash("sha256").update(sealed).digest(), id);
    const {start} = db.prepare(`SELECT coalesce(max(byte_start+length(sealed)),0) AS start FROM entries
      WHERE admission=? AND direction=1`).get(id);
    db.prepare(`INSERT INTO entries(admission,direction,offset,at,byte_start,sealed) VALUES(?,1,?,unixepoch(),?,?)`)
      .run(id, offset, start, sealed);
    db.exec("COMMIT");
  } finally { db.close(); }
}

/** The first pairing's passkey, given to another browser's authenticator, as a synced passkey or a moved key is. */
async function sharePasskey(from, to) {
  const {credentials} = await from.cdp.send("WebAuthn.getCredentials", {authenticatorId:from.authenticatorId});
  assert.equal(credentials.length, 1);
  await to.cdp.send("WebAuthn.addCredential", {authenticatorId:to.authenticatorId, credential:credentials[0]});
}

async function devices(f, name) {
  const dir = f.localDir(name);
  const {stdout} = await run(join(bin, "relay"), ["devices","--data",dir,"--key-file",join(dir,"local.key")]);
  return stdout.trim().split("\n").filter(Boolean).sort();
}

test("a second browser joins with the card and a touch; both open the next message, the second none before", {timeout:120000}, async t => {
  const f = await fixture(t);
  const name = "laptop";
  const token = await f.local(name);
  const a = await f.device(name);
  await deadline(a.pair(token), "first pairing");
  await a.page.evaluate(() => device.send("before the join"));
  assert.equal((await take(a.page, 1))[0].text, "before the join");

  // The card, from the machine and from the paired page: the same string.
  const card = await f.card(name);
  assert.match(card, /^relaycard1\.[A-Za-z0-9_-]+$/);
  assert.equal(await a.page.evaluate(() => device.card()), card);
  const invite = JSON.parse(decode(token.slice("relay1.".length)));
  const parsed = await a.page.evaluate(async card => (await import("/pairing.js")).parseCard(card), card);
  assert.deepEqual(parsed, {key:invite.key, mlsKey:invite.mlsKey, group:invite.group, name});

  const b = await f.device(name);
  await sharePasskey(a, b);
  await deadline(b.page.evaluate(card => device.join(card), card), "second join", 60000);
  assert.deepEqual(await b.page.evaluate(() => ceremonies), {create:0, get:1});
  const ask = await awaitEntry(f, name, 0, "RLA1");
  const challenge = await awaitEntry(f, name, 1, "RLC1");
  assert.ok(challenge.sealed.subarray(4, 36).equals(ask.sealed.subarray(4, 36)), "the challenge names the asking key");

  // Both open the next message; the second opened nothing sent before it joined.
  await a.page.evaluate(() => device.send("after the join"));
  assert.equal((await take(a.page, 1))[0].text, "after the join");
  assert.equal((await take(b.page, 1))[0].text, "after the join");
  assert.deepEqual((await b.page.evaluate(() => device.history())).map(row => row.text), ["after the join"]);

  // PASSKEY-6: the relay copies A's sealed inbox entry into the outbox both
  // read. It opens on B (A is a member), but A sealed it, not the machine:
  // neither shows it, each counts it, and the machine's replies still show.
  const copied = await a.page.evaluate(async () => (await device.send("only from a")).sealed.toBase64());
  appendToOutbox(f, name, Buffer.from(copied, "base64"));
  await a.page.evaluate(() => device.send("then the machine"));
  for (const d of [a, b]) {
    assert.deepEqual((await take(d.page, 2)).map(row => row.text), ["only from a", "then the machine"]);
    assert.equal(await d.page.evaluate(() => device.dropped()), 1);
  }
  assert.deepEqual((await b.page.evaluate(() => device.history())).map(row => row.text),
    ["after the join", "only from a", "then the machine"]);

  // Two devices at once: each answered its own key, each a row of its own.
  for (const d of [a, b]) await d.page.evaluate(async () => { window.session = await device.connect(); });
  const replies = await deadline(Promise.all([a, b].map(d => d.page.evaluate(() => session.echo.say("who")))),
    "two calls at once");
  const [ak, bk] = replies.map(reply => reply.caller);
  assert.notEqual(ak, bk);
  assert.deepEqual(await devices(f, name), [ak, bk].sort());

  // `relay remove` takes one out; the other keeps working.
  const dir = f.localDir(name);
  await run(join(bin, "relay"), ["remove", bk, "--data", dir, "--key-file", join(dir, "local.key")]);
  assert.deepEqual(await devices(f, name), [ak]);
  assert.equal((await a.page.evaluate(() => session.echo.say("still here"))).caller, ak);
  const gone = await deadline(b.page.evaluate(() => session.echo.say("removed?").then(
    reply => "answered " + reply.caller, error => "refused: " + error.message)), "the removed call");
  assert.match(gone, /^refused/);
  assert.equal((await a.page.evaluate(() => session.echo.say("and again"))).caller, ak);
});

test("the relay standing in as the machine: its challenge and its Welcome are refused", {timeout:120000}, async t => {
  const f = await fixture(t);
  const name = "laptop";
  const token = await f.local(name);
  const a = await f.device(name);
  await deadline(a.pair(token), "first pairing");
  const card = await f.card(name);
  const {group} = await a.page.evaluate(async card => (await import("/pairing.js")).parseCard(card), card);

  // The machine is away; the relay answers the ask with a challenge of its own.
  await f.killLocal(name);
  const c = await f.device(name);
  await sharePasskey(a, c);
  const joining = c.page.evaluate(card => device.join(card).then(() => "joined", error => "refused: " + error.message), card);
  const ask = await awaitEntry(f, name, 0, "RLA1");
  const relay = generateKeyPairSync("ed25519");
  const expires = Buffer.alloc(8);
  expires.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000) + 300));
  const credential = Buffer.from("anything");
  const length = Buffer.alloc(2);
  length.writeUInt16BE(credential.length);
  const body = Buffer.concat([ask.sealed.subarray(4, 36), randomBytes(32), expires, length, credential]);
  const groupBytes = decode(group);
  const signed = Buffer.concat([Buffer.from("simple-relay/challenge/1"), Buffer.from([0, groupBytes.length]), groupBytes, body]);
  appendToOutbox(f, name, Buffer.concat([Buffer.from("RLC1"), body, sign(null, signed, relay.privateKey)]));
  assert.match(await deadline(joining, "the forged challenge"), /^refused: .*not signed by the machine on the card/);
  assert.deepEqual(await c.page.evaluate(() => ceremonies), {create:0, get:0}, "touched for the relay's challenge");

  // The machine's own challenge for a third browser, then the machine away:
  // the relay answers the join with a Welcome of its own.
  await f.startLocal(name);
  const d = await f.device(name);
  await sharePasskey(a, d);
  await d.page.evaluate(() => {
    const get = navigator.credentials.get.bind(navigator.credentials);
    window.gate = Promise.withResolvers();
    navigator.credentials.get = async options => { await window.gate.promise; return get(options); };
  });
  const second = d.page.evaluate(card => device.join(card).then(() => "joined", error => "refused: " + error.message), card);
  const theirs = await awaitEntry(f, name, 0, "RLA1", sealed => !sealed.equals(ask.sealed));
  const key = theirs.sealed.subarray(4, 36);
  await awaitEntry(f, name, 1, "RLC1", sealed => sealed.subarray(4, 36).equals(key));
  await f.killLocal(name);
  await d.page.evaluate(() => window.gate.resolve());
  const joinRecord = (await awaitEntry(f, name, 0, "RLJ1")).sealed;
  const packageLength = joinRecord.readUInt32BE(36);
  const keyPackage = joinRecord.subarray(40, 40 + packageLength);
  const rogue = await a.page.evaluate(async ({group, identity, key, keyPackage}) => {
    const {default:init, Client} = await import("/pkg/plexus_mls_browser.js");
    await init();
    const bytes = s => Uint8Array.fromBase64(s);
    const forger = new Client(new TextEncoder().encode("relay"));
    try {
      return forger.invite_destination(Uint8Array.fromBase64(group, {alphabet:"base64url"}), bytes(identity),
        bytes(key), bytes(keyPackage)).toBase64();
    } finally { forger.free(); }
  }, {group, identity:theirs.sealed.subarray(36).toString("base64"), key:key.toString("base64"),
    keyPackage:keyPackage.toString("base64")});
  appendToOutbox(f, name, Buffer.from(rogue, "base64"));
  assert.match(await deadline(second, "the forged Welcome"), /^refused: .*Welcome not signed by the machine on the card/);
  await assert.rejects(d.page.evaluate(() => device.send("no group")), /joined/);
});

test("an earlier page's pairing request is answered with the reload record, and the page pairs again", {timeout:90000}, async t => {
  const f = await fixture(t);
  const name = "reload";
  const token = await f.local(name);
  const d = await f.device(name);
  // What a page of the build before left in its store: an `RLP1` request.
  const request = await d.page.evaluate(async ({token, name, person}) => {
    const {invitation, encode} = await import("/pairing.js");
    const {DeviceStore} = await import("/storage.js");
    const invite = await invitation(token, name);
    await testRelay.accept(name, invite.key);
    const request = new Uint8Array([...new TextEncoder().encode("RLP1"), ...crypto.getRandomValues(new Uint8Array(80))]);
    await new DeviceStore(person, name).run((_client, s) => {
      Object.assign(s, {group:invite.group, mlsKey:invite.mlsKey, admissionKey:invite.key, admitted:true,
        request:encode(request), requestId:"earlier", expires:invite.expires});
      return {result:undefined, save:true};
    });
    return request.toBase64();
  }, {token, name, person:f.person});
  const outcome = await deadline(d.page.evaluate(() => device.resumePair().then(() => "paired", error => error.message)),
    "the reload record");
  assert.match(outcome, /earlier version/);
  const reload = await awaitEntry(f, name, 1, "RLR1");
  assert.ok(reload.sealed.subarray(4).equals(createHash("sha256").update(Buffer.from(request, "base64")).digest()));
  // The invitation is not spent by it: the page pairs on the new version.
  await deadline(d.pair(token), "pairing again");
  await d.page.evaluate(() => device.send("paired anew"));
  assert.equal((await take(d.page, 1))[0].text, "paired anew");
});

test("a first pairing confirmed at the machine: the same fingerprint, added only on the keystroke", {timeout:90000}, async t => {
  const f = await fixture(t);
  const name = "confirm";
  const token = await f.local(name, false);
  const machine = await f.startLocal(name, false, true);
  const said = createInterface({input:machine.stdout})[Symbol.asyncIterator]();
  const d = await f.device(name);
  await d.page.evaluate(token => {
    window.paired = device.pair(token, undefined, fingerprint => { window.shown = fingerprint; })
      .then(() => "paired", error => "refused: " + error.message);
  }, token);
  let shown;
  while (!shown) {
    const line = await deadline(said.next(), "the machine's prompt");
    assert.ok(!line.done, "the machine said nothing");
    shown = line.value.match(/\b[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}\b/)?.[0];
  }
  assert.equal(await d.page.evaluate(() => window.shown), shown);
  await delay(1000);
  assert.equal(await d.page.evaluate(() => Promise.race([window.paired, Promise.resolve("waiting")])), "waiting");
  assert.deepEqual(await devices(f, name), []);
  machine.stdin.write("y\n");
  assert.equal(await deadline(d.page.evaluate(() => window.paired), "the Welcome"), "paired");
  assert.equal((await devices(f, name)).length, 1);
  await d.page.evaluate(() => device.send("confirmed"));
  assert.equal((await take(d.page, 1))[0].text, "confirmed");
});

test("named local approvals register separate passkeys and survive removal of the first device", {timeout:90000}, async t => {
  const f = await fixture(t);
  const name = "workstation";
  const token = await f.local(name);
  const dir = f.localDir(name);
  const a = await f.device(name);
  await deadline(a.page.evaluate(token => device.pair(token, undefined, undefined, "Desk"), token), "named first pairing");
  const card = await f.card(name);
  const {stdout} = await run(join(bin, "relay"), ["approve-join", "--data", dir]);
  const grant = JSON.parse(stdout);
  assert.equal(grant.card, card);
  assert.equal(decode(grant.secret).length, 32);
  assert.ok(grant.expires > Date.now() / 1000);
  const b = await f.device(name);
  await deadline(b.page.evaluate(({card, secret}) => device.join(card, undefined, {name:"Phone", secret}), grant),
    "new passkey without original");
  assert.deepEqual(await b.page.evaluate(() => ceremonies), {create:1, get:0});
  assert.equal(await b.page.evaluate(() => device.card()), card);
  const [first, second] = await Promise.all([a,b].map(d => deadline(d.page.evaluate(async () => {
    window.session = await device.connect();
    return (await session.echo.say("who")).caller;
  }), "device identity")));
  assert.notEqual(first, second);
  assert.deepEqual(await devices(f,name), [first + "\tDesk", second + "\tPhone"].sort());
  await run(join(bin, "relay"), ["remove", "Desk", "--data", dir, "--key-file", join(dir, "local.key")]);
  assert.deepEqual(await devices(f,name), [second + "\tPhone"]);
  assert.equal((await b.page.evaluate(() => session.echo.say("still here"))).caller, second);
  const c = await f.device(name);
  await sharePasskey(a,c);
  const attempt = c.page.evaluate(card => device.join(card, AbortSignal.timeout(3500)).then(
    () => "joined", () => "rejected"), card);
  await awaitEntry(f,name,0,"RLJ1");
  assert.equal(await attempt, "rejected");
  assert.deepEqual(await devices(f,name), [second + "\tPhone"]);
  const audit = async () => (await run(join(bin,"relay"),["audit","--data",dir,"--key-file",join(dir,"local.key")])).stdout;
  const before = await audit();
  for (const key of [first,second]) {
    assert.ok(before.includes(key+"\tregister\tallowed"));
    assert.ok(before.includes(key+"\tsession\tallowed"));
  }
  assert.ok(before.includes(first+"\tremove\trevoked"));
  for (const line of before.trim().split("\n")) {
    assert.match(line,/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\tkey:[a-f0-9]{64}\t(register|session|remove)\t(allowed|revoked|denied)$/);
  }
  await f.killLocal(name);
  await f.startLocal(name);
  await deadline((async()=>{ for (;;) { try { await devices(f,name); return; } catch (error) { if (!error.stderr?.includes("Connection refused")) throw error; await new Promise(r=>setTimeout(r,50)); } } })(),"owner socket ready",3000);
  assert.equal(await audit(),before);
  // Lost browser recovery uses a separate host approval and a new browser
  // identity. The replacement cannot resurrect the original passkey or key.
  const replacement=await f.device(name);
  const approval=JSON.parse((await run(join(bin,"relay"),["approve-join","--data",dir])).stdout);
  await deadline(replacement.page.evaluate(({card,secret})=>
    device.join(card,undefined,{name:"Replacement",secret}),approval),"trusted computer recovery");
  const recovered=await replacement.page.evaluate(async()=>{
    const session=await device.connect();
    return (await session.echo.say("recovered")).caller;
  });
  assert.ok(recovered!==first && recovered!==second);
  assert.deepEqual(await devices(f,name),[second+"\tPhone",recovered+"\tReplacement"].sort());
});

test("App2 upgrades a shared-passkey group without displacing its current browser", {timeout:60000}, async t => {
  const f = await fixture(t);
  const name = "older";
  const token = await f.local(name);
  const a = await f.device(name);
  await deadline(a.pair(token), "old unnamed pairing");
  const card = await f.card(name);
  const before = await devices(f,name);
  assert.equal(before.length,1);
  await f.killLocal(name);
  const old = process.env.RELAY_REQUIRE_LOCAL_APPROVAL;
  try {
    process.env.RELAY_REQUIRE_LOCAL_APPROVAL = "1";
    await f.startLocal(name);
  } finally {
    if (old === undefined) delete process.env.RELAY_REQUIRE_LOCAL_APPROVAL;
    else process.env.RELAY_REQUIRE_LOCAL_APPROVAL = old;
  }
  await a.page.evaluate(() => device.send("upgraded"));
  assert.equal((await take(a.page,1))[0].text,"upgraded");
  await f.killLocal(name);
  await f.startLocal(name);
  await a.page.evaluate(() => device.send("retained"));
  assert.equal((await take(a.page,1))[0].text,"retained");
  const b = await f.device(name);
  await sharePasskey(a,b);
  const attempt = b.page.evaluate(card => device.join(card, AbortSignal.timeout(3500)).then(
    () => "joined", () => "rejected"), card);
  await awaitEntry(f,name,0,"RLJ1");
  assert.equal(await attempt, "rejected");
  assert.deepEqual(await devices(f,name),before);
  const {stdout} = await run(join(bin, "relay"), ["approve-join", "--data", f.localDir(name)]);
  const c = await f.device(name);
  await deadline(c.page.evaluate(({card,secret})=>device.join(card,undefined,{name:"New",secret}), JSON.parse(stdout)), "host approval");
  assert.equal((await devices(f,name)).length,2);
});

test("hardware policy applies to first and additional keys", {timeout:35000}, async t=>{
  const f=await fixture(t);
  const name="existing";
  const a=await f.device(name);
  await a.page.evaluate(token=>device.pair(token,undefined,undefined,"Desk"),await f.local(name));
  const {writeFile}=await import("node:fs/promises");
  const policy=join(f.dir,"attestation.json");
  await run("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=Fixture",
    "-keyout",join(f.dir,"fixture.key"),"-out",join(f.dir,"root.pem"),"-days","1"]);
  const old=process.env.LAYERS_ATTESTATION_POLICY;
  try {
    process.env.LAYERS_ATTESTATION_POLICY=policy;
    const grant=()=>run(join(bin,"relay"),["approve-join","--data",f.localDir(name)]);
    await assert.rejects(grant());
    await writeFile(policy,"[]");
    await assert.rejects(grant());
    await writeFile(policy,JSON.stringify([{aaguid:"de17429a-e545-42f4-bf15-06155ecc6d33",ca_pem:"root.pem"}]));
    await f.killLocal(name);
    await f.startLocal(name);
    const approval=JSON.parse((await grant()).stdout);
    assert.equal(approval.hardware,true);
    const token=await f.local("new");
    assert.equal(JSON.parse(decode(token.slice(7))).hardware,true);
    for(const target of [name,"new"]){
      const {page}=await f.device(target);
      const outcome=await page.evaluate(async ({token,approval})=>{
        let requested;
        const create=navigator.credentials.create.bind(navigator.credentials);
        navigator.credentials.create=o=>{requested=o.publicKey.attestation;return create(o)};
        const signal=AbortSignal.timeout(3500);
        try {
          if (token) await device.pair(token,signal,undefined,"New");
          else await device.join(approval.card,signal,{...approval,name:"Extra"});
        } catch {}
        return [requested,await device.joined()];
      },target===name?{approval}:{token});
      assert.deepEqual(outcome,["direct",false]);
    }
    assert.equal((await devices(f,name)).length,1);
    assert.equal((await devices(f,"new")).length,0);
    delete process.env.LAYERS_ATTESTATION_POLICY;
    await assert.rejects(grant());
  } finally {
    if(old===undefined) delete process.env.LAYERS_ATTESTATION_POLICY;
    else process.env.LAYERS_ATTESTATION_POLICY=old;
  }
});
