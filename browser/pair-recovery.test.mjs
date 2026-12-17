import assert from "node:assert/strict";
import { setTimeout as sleep } from "node:timers/promises";
import test from "node:test";
import { fixture } from "../check/fixture.mjs";
import { entries } from "../check/evidence.mjs";

test("a newly issued invitation replaces a dropped sealed registration", { timeout: 45000 }, async t => {
  const f = await fixture(t);
  const name = "rotation";
  const first = await f.local(name);
  const d = await f.device(name);
  await d.page.evaluate(() => {
    const call = conn.call.bind(conn);
    conn.call = async (method, ...args) => {
      if (method !== "simple_relay.send") return call(method, ...args);
      conn.call = call;
      throw Error("dropped registration");
    };
  });
  await assert.rejects(d.pair(first), /dropped registration/);
  assert.equal(entries(f.dir, name).length, 0);
  await d.pair(await f.rotate(name));
  assert.deepEqual(await d.page.evaluate(() => ceremonies), {create: 2, get: 0});
  const result = await d.page.evaluate(async () => {
    await device.send("rotated");
    for await (const message of device.follow()) return message.text;
  });
  assert.equal(result, "rotated");
});

test("a reloaded browser recovers a posted Welcome after expiry without the secret", { timeout: 45000 }, async t => {
  const f = await fixture(t);
  const name = "resume";
  const token = await f.local(name);
  const d = await f.device(name);
  await d.page.evaluate(() => {
    const call = conn.call.bind(conn);
    conn.call = async (method, ...args) => {
      const result = await call(method, ...args);
      if (method === "simple_relay.send") throw Error("lost pairing acknowledgement");
      return result;
    };
  });
  await assert.rejects(d.pair(token), /lost pairing acknowledgement/);
  // Verify that enrollment actually committed before moving the browser clock.
  const deadline = Date.now() + 15000;
  while (!entries(f.dir, name).some(e => e.direction === 1)) {
    assert.ok(Date.now() < deadline, "local relay did not post its Welcome");
    await sleep(20);
  }
  await d.load();
  await d.cdp.send("WebAuthn.setAutomaticPresenceSimulation", {authenticatorId: d.authenticatorId, enabled: false});
  const result = await d.page.evaluate(async () => {
    const clock = Date.now;
    try {
      Date.now = () => clock() + 3600000;
      await device.resumePair();
    } finally { Date.now = clock; }
    await device.send("resumed");
    for await (const row of device.follow()) return {text: row.text, ceremonies};
  });
  assert.deepEqual(result, {text: "resumed", ceremonies: {create: 0, get: 0}});
  assert.equal(entries(f.dir, name).filter(e => e.direction === 0).length, 2);
});

test("a reserved host pin is checked before WebAuthn or saving a request", {timeout:45000}, async t => {
  const f = await fixture(t);
  const name = "reserved";
  const invite = await f.local(name);
  const {key} = JSON.parse(Buffer.from(invite.slice("relay1.".length), "base64url"));
  const {page} = await f.device(name);
  await page.evaluate(async ({name,key})=>{ await testRelay.accept(name,key); },{name,key});
  const attempt = pin => page.evaluate(async ({pin,invite})=>{
    try { await device.pair(invite,undefined,pin); return "paired"; }
    catch(error) { return error.message; }
  },{pin,invite});
  assert.equal(await attempt("wrong"), "Host pin mismatch");
  const state = () => page.evaluate(async ()=>[await device.joined(),await device.pending(),ceremonies.create]);
  assert.deepEqual(await state(),[false,false,0]);
  assert.equal(await attempt(key), "paired");
  assert.deepEqual(await state(),[true,false,1]);
});
