// Run only in the throwaway display created by ../plexus-desktop/check-observations.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { join, resolve } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { fixture } from "./fixture.mjs";

test("generated desktop client observes a shared native screen via MLS", { timeout: 40_000 }, async t => {
  assert.equal(process.env.PLEXUS_PRIVATE_SCREEN, "1");
  const f = await fixture(t);
  const token = await f.local("laptop", true, "live");
  const {page, pair} = await f.device("laptop");
  await pair(token);
  const dir = f.localDir("laptop");
  const owner = (...args) => promisify(execFile)(
    resolve(process.env.RELAY_BUILD_TARGET ?? resolve(import.meta.dirname, "../target"), "debug/relay"),
    [...args, "--data", dir, "--key-file", join(dir, "local.key")]);
  const key = (await owner("devices")).stdout.trim();
  const grant = mode => owner("desktop", key, "--mode", mode);
  await page.evaluate(async () => {
    window.session = await device.connect();
    window.desktop = await session.desktop();
  });
  await assert.rejects(page.evaluate(() => desktop.snapshot()));
  await grant("observe");
  await grant("changes");
  await grant("recall");
  await page.evaluate(async () => {
    window.frames = desktop.observe()[Symbol.asyncIterator]();
    window.changes = desktop.changes()[Symbol.asyncIterator]();
    const [frame, change] = await Promise.all([frames.next(), changes.next()]);
    if (frame.value.revision !== change.value.revision || "jpegBase64" in change.value)
      throw Error("Unexpected change notification");
    const image = new Image();
    image.src = "data:image/jpeg;base64," + frame.value.jpegBase64;
    await image.decode();
    if (image.naturalWidth !== 800 || image.naturalHeight !== 600) throw Error("Bad image");
    if (!(await desktop.recall(0))) throw Error("No recent frame");
  });
  assert.equal((await page.evaluate(() => desktop.access())).permission, "off");
  await grant("view");
  await page.evaluate(async () => {
    const {openPairedDesktop} = await import("/desktop.js");
    window.live = await openPairedDesktop(document.body, session, { mode:"view", native:true });
  });
  await page.waitForFunction(() => document.querySelector("video")?.videoWidth > 0);
  assert.equal(await page.evaluate(async () => (await desktop.snapshot()).sourceWidth), 800);
  await grant("no-observe");
  await assert.rejects(page.evaluate(() => desktop.snapshot()));
  assert.equal(await page.evaluate(() => live.ended.aborted), false);
  await grant("off");
  await page.waitForFunction(() => live.ended.aborted);
  await assert.rejects(page.evaluate(() => desktop.recall(0)));
});
