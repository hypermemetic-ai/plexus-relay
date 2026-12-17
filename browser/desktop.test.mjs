import { test } from "node:test";
import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { resolve, sep } from "node:path";

test("Chromium connects noVNC to an ordered WebRTC channel", { timeout: 30000 }, async t => {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
  t.after(() => browser.close());
  const page = await browser.newPage();
  const root = resolve(import.meta.dirname, "dist");
  await page.route("https://desktop.test/**", route => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/") return route.fulfill({ contentType: "text/html", body: "<main></main>" });
    const file = resolve(root, "." + path);
    return file.startsWith(root + sep) ? route.fulfill({ path: file }) : route.abort();
  });
  await page.goto("https://desktop.test/");
  await page.evaluate(async () => {
    const { openDesktop } = await import("./desktop.js");
    const target = document.querySelector("main");
    const create = RTCPeerConnection.prototype.createDataChannel;
    RTCPeerConnection.prototype.createDataChannel = function (...args) {
      fixture.client = create.apply(this, args);
      return fixture.client;
    };
    window.start = async (mode, stale = false) => {
      const session = new AbortController();
      const host = new RTCPeerConnection();
      window.fixture = { host, session, keys: [] };
      async function exchange(offer, signal) {
        signal.addEventListener("abort", () => host.close());
        if (stale) return { ...offer, request: "old" };
        host.ondatachannel = ({channel}) => {
          if (!channel.ordered || channel.label !== "rfb") throw Error("Wrong data channel");
          channel.binaryType = "arraybuffer";
          const send = bytes => channel.send(Uint8Array.from(bytes));
          const version = new TextEncoder().encode("RFB 003.008\n");
          // Minimal RFB fixture, no credentials or real desktop.
          const handshake = [[1,1], [0,0,0,0],
            [0,32,0,32, 32,24,0,1, 0,255,0,255,0,255, 16,8,0,0,0,0, 0,0,0,1,75]];
          channel.onmessage = ({data}) => {
            if (handshake.length) return send(handshake.shift());
            const msg = new Uint8Array(data);
            if (msg[0] === 4 && msg[1]) fixture.keys.push(msg[7]);
            // An ordered marker after the keystroke rules out an early negative assertion.
            if (msg[0] === 250) fixture.drained = true;
            if (msg[0] === 3 && !fixture.sent) {
              fixture.sent = true;
              // One raw red pixel at the origin in the requested 32-bit format.
              send([0,0,0,1, 0,0,0,0,0,1,0,1, 0,0,0,0, 255,0,0,0]);
            }
          };
          fixture.channel = channel;
          send(version);
        };
        await host.setRemoteDescription({ type: "offer", sdp: offer.sdp });
        await host.setLocalDescription(await host.createAnswer());
        if (host.iceGatheringState !== "complete") await new Promise(resolve => {
          host.onicegatheringstatechange = () => {
            if (host.iceGatheringState === "complete") resolve();
          };
        });
        return { ...offer, sdp: host.localDescription.sdp };
      }
      fixture.live = await openDesktop(target, { mode, exchange, signal: session.signal });
    };
  });
  await assert.rejects(page.evaluate(() => start("control", true)), /does not match/);
  for (const mode of ["control", "view"]) {
    await page.evaluate(mode => start(mode), mode);
    await page.waitForFunction(() =>
      document.querySelector("canvas")?.getContext("2d").getImageData(0,0,1,1).data[0] === 255);
    await page.locator("canvas").focus();
    await page.keyboard.press("k");
    await page.evaluate(() => fixture.client.send(Uint8Array.of(250)));
    await page.waitForFunction(() => fixture.drained);
    await page.evaluate(mode => mode === "view" ? fixture.live.disconnect() : fixture.session.abort(), mode);
    await page.waitForFunction(() => fixture.live.ended.aborted && fixture.host.connectionState === "closed");
    assert.deepEqual(await page.evaluate(() => fixture.keys), mode === "control" ? [107] : []);
  }
});
