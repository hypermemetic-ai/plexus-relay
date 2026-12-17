// The caller owns the authenticated MLS session. Its exchange callback must
// carry the entire offer and answer through that same session. Abort on loss.
import {displayView,sourceViews} from "./tabs.js";
import Keyboard from "./novnc/core/input/keyboard.js";
import RFB from "./novnc/core/rfb.js";
import {releaseCapture} from "./novnc/core/util/events.js";

import { openDataChannel, leasedAnswer } from "./webrtc.js";

export async function openDesktop(target, { mode, exchange, signal, rtc = {}, native = false }) {
  if (mode !== "control" && mode !== "view") throw Error("Invalid desktop mode");
  const request = crypto.randomUUID();
  let wire, setFit, normalized = false;
  const video = native ? document.createElement("video") : null;
  const live = await openDataChannel({
    label: native ? "desktop-input/1" : "rfb", rtc, signal, timeout: 80000,
    // Let the receiver choose the minimum safe delay for interactive input.
    videoBufferMs: 0,
    onVideo: native ? track => { video.srcObject = new MediaStream([track]); void video.play().catch(() => {}); } : undefined,
    async exchange(sdp, ended) {
      const answer = await exchange({ request, mode, sdp }, ended);
      if (answer.request !== request || answer.mode !== mode || typeof answer.sdp !== "string") {
        throw Error("Desktop answer does not match this request");
      }
      return answer.sdp;
    },
    attach(channel, ended, close) {
      wire = channel;
      if (video) {
        video.muted = video.autoplay = video.playsInline = true;
        video.tabIndex = 0;
        target.append(video);
        ended.addEventListener("abort", () => {
          video.pause();
          video.srcObject = null;
          video.remove();
        }, { once: true });
        if (mode === "control") bindInput(video, channel, ended, () => { normalized = true });
        return new Promise(resolve => {
          let playing = false, opened = false;
          const ready = () => { if (playing && opened) resolve(); };
          video.addEventListener("playing", () => { playing = true; ready(); }, { signal: ended });
          channel.addEventListener("open", () => { opened = true; ready(); }, { signal: ended });
          video.addEventListener("error", () => close(Error("Video unavailable")), { signal: ended });
        });
      }
      const display = new RFB(target, channel);
      display.viewOnly = mode === "view";
      display.scaleViewport = true;
      setFit = fit => { display.scaleViewport = fit; };
      display.addEventListener("disconnect", () => close(Error("Desktop disconnected")), { signal: ended });
      ended.addEventListener("abort", () => {
        // Release the mouseup proxy before the dialog disappears.
        if (target.contains(document.captureElement)) releaseCapture();
        display.disconnect();
      }, { once: true });
      return new Promise(resolve => display.addEventListener("connect", resolve, { once: true, signal: ended }));
    },
  });
  const views = video ? sourceViews(video,wire,mode==="control",live.ended,()=>normalized) : {};
  return { ...live, ...views, setFit, diagnostics: diagnostics(target, wire, live, mode === "control") };
}

export async function openPairedDesktop(target, session, { mode, signal, native = false } = {}) {
  if (session.openView && native && globalThis.createImageBitmap && HTMLCanvasElement.prototype.captureStream)
    return session.openView(target, {mode,signal}, {
      source:openHost,
      display:(...args)=>displayView(...args,bindInput,diagnostics),
    });
  return openHost(target,session,{mode,signal,native});
}

async function openHost(target, session, {mode,signal,native}) {
  const host = await session.desktop();
  const rtc = await session.routes();
  const stopped = new AbortController();
  return openDesktop(target, {
    mode, rtc, native, signal: AbortSignal.any([session.signal, stopped.signal, ...(signal ? [signal] : [])]),
    exchange: ({ request, mode, sdp }, ended) =>
      leasedAnswer(host.open(request, mode, sdp), ended, stopped),
  });
}

// One observer per open panel. No telemetry leaves the tab. A canvas draw
// might be unrelated to the input, so this is only a responsiveness proxy.
function diagnostics(target, channel, live, control) {
  let active;
  return report => {
    active?.abort();
    live.ended.throwIfAborted();
    const stop = active = new AbortController();
    const signal = AbortSignal.any([live.ended, stop.signal]);
    let start = performance.now(), bytes = 0, draws = 0, pending, lastSample;
    const samples = [];
    if (control) {
      const input = () => { pending ??= performance.now(); };
      for (const name of ["keydown", "pointerdown", "wheel"]) {
        target.addEventListener(name, input, { capture: true, passive: true, signal });
      }
    }
    function draw() {
      draws++;
      if (pending === undefined) return;
      lastSample = performance.now();
      samples.push(lastSample - pending);
      if (samples.length > 60) samples.shift();
      pending = undefined;
    }
    const video = target.querySelector("video");
    if (video) {
      let id, previous;
      const present = (_, {presentedFrames}) => {
        if (signal.aborted) return;
        // The compositor may submit several frames between JS callbacks.
        if (previous != null) draws += Math.max(0, presentedFrames - previous - 1);
        previous = presentedFrames;
        draw();
        id = video.requestVideoFrameCallback(present);
      };
      id = video.requestVideoFrameCallback(present);
      signal.addEventListener("abort", () => video.cancelVideoFrameCallback(id), {once:true});
    } else target.addEventListener("rfb-draw", draw, {signal});
    let previousBytes;
    if (video) void live.stats().then(row => { previousBytes = row.video?.bytes; }).catch(() => {});
    channel.addEventListener("message", event => { bytes += event.data.byteLength; }, { signal });
    let timer;
    signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    async function tick() {
      const link = await live.stats().catch(() => ({ route: null, rttMs: null }));
      if (signal.aborted) return;
      const now = performance.now(), elapsed = now - start;
      if (now - lastSample > 10000) samples.length = 0;
      const sorted = [...samples].sort((a,b) => a-b);
      const percentile = p => sorted.length ? Math.round(sorted[Math.ceil(sorted.length*p)-1]) : null;
      if (video) {
        bytes = previousBytes == null || !link.video ? null : Math.max(0, link.video.bytes - previousBytes);
        previousBytes = link.video?.bytes;
      }
      report({
        ...link,
        ...(video && link.video ? {video:{...link.video,width:video.videoWidth,height:video.videoHeight}} : {}),
        drawsPerSec: Math.round(draws * 1000 / elapsed),
        mbps: bytes == null ? null : Math.round(bytes * 8 / elapsed / 10) / 100,
        inputQueueBytes: channel.bufferedAmount,
        samples: samples.length, medianMs: percentile(.5), p95Ms: percentile(.95),
        waitingMs: pending === undefined ? null : Math.round(now - pending),
      });
      draws = bytes = 0;
      start = now;
      if (!signal.aborted) timer = setTimeout(tick, 1000);
    }
    timer = setTimeout(tick, 1000);
    return () => stop.abort();
  };
}

// Only input uses the ordered channel. Screen geometry comes from the
// decoded track. Account for object-fit: contain and black bars.
function bindInput(video, channel, signal, onNormalized) {
  const send = bytes => {
    if (!signal.aborted && channel.readyState === "open") channel.send(bytes);
  };
  const keyboard = new Keyboard(video);
  keyboard.onkeyevent = (symbol, code, down) => {
    if (symbol == null) return;
    const packet = new Uint8Array(8);
    packet[0] = 4;
    packet[1] = Number(down);
    new DataView(packet.buffer).setUint32(4, symbol);
    send(packet);
  };
  keyboard.grab();
  signal.addEventListener("abort", () => keyboard.ungrab(), {once:true});
  // Keep the visible local hotspot in the same coordinate space as the
  // centered video, even when the Stats panel changes the available height.
  video.style.objectFit = "contain";
  video.style.objectPosition = "50% 50%";
  video.style.cursor = "default";
  let buttons = 0, x = 0, y = 0, hover;
  // Preserve sub-pixel position when an interactive stream is downscaled.
  // Only switch formats once the authenticated host advertises support.
  let normalized = false;
  channel.binaryType = "arraybuffer";
  channel.addEventListener("message", ({data}) => {
    if (data.byteLength === 9 && new TextDecoder().decode(data) === "pointer/1") { normalized = true; onNormalized?.() }
  }, {signal});
  const point = mask => send(Uint8Array.of(normalized ? 0x85 : 5,mask,x >> 8,x,y >> 8,y));
  function move(event) {
    const {left,top,width,height} = video.getBoundingClientRect();
    const w = video.videoWidth, h = video.videoHeight;
    if (!w || !h || !width || !height) return false;
    const scale = Math.min(width / w, height / h);
    const px = (event.clientX - left - (width - w * scale) / 2) / scale;
    const py = (event.clientY - top - (height - h * scale) / 2) / scale;
    if (!buttons && (px < 0 || px >= w || py < 0 || py >= h)) return false;
    const units = (coord,size) => normalized
      ? Math.min(65535, Math.max(0, Math.floor(coord * 65536 / size)))
      : Math.min(size-1, Math.max(0, Math.floor(coord)));
    x = units(px,w);
    y = units(py,h);
    return true;
  }
  function realign() {
    if (!hover || buttons || document.elementFromPoint(hover.clientX, hover.clientY) !== video) return;
    if (move(hover)) point(0);
  }
  const observer = new ResizeObserver(realign);
  observer.observe(video);
  video.addEventListener("resize", realign, {signal});
  signal.addEventListener("abort", () => observer.disconnect(), {once:true});
  video.addEventListener("pointerleave", () => { hover = undefined; }, {signal});
  for (const name of ["pointerdown","pointermove","pointerup"]) {
    video.addEventListener(name, event => {
      if (!event.isPrimary) return;
      // A drag that began outside the picture must never initiate a press.
      if (!buttons && name !== "pointerdown" && event.buttons) return;
      hover = event.pointerType === "mouse" ? {clientX:event.clientX, clientY:event.clientY} : undefined;
      if (!move(event)) return;
      if (name === "pointerdown") {
        video.focus();
        video.setPointerCapture(event.pointerId);
      }
      buttons = (event.buttons & 1) | ((event.buttons & 2) << 1) | ((event.buttons & 4) >> 1);
      point(buttons);
    }, {signal});
  }
  function release() { if (buttons) point(buttons = 0); }
  video.addEventListener("lostpointercapture", release, {signal});
  video.addEventListener("pointercancel", release, {signal});
  window.addEventListener("blur", () => { hover = undefined; release(); }, {signal});
  video.addEventListener("contextmenu", event => event.preventDefault(), {signal});
  video.addEventListener("wheel", event => {
    event.preventDefault();
    if (!move(event)) return;
    point(buttons | (event.deltaY ? event.deltaY > 0 ? 16 : 8 : event.deltaX > 0 ? 64 : 32));
    point(buttons);
  }, {signal, passive:false});
}
