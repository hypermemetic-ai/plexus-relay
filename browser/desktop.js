// The caller owns the authenticated MLS session. Its exchange callback must
// carry the entire offer and answer through that same session. Abort on loss.
import RFB from "./novnc/core/rfb.js";
import {releaseCapture} from "./novnc/core/util/events.js";

async function gather(peer, signal) {
  if (peer.iceGatheringState === "complete") return;
  await new Promise((resolve, reject) => {
    signal.throwIfAborted();
    peer.addEventListener("icegatheringstatechange", () => {
      if (peer.iceGatheringState === "complete") resolve();
    }, { signal });
    signal.addEventListener("abort", () => reject(signal.reason), { once: true });
  });
}

export async function openDesktop(target, { mode, exchange, signal, rtc = {} }) {
  signal.throwIfAborted();
  if (mode !== "control" && mode !== "view") throw Error("Invalid desktop mode");
  const request = crypto.randomUUID();
  const peer = new RTCPeerConnection(rtc);
  const lifetime = new AbortController();
  const ended = lifetime.signal;
  const timer = setTimeout(() => close(Error("Desktop connection timed out")), 80000);
  let display;
  function close(reason) {
    if (ended.aborted) return;
    clearTimeout(timer);
    // The dialog can close before noVNC's mouseup proxy receives the release.
    // Its pointer capture must not cover chat after the dialog disappears.
    if (target.contains(document.captureElement)) releaseCapture();
    lifetime.abort(reason);
    peer.close();
    display?.disconnect();
  }
  signal.addEventListener("abort", () => close(signal.reason), { once: true, signal: ended });
  peer.addEventListener("connectionstatechange", () => {
    if (["disconnected", "failed", "closed"].includes(peer.connectionState)) {
      close(Error("Desktop connection lost"));
    }
  }, { signal: ended });

  try {
    const channel = peer.createDataChannel("rfb", { ordered: true });
    // Attach before negotiation so even the very first RFB greeting is read.
    display = new RFB(target, channel);
    display.viewOnly = mode === "view";
    display.scaleViewport = true;
    display.addEventListener("disconnect", () => { display = undefined; close(Error("Desktop disconnected")); }, { signal: ended });
    const connected = new Promise((resolve, reject) => {
      ended.addEventListener("abort", () => reject(ended.reason), { once: true });
      display.addEventListener("connect", resolve, { once: true, signal: ended });
    });
    async function negotiate() {
      await peer.setLocalDescription(await peer.createOffer());
      await gather(peer, ended);
      ended.throwIfAborted();
      const answer = await exchange({ request, mode, sdp: peer.localDescription.sdp }, ended);
      ended.throwIfAborted();
      if (answer.request !== request || answer.mode !== mode || typeof answer.sdp !== "string") {
        throw Error("Desktop answer does not match this request");
      }
      await peer.setRemoteDescription({ type: "answer", sdp: answer.sdp });
    }
    await Promise.all([negotiate(), connected]);
    ended.throwIfAborted();
    clearTimeout(timer);
    return { disconnect: () => close(), ended };
  } catch (error) {
    close(error);
    throw error;
  }
}

// Keep the MLS stream open for as long as the live peer. The owner can
// withdraw access even if WebRTC has a direct route around the relay.
export async function openPairedDesktop(target, session, { mode, rtc, signal } = {}) {
  const host = await session.desktop();
  const stopped = new AbortController();
  const lifetime = AbortSignal.any([session.signal, stopped.signal, ...(signal ? [signal] : [])]);
  return openDesktop(target, {
    mode, rtc, signal: lifetime,
    async exchange({ request, mode, sdp }, ended) {
      const replies = host.open(request, mode, sdp)[Symbol.asyncIterator]();
      ended.addEventListener("abort", () => void replies.return().catch(() => {}), { once: true });
      const first = await replies.next();
      if (first.done) throw Error("Host could not open the desktop");
      void replies.next().then(
        () => stopped.abort(Error("Host ended desktop access")),
        error => stopped.abort(error),
      );
      return first.value;
    },
  });
}
