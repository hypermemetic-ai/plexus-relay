// The caller owns the authenticated MLS session. Its exchange callback must
// carry the entire offer and answer through that same session. Abort on loss.
import RFB from "./novnc/core/rfb.js";
import {releaseCapture} from "./novnc/core/util/events.js";

import { openDataChannel, leasedAnswer } from "./webrtc.js";

export async function openDesktop(target, { mode, exchange, signal, rtc = {} }) {
  if (mode !== "control" && mode !== "view") throw Error("Invalid desktop mode");
  const request = crypto.randomUUID();
  return openDataChannel({
    label: "rfb", rtc, signal, timeout: 80000,
    async exchange(sdp, ended) {
      const answer = await exchange({ request, mode, sdp }, ended);
      if (answer.request !== request || answer.mode !== mode || typeof answer.sdp !== "string") {
        throw Error("Desktop answer does not match this request");
      }
      return answer.sdp;
    },
    attach(channel, ended, close) {
      const display = new RFB(target, channel);
      display.viewOnly = mode === "view";
      display.scaleViewport = true;
      display.addEventListener("disconnect", () => close(Error("Desktop disconnected")), { signal: ended });
      ended.addEventListener("abort", () => {
        // Release the mouseup proxy before the dialog disappears.
        if (target.contains(document.captureElement)) releaseCapture();
        display.disconnect();
      }, { once: true });
      return new Promise(resolve => display.addEventListener("connect", resolve, { once: true, signal: ended }));
    },
  });
}

export async function openPairedDesktop(target, session, { mode, rtc, signal } = {}) {
  const host = await session.desktop();
  const stopped = new AbortController();
  return openDesktop(target, {
    mode, rtc, signal: AbortSignal.any([session.signal, stopped.signal, ...(signal ? [signal] : [])]),
    exchange: ({ request, mode, sdp }, ended) =>
      leasedAnswer(host.open(request, mode, sdp), ended, stopped),
  });
}
