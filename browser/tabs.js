// One actual WebRTC video per authorized browser. Additional windows
// display live ImageBitmaps. Each has at most one unconsumed frame and
// no rewind buffer. Input uses the same wire validation as the host.
const pointer = data => data.length===6 && (data[0]===5 || data[0]===0x85) && data[1]<128;
const key = data => data.length===8 && data[0]===4 && data[1]<2 && !data[2] && !data[3];

export function sourceViews(video, wire, control, ended, normalized) {
  const viewers = new Map();
  let reader, callback;
  function remove(id) {
    const entry = viewers.get(id);
    if (!entry) return;
    viewers.delete(id);
    entry.port.close();
    if (!ended.aborted && wire.readyState==="open") {
      for (const bytes of entry.held.values()) wire.send(bytes);
    }
    if (!viewers.size) {
      reader?.cancel().catch(()=>{});
      reader = undefined;
      if (callback !== undefined) video.cancelVideoFrameCallback(callback);
      callback = undefined;
    }
  }
  ended.addEventListener("abort",()=>{
    for (const id of viewers.keys()) remove(id);
  },{once:true});
  async function publish(frame) {
    for (const [id,tile] of viewers) {
      if (tile.busy) continue;
      tile.busy = true;
      try {
        const image = await createImageBitmap(frame);
        if (viewers.get(id)!==tile) { image.close(); continue }
        tile.port.postMessage(image,[image]);
      } catch {
        tile.port.postMessage("ended");
        remove(id);
      }
    }
  }
  async function feed() {
    if (!globalThis.MediaStreamTrackProcessor) {
      const tick = async () => {
        await publish(video);
        if (viewers.size) callback = video.requestVideoFrameCallback(tick);
      };
      return tick();
    }
    // A track reader also runs when the tab with the peer is in the
    // background. Cancelling it stops only its private clone.
    const clone = video.srcObject.getVideoTracks()[0].clone();
    try {
      const active = reader = new MediaStreamTrackProcessor({track:clone,maxBufferSize:1}).readable.getReader();
      while (active===reader) {
        const {value,done} = await active.read();
        if (done) break;
        try { if (active===reader) await publish(value) }
        finally { value.close() }
      }
    } finally {clone.stop()}
  }
  function add(id,port,mode) {
    const allow = control && mode==="control";
    const tile = {held:new Map(),port,busy:false};
    viewers.set(id,tile);
    port.onmessageerror = () => remove(id);
    port.onmessage = ({data}) => {
      if (viewers.get(id)!==tile) return;
      if (data==="painted") {tile.busy=false;return}
      if (!allow || ended.aborted || wire.readyState!=="open" || !(data instanceof Uint8Array)) return;
      let name;
      if (key(data)) name = new DataView(data.buffer,data.byteOffset,8).getUint32(4);
      else if (pointer(data) && (data[0]===5 || normalized())) name = "pointer";
      else return;
      if (data[1]) {
        if (tile.held.size >= 128) return;
        const release=data.slice();
        release[1]=0;
        tile.held.set(name,release);
      } else tile.held.delete(name);
      wire.send(data);
    };
    if (allow && normalized()) port.postMessage("pointer/1");
    if (viewers.size===1) feed().catch(()=>{
      for (const [key,view] of viewers) {
        view.port.postMessage("ended");
        remove(key);
      }
    });
  }
  return {add,remove};
}

export async function displayView(target, port, mode, signal, bindInput, diagnostics) {
  const lifetime = new AbortController();
  const ended = AbortSignal.any([lifetime.signal,signal]);
  ended.throwIfAborted();
  const video=document.createElement("video");
  const canvas=document.createElement("canvas");
  const context=canvas.getContext("bitmaprenderer");
  const stream=canvas.captureStream();
  video.srcObject=stream;
  video.muted=video.autoplay=video.playsInline=true;
  video.tabIndex=0;
  target.append(video);
  const control=mode==="control";
  const input=Object.assign(new EventTarget(),{
    readyState:"open",bufferedAmount:0,send:bytes=>{if(control && !ended.aborted)port.postMessage(bytes)},
  });
  ended.addEventListener("abort",()=>{
    port.close();
    stream.getTracks().forEach(t=>t.stop());
    video.srcObject=null;
    video.remove();
  },{once:true});
  if (control) bindInput(video,input,ended);
  await new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>lifetime.abort(Error("Desktop view timed out")),80000);
    ended.addEventListener("abort",()=>{clearTimeout(timer);reject(ended.reason)},{once:true});
    video.onplaying=()=>{clearTimeout(timer);resolve()};
    void video.play().catch(e=>lifetime.abort(e));
    video.onerror=port.onmessageerror=()=>lifetime.abort(Error("Display failed"));
    port.onmessage=({data})=>{
      if (data==="pointer/1") {
        input.dispatchEvent(new MessageEvent("message",{data:new TextEncoder().encode(data)}));
        return;
      }
      if (!(data instanceof ImageBitmap)) return lifetime.abort(Error("Display ended"));
      if (canvas.width!==data.width || canvas.height!==data.height) {
        canvas.width=data.width;
        canvas.height=data.height;
      }
      context.transferFromImageBitmap(data);
      port.postMessage("painted");
    };
  });
  const live={ended,stats:async()=>({route:"Same browser",rttMs:null,video:{}})};
  return {...live,diagnostics:diagnostics(target,input,live,control)};
}
