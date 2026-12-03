import { Codec, Connection, socketChannel, openDevice, RelayGap } from "/relay.js";
import { SimpleRelayClient } from "/simple-relay.plexus.js";

const $ = id => document.getElementById(id);
const still = matchMedia("(prefers-reduced-motion:reduce)");
const sleep = ms => new Promise(r => setTimeout(r, ms));
const move = (el, frames, ms, delay = 0) => still.matches ? null
  : el.animate(frames, {duration:ms, delay, easing:"cubic-bezier(.2,.7,.1,1)", fill:"backwards"});
const api = async (path, b = {}) => {
  const r = await fetch("/api/" + path, {method:"POST", body:JSON.stringify(b)});
  if (!r.ok) throw new Error("The local runner did not answer");
  return r.json();
};
/* Waiting. Under 160 ms nothing is drawn, so a fast answer never flickers.
   Once drawn, a sign stays 420 ms. After 2.5 s the words say what is awaited, after 10 s what to do. */
async function wait(button, say, words, work) {
  button.setAttribute("aria-disabled", "true");
  let drawn = 0;
  const t = [setTimeout(() => { drawn = performance.now(); button.classList.add("wait"); say(words[0]); }, 160),
    setTimeout(() => say(words[1]), 2500), setTimeout(() => say(words[2]), 10000)];
  try { return await work(); }
  finally {
    t.forEach(clearTimeout);
    if (drawn) await sleep(Math.max(0, 420 - (performance.now() - drawn)));
    button.classList.remove("wait"); button.removeAttribute("aria-disabled");
  }
}
const busy = b => b.getAttribute("aria-disabled") === "true";

function view(name, title) {
  const put = () => {
    document.body.dataset.view = name; $("title").textContent = title;
    $("pair").hidden = name !== "pair"; $("elsewhere").hidden = name !== "elsewhere";
    for (const id of ["talk","held","bench"]) $(id).hidden = name !== "talk";
  };
  if (document.startViewTransition && !still.matches) return document.startViewTransition(put).updateCallbackDone;
  put();
}

let s, device, relay, chosen, slow = false, connected = false, queue = Promise.resolve();
const waiting = [], said = [];

function row(m) {
  const li = document.createElement("li"); li.dataset.dir = m.direction; li.tabIndex = 0;
  for (const c of ["who","say","state"]) { const e = document.createElement("span"); e.className = c; li.append(e); }
  li.children[0].textContent = m.direction === "inbox" ? "You" : "Laptop";
  li.children[1].textContent = m.text; li.m = m;
  li.onclick = () => show(li); li.onkeydown = e => { if (e.key === "Enter") show(li); };
  $("log").append(li); li.scrollIntoView({block:"nearest"});
  return li;
}
// The check's own messages are sent and opened for real, and kept out of the conversation.
const isMark = t => /^mark-[0-9a-f-]{36}$/.test(t);
const state = (li, t) => { li.lastChild.textContent = t; };

async function show(li) {
  if (li.m.offset === undefined) return;
  chosen = li;
  for (const x of $("log").children) x.classList.toggle("on", x === li);
  const held = (await api("held")).find(e => e.direction === li.m.direction && e.offset === String(li.m.offset));
  if (chosen !== li) return;
  const facts = held ? {Person:s.person.slice(0,16) + "…", Destination:s.name,
    Direction:held.direction === "inbox" ? "To laptop" : "From laptop", Place:held.offset,
    Time:new Date(held.at * 1000).toLocaleTimeString(), Length:held.bytes.length / 2 + " bytes"} : {Entry:"No longer held"};
  $("facts").replaceChildren(...Object.entries(facts).flatMap(([k,v]) => {
    const a = document.createElement("dt"), b = document.createElement("dd"); a.textContent = k; b.textContent = v; return [a,b]; }));
  $("bytes").textContent = held ? held.bytes.match(/../g).join(" ") : "";
  // The line goes from the words to their bytes, then the bytes open from where it lands.
  const base = document.querySelector("main").getBoundingClientRect(), log = $("log").getBoundingClientRect();
  const a = li.getBoundingClientRect(), b = $("held").getBoundingClientRect(), th = $("thread");
  const x = $("talk").getBoundingClientRect().right, y = Math.min(Math.max(a.top + 22, log.top), log.bottom);
  Object.assign(th.style, {left:x - base.left + "px", top:y - base.top + "px", width:Math.max(0, b.left - x - 12) + "px"});
  if (still.matches) th.style.transform = "scaleX(1)";
  else th.animate([{transform:"scaleX(0)"},{transform:"scaleX(1)",offset:.45},{transform:"scaleX(1)"}],
    {duration:620,easing:"cubic-bezier(.2,.7,.1,1)",fill:"forwards"});
  move($("facts"), [{opacity:0,transform:"translateX(-12px)"},{opacity:1,transform:"none"}], 300, 160);
  move($("bytes"), [{clipPath:"inset(0 100% 0 0)"},{clipPath:"inset(0 0 0 0)"}], 420, 220);
}

function send(text) {
  const from = $("text").getBoundingClientRect();
  const li = row({direction:"inbox", text}); said.push(text);
  const to = li.children[1].getBoundingClientRect();
  move(li.children[1], [{transform:`translate(${from.left - to.left}px,${from.top - to.top}px)`},{transform:"none"}], 380);
  move(li, [{borderColor:"transparent"},{borderColor:"transparent"},{}], 380);
  const busyWords = setTimeout(() => state(li, "Encrypting and sending"), 160);
  const longer = setTimeout(() => state(li, "Still sending. The relay has not answered."), 5000);
  queue = queue.then(async () => {
    try {
      if (slow) await sleep(3000);
      waiting.push(li);
      const m = await device.send(text);
      li.m = m; state(li, li.answered ? "Laptop answered" : connected ? "Relay has it" : "Relay has it. Laptop is off, so it waits.");
      show(li);
    } catch (e) {
      const i = waiting.indexOf(li); if (i >= 0) waiting.splice(i, 1);
      state(li, "Not confirmed: " + e.message + ". Reload to try again.");
    } finally { clearTimeout(busyWords); clearTimeout(longer); }
  });
}

const reading = new AbortController();
async function follow() {
  for (;;) {
    try {
      for await (const m of device.follow(reading.signal)) {
        if (isMark(m.text)) continue;
        const li = row(m); said.push(m.text);
        move(li, [{opacity:0,transform:"translateX(32px)"},{opacity:1,transform:"none"}], 380);
        const i = waiting.findIndex(w => w.m.text === m.text);
        if (i >= 0) { const [w] = waiting.splice(i, 1); w.answered = true; state(w, "Laptop answered"); }
        show(li);
      }
    } catch (e) {
      if (e instanceof RelayGap) {
        const li = document.createElement("li"); li.className = "gap";
        li.textContent = e.message; $("log").append(li);
      } else if (/not joined/.test(e.message)) throw e;
      else { $("link").textContent = "Connection lost. Reload the page."; return; }
    }
    await sleep(300);
  }
}
async function status() {
  for (;;) {
    try {
      const d = (await relay.destinations(undefined, 50)).items.find(d => d.destination === s.name);
      connected = !!d?.connected;
      $("link").textContent = connected ? "Connected to the relay" : $("power").getAttribute("aria-pressed") === "true" ? "Connecting" : "Not connected";
      if (connected) for (const li of waiting) if (li.m.offset !== undefined) state(li, "Relay has it");
    } catch { $("link").textContent = "The relay is not answering"; }
    await sleep(700);
  }
}
let following = false;
async function talk() {
  await view("talk", "Only the ends can read.");
  if (!following) { following = true; follow().catch(() => {}); status(); }
  $("text").focus({preventScroll:true});
}

$("join").onclick = async e => {
  if (busy(e.target)) return;
  const note = $("pairnote"); note.className = "note"; note.textContent = "";
  const token = $("token").value.trim();
  try {
    await wait(e.target, t => note.textContent = t, ["Touch your security key","Waiting for the key, then for your laptop to answer",
      "Still waiting. If you touched the key, check that the laptop is on."], () => device.pair(token));
    $("token").value = ""; await talk();
  } catch (err) {
    note.className = "note bad";
    note.textContent = /expired/.test(err.message) ? "That string has expired. Press Enter in the terminal for a new one."
      : /Invalid|mismatch/.test(err.message) ? "That is not a pairing string for this page." 
      : err.name === "NotAllowedError" ? "The key was not touched. Try again." : "Not paired: " + err.message;
  }
};
$("form").onsubmit = e => { e.preventDefault(); const t = $("text").value.trim(); if (!t) return; send(t); $("text").value = ""; };
$("power").onclick = async e => {
  const b = e.target; if (busy(b)) return;
  const on = b.getAttribute("aria-pressed") !== "true";
  await wait(b, () => {}, ["","",""], () => api("laptop", {on}));
  b.setAttribute("aria-pressed", on); b.textContent = on ? "On" : "Off";
};
$("slow").onclick = e => { slow = !slow; e.target.setAttribute("aria-pressed", slow); e.target.textContent = slow ? "3 seconds slower" : "Normal"; };
$("check").onclick = async e => {
  if (busy(e.target)) return;
  const out = $("result");
  try {
    const r = await wait(e.target, t => out.textContent = t, ["Searching","Still searching the relay's files","Still searching. A long log takes longer."], async () => {
      const marks = [];
      for (let i = 0; i < 5; i++) { const m = "mark-" + crypto.randomUUID(); marks.push(m); await device.send(m); }
      const clear = "clear-" + crypto.randomUUID();
      await relay.accept("control", s.control).catch(err => { if (err.code !== "name-taken") throw err; });
      await relay.send("control", new TextEncoder().encode(clear));
      return api("check", {marks:[...new Set([...said, ...marks])], clear});
    });
    const leaked = r.places.some(p => p.found), blind = r.places.some(p => !p.clear);
    const names = {database:"Database", log:"Log", frames:`Traffic (${r.frames} frames)`};
    out.innerHTML = `<p class="verdict"></p><table><tr><th>Searched</th><th>Your words</th><th>Unencrypted test</th></tr>${r.places.map(p =>
      `<tr><td>${names[p.place]}</td><td>${p.found} of ${r.marks} found</td><td>${p.clear ? "Found" : "Missing"}</td></tr>`).join("")}</table><p class="note">Words under 8 letters are skipped. This cannot catch a server that sends a bad page.</p>`;
    out.firstChild.textContent = leaked ? "Your words were found." : blind ? "The search is not working." : "None of your words found.";
    move(out, [{clipPath:"inset(0 0 100% 0)"},{clipPath:"inset(0 0 0 0)"}], 420);
  } catch (err) { out.textContent = "The check did not finish: " + err.message; }
};

async function open() {
  s = await api("session");
  $("power").setAttribute("aria-pressed", !!s.on); $("power").textContent = s.on ? "On" : "Off";
  const conn = new Connection(socketChannel(s.url), await Codec.load());
  relay = new SimpleRelayClient(conn, "simple_relay");
  device = await openDevice(conn, s.person, s.name);
  const past = await device.history();
  if (past.length) {
    // A history proves this device joined. Send anything a closed tab left behind.
    for (const m of past) if (!isMark(m.text)) { const li = row(m); said.push(m.text); if (m.direction === "inbox") state(li, "Relay has it"); }
    await talk(); device.flush().catch(() => {});
    return;
  }
  // A joined device with no messages follows at once; an unjoined one is told to pair.
  const it = device.follow(AbortSignal.timeout(400));
  try { await it.next(); }
  catch (e) { if (/not joined/.test(e.message)) { await view("pair", "Pair this browser."); return; } }
  finally { await it.return(); }
  await talk();
}
function claim(steal) {
  return navigator.locks.request("relay-tab", steal ? {steal:true} : {ifAvailable:true}, async lock => {
    if (!lock) { await view("elsewhere", "Open elsewhere."); return; }
    await open(); await new Promise(() => {});
  }).catch(e => {
    if (e.name === "AbortError") { reading.abort(); location.hash = ""; view("elsewhere", "Open elsewhere."); $("elsewhere").hidden = false; }
    else { $("title").textContent = "Could not open."; console.error(e); }
  });
}
$("take").onclick = () => { sessionStorage.take = "1"; location.reload(); };
const take = sessionStorage.take; delete sessionStorage.take; claim(!!take);
