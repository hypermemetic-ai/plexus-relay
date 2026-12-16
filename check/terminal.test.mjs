// A paired page and the owner's terminal share a PTY started by the local daemon.
import assert from "node:assert/strict";
import {execFile, spawn} from "node:child_process";
import {once} from "node:events";
import {mkdir, readFile, symlink, writeFile} from "node:fs/promises";
import {join, resolve} from "node:path";
import test from "node:test";
import {setTimeout as delay} from "node:timers/promises";
import {promisify} from "node:util";
import {fixture} from "./fixture.mjs";

const relay = resolve(import.meta.dirname, "../target/debug/relay");
const exec = promisify(execFile);
const name = "laptop";

// Only this temporary executable is listed. The transcript records input the
// child actually consumed; terminal line discipline can echo even a lost key.
const standin = `#!/usr/bin/python3
import queue, sys, termios, threading, time
attrs = termios.tcgetattr(0)
attrs[3] &= ~termios.ECHO
termios.tcsetattr(0, termios.TCSANOW, attrs)
lock = threading.Lock()
progress = queue.Queue()
def line(value):
    with lock:
        print(value, flush=True)
def flood():
    for batch in range(7):
        if batch:
            progress.get()
        for n in range(batch * 32, (batch + 1) * 32):
            line("F:%d:%s" % (n, "x" * 512))
            time.sleep(0.002)
    line("FLOOD-DONE:224")
line("standin ready")
with open("received", "a", buffering=1) as received:
    print("started", file=received)
    keys = 0
    for command in sys.stdin:
        command = command.rstrip("\\n")
        print(command, file=received)
        if command == "flood":
            threading.Thread(target=flood, daemon=True).start()
        elif command == "exit":
            break
        else:
            line("received " + command)
            if command.startswith("key-"):
                keys += 1
                if keys % 12 == 0:
                    progress.put(keys)
`;

async function until(message, predicate) {
  const deadline = Date.now() + 20000;
  while (!await predicate()) {
    if (Date.now() >= deadline) throw Error("timed out waiting for " + message);
    await delay(30);
  }
}

async function machine(t) {
  const f = await fixture(t);
  const token = await f.local(name, false);
  const dir = f.localDir(name);
  const cwd = join(dir, "project");
  const program = join(dir, "standin");
  const opts = ["--data",dir,"--key-file",join(dir,"local.key")];
  await mkdir(cwd);
  await writeFile(program, standin, {mode:0o700});
  await writeFile(join(dir,"locus.json"), JSON.stringify({
    programs:{demo:[program]}, folders:[cwd], env:{TERM:"xterm-256color"},
  }));
  await f.startLocal(name);
  const d = await f.device(name);
  await d.pair(token);
  async function connect() {
    await d.page.evaluate(async () => {
      window.session = await device.connect();
      window.terms = await session.terminals();
    });
  }
  return {dir, cwd, program, opts, page:d.page, connect,
    owner:(...args) => exec(relay,[...args,...opts])};
}

function openTerminal(t, machine, ...args) {
  const cli = spawn(relay, [...args,...machine.opts]);
  const exit = once(cli, "exit");
  let output = "", errors = "";
  cli.stdout.on("data", bytes => { output += bytes; });
  cli.stderr.on("data", bytes => { errors += bytes; });
  t.after(async () => {
    if (cli.exitCode === null && cli.signalCode === null) cli.kill();
    await exit;
  });
  return {
    type: text => cli.stdin.write(text + "\n"),
    output: () => output,
    async sees(text) {
      await until(text, () => {
        if (output.includes(text)) return true;
        if (cli.exitCode !== null) throw Error("terminal client exited: " + errors);
        return false;
      });
    },
  };
}

test("a late paired page sees the terminal's screen and follows the same output while typing during a flood",
  {timeout:150000}, async t => {
    const m = await machine(t);
    const terminal = openTerminal(t, m, "run","demo","--cwd",m.cwd);
    await terminal.sees("standin ready");
    terminal.type("before-browser");
    await terminal.sees("received before-browser");

    await m.connect();
    const first = await m.page.evaluate(async () => {
      const sessions = await terms.sessions();
      if (sessions.length !== 1) throw Error("expected the owner's session");
      window.id = sessions[0].id;
      window.reader = terms.follow(id)[Symbol.asyncIterator]();
      const {offset,frame} = (await reader.next()).value;
      return {screen:frame.val.text, offset, tag:frame.tag};
    });
    assert.equal(first.tag, "screen");
    assert.match(first.screen, /received before-browser/);
    assert.ok(first.offset > 0n);

    // An idle terminal may produce nothing until someone types. Leaving the
    // view must release its outstanding read even while the PTY is quiet.
    await m.page.evaluate(async () => {
      const idle = terms.follow(id)[Symbol.asyncIterator]();
      await idle.next();
      const pending = idle.next();
      await idle.return();
      if (!(await pending).done) throw Error("idle terminal reader did not cancel");
    });

    await m.page.evaluate(() => {
      window.seen = "";
      window.consume = (async () => {
        const decoder = new TextDecoder();
        for (;;) {
          const {done,value} = await reader.next();
          if (done) throw Error("terminal watch closed before its end frame");
          const {frame} = value;
          if (frame.tag === "ended") return;
          if (frame.tag !== "output") throw Error("unexpected frame: " + frame.tag);
          seen += decoder.decode(frame.val,{stream:true});
        }
      })();
      consume.catch(() => {});
    });
    if (process.env.RELAY_CHECK_SYNC_DIR) t.diagnostic("MARK start " + process.hrtime.bigint());
    terminal.type("flood");
    await m.page.waitForFunction(() => seen.includes("F:0:"));
    // Each batch releases another burst at the PTY. Both client input and
    // the outgoing reader's credits and receipts have to make progress.
    await m.page.evaluate(async () => {
      const encoder = new TextEncoder();
      for (let batch = 0; batch < 6; ++batch) {
        await Promise.all(Array.from({length:12}, async (_, i) => {
          const bytes = encoder.encode("key-" + (12 * batch + i) + "\n");
          if (await terms.write(id,bytes) !== BigInt(bytes.length)) throw Error("short PTY write");
        }));
      }
    });
    await m.page.waitForFunction(() => /FLOOD-DONE:\d+\r?\n/.test(seen), null, {timeout:60000});
    if (process.env.RELAY_CHECK_SYNC_DIR) t.diagnostic("MARK liveEnd " + process.hrtime.bigint());
    terminal.type("exit");
    const seen = await m.page.evaluate(async () => { await consume; return seen; });
    const count = Number(seen.match(/FLOOD-DONE:(\d+)/)[1]);
    assert.equal(count,224);
    assert.match(seen.slice(0,seen.indexOf("FLOOD-DONE:")), /received key-/);
    const lines = Array.from(seen.matchAll(/^F:(\d+):(x+)\r?$/gm));
    assert.deepEqual(lines.map(m => [Number(m[1]),m[2].length]),
      Array.from({length:count}, (_,n) => [n,512]));
    for (let n = 0; n < 72; n++) assert.ok(seen.includes("received key-" + n + "\r\n"));
    await terminal.sees("FLOOD-DONE:" + count);
    assert.equal(terminal.output().slice(terminal.output().indexOf("F:0:")), seen);

    // A reconnect can also resume strictly after the saved screen offset.
    if (process.env.RELAY_CHECK_SYNC_DIR) t.diagnostic("MARK replayBegin " + process.hrtime.bigint());
    const replay = await m.page.evaluate(async offset => {
      let text = "";
      const decoder = new TextDecoder();
      for await (const {frame} of terms.follow(id,offset)) {
        if (frame.tag === "ended") break;
        if (frame.tag !== "output") throw Error("expected output after saved offset");
        text += decoder.decode(frame.val,{stream:true});
      }
      return text;
    },first.offset);
    if (process.env.RELAY_CHECK_SYNC_DIR) t.diagnostic("MARK replayEnd " + process.hrtime.bigint());
    assert.equal(replay,seen);
});

test("unlisted program and folder never start, a watch-only device cannot type, and removal cuts off its live terminal",
  {timeout:100000}, async t => {
    const m = await machine(t);
    await m.connect();
    // This device has both terminal grants. A retired method must still fail
    // before it creates a session or passes any input to the child.
    const retired = (method, params) => m.page.evaluate(([method,params]) =>
      session.signaling.call(method,params).then(() => "answered", error => error.code),
      [method,params]);
    assert.equal(await retired("locus.start", {kind:"demo",cwd:m.cwd}), "forbidden");
    const outside = join(m.dir,"outside");
    await mkdir(outside);
    await symlink(outside, join(m.cwd,"other"));
    for (const [kind,cwd] of [["missing",m.cwd],[m.program,m.cwd],["demo",join(m.cwd,"other")],["demo",m.cwd+"/../outside"]]) {
      await assert.rejects(m.page.evaluate(([kind,cwd]) => terms.start(kind,cwd), [kind,cwd]));
    }
    assert.deepEqual(await m.page.evaluate(() => terms.sessions()), []);
    for (const folder of [m.cwd,outside]) {
      await assert.rejects(readFile(join(folder,"received")), {code:"ENOENT"});
    }
    const id = await m.page.evaluate(async cwd => (await terms.start("demo",cwd)).id,m.cwd);
    const terminal = openTerminal(t, m, "join",id);
    await terminal.sees("standin ready");
    assert.equal(await retired("locus.write", {id,keys:btoa("forbidden-alias\n")}), "forbidden");
    await m.page.evaluate(async () => {
      window.id = (await terms.sessions())[0].id;
      window.frames = terms.follow(id)[Symbol.asyncIterator]();
      if ((await frames.next()).value.frame.tag !== "screen") throw Error("missing terminal screen");
    });
    const device = (await m.owner("devices")).stdout.trim();
    assert.match(device,/^key:[0-9a-f]{64}$/);
    // A local downgrade retires the whole write-capable session. It also
    // ends any read that was using the old permit.
    await m.owner("watch-only",device);
    await m.page.evaluate(async () => {
      try { while (!(await frames.next()).done) {} }
      catch (error) { if (!/ended|closed|unknown/i.test(error.message)) throw error; }
    });
    await assert.rejects(m.page.evaluate(() => terms.write(id,new TextEncoder().encode("forbidden-old\n"))));
    await m.connect();
    assert.equal(await m.page.evaluate(() => session.canWrite), false);
    await m.page.evaluate(async () => {
      window.frames = terms.follow(id)[Symbol.asyncIterator]();
      if ((await frames.next()).value.frame.tag !== "screen") throw Error("missing read-only screen");
    });
    await assert.rejects(m.page.evaluate(() => terms.write(id,new TextEncoder().encode("forbidden-watch\n"))));
    await assert.rejects(m.page.evaluate(cwd => terms.start("demo",cwd),m.cwd));
    terminal.type("watch-visible");
    await m.page.evaluate(async () => {
      let text = "";
      while (!text.includes("received watch-visible")) {
        const {value,done} = await frames.next();
        if (done || value.frame.tag !== "output") throw Error("watch-only reader lost the live terminal");
        text += new TextDecoder().decode(value.frame.val);
      }
      window.afterRemoval = (async () => {
        let text = "";
        try {
          for (;;) {
            const {value,done} = await frames.next();
            if (done) break;
            if (value.frame.tag === "output") text += new TextDecoder().decode(value.frame.val);
          }
        } catch { /* Closing the authenticated session interrupts active calls. */ }
        return text;
      })();
    });
    await m.owner("remove",device);
    terminal.type("hidden-after-removal");
    await terminal.sees("received hidden-after-removal");
    assert.doesNotMatch(await m.page.evaluate(() => afterRemoval), /hidden-after-removal/);
    await assert.rejects(m.page.evaluate(() => terms.write(id,new TextEncoder().encode("forbidden-removed\n"))));
    await assert.rejects(m.page.evaluate(() => device.connect()), /has not joined/);
    terminal.type("exit");
    await until("the child to finish consuming input", async () => (await readFile(join(m.cwd,"received"), "utf8")).endsWith("exit\n"));
    assert.deepEqual((await readFile(join(m.cwd,"received"), "utf8")).trim().split("\n"),
      ["started","watch-visible","hidden-after-removal","exit"]);
});
