// Measure the paired page, including durable MLS, log appends and the real PTY.
import assert from "node:assert/strict";
import {writeFile} from "node:fs/promises";
import {join} from "node:path";
import test from "node:test";
import {fixture} from "./fixture.mjs";

const count = 2000;
const probes = 20;
const text = "building module for the paired terminal";
const program = `#!/usr/bin/python3
import os, sys, termios, time
settings = termios.tcgetattr(0)
settings[3] &= ~termios.ECHO
termios.tcsetattr(0, termios.TCSANOW, settings)
payload = "".join("line %04d ${text}\\n" % n for n in range(${count})).encode()
print("ready", flush=True)
for cmd in sys.stdin:
    if cmd == "flood\\n":
        start = time.monotonic()
        assert os.write(1, payload) == len(payload)
        print("writer-ms %d" % ((time.monotonic()-start)*1000), flush=True)
    else:
        print("reply " + cmd.rstrip(), flush=True)
`;

test("a paired terminal receives 2,000 ordered lines within 3 s and typing p95 within 250 ms",
  {timeout:120000}, async t => {
    const f = await fixture(t);
    const name = "laptop";
    const token = await f.local(name, false);
    const cwd = f.localDir(name);
    const exe = join(cwd,"flood");
    await writeFile(exe, program, {mode:0o700});
    await writeFile(join(cwd,"locus.json"), JSON.stringify({
      programs:{flood:[exe]}, folders:[cwd], env:{TERM:"xterm-256color"},
    }));
    await f.startLocal(name);
    const d = await f.device(name);
    await d.pair(token);
    const result = await d.page.evaluate(async ({count, probes, text, cwd}) => {
      const session = await device.connect();
      const terms = await session.terminals();
      const {id} = await terms.start("flood", cwd);
      const reader = terms.follow(id,0n)[Symbol.asyncIterator]();
      const decoder = new TextDecoder(), encoder = new TextEncoder();
      const send = async key => {
        const bytes = encoder.encode(key + "\n");
        if (await terms.write(id,bytes) !== BigInt(bytes.length)) throw Error("short write");
      };
      let pending = "", lines = 0, chunks = 0, elapsed, writerMs, start;
      const sent = [], latency = [], writes = [];
      try {
        while (lines !== count || latency.length !== probes || writerMs === undefined) {
          const {value,done} = await reader.next();
          if (done || value.frame.tag !== "output") throw Error("terminal ended early");
          ++chunks;
          const complete = (pending + decoder.decode(value.frame.val,{stream:true})).split("\n");
          pending = complete.pop();
          for (const raw of complete) {
            const line = raw.replace(/\r$/, "");
            if (line === "ready") {
              start = performance.now();
              writes.push(send("flood"));
            } else if (line.startsWith("line ")) {
              if (line !== "line " + String(lines).padStart(4,"0") + " " + text) {
                throw Error("wrong output at line " + lines + ": " + line);
              }
              // Keys span the flood as viewed by the page. Measure through the
              // child's visible reply, including time behind queued PTY output.
              if (lines % (count/probes) === 0) {
                const key = sent.length;
                sent.push(performance.now());
                writes.push(send("key-" + key));
              }
              if (++lines === count) elapsed = performance.now()-start;
            } else if (line.startsWith("writer-ms ")) {
              writerMs = Number(line.slice(10));
            } else if (line.startsWith("reply key-")) {
              const key = Number(line.slice(10));
              if (key !== latency.length || sent[key] === undefined) throw Error("unexpected reply: " + line);
              latency.push(performance.now()-sent[key]);
            } else throw Error("unexpected terminal output: " + line);
          }
        }
        await Promise.all(writes);
        latency.sort((a,b) => a-b);
        return {elapsed, writerMs, chunks, p95:latency[Math.ceil(0.95*latency.length)-1]};
      } finally {
        await reader.return();
        await session.close();
      }
    }, {count,probes,text,cwd});
    t.diagnostic(`${count} ordered lines in ${result.elapsed.toFixed(1)} ms, ${probes} typing probes p95 ${result.p95.toFixed(1)} ms; child write ${result.writerMs} ms, ${result.chunks} PTY chunks including responses.`);
    assert.ok(result.elapsed <= 3000, `page took ${result.elapsed} ms`);
    assert.ok(result.p95 <= 250, `typing p95 was ${result.p95} ms`);
});
