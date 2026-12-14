// Run the existing paired PTY test, timing the actual SQLite syncs for the
// same intervals as RELAY-12. Only the two fixture services load the wrapper.
import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {mkdtempSync, readFileSync, rmSync} from "node:fs";
import {join, resolve} from "node:path";

const dir = mkdtempSync(resolve(import.meta.dirname, "../target/profile-"));
try {
  execFileSync("cc", ["-Wall", "-Wextra", "-O2", "-fPIC", "-shared", "-o", join(dir, "sync.so"),
    join(import.meta.dirname, "trace-sync.c"), "-ldl"]);
  const log = execFileSync(process.execPath, ["--test", "--test-name-pattern=late paired",
    join(import.meta.dirname, "terminal.test.mjs")], {
    encoding:"utf8", env:{...process.env, TMPDIR:dir, RELAY_CHECK_SYNC_DIR:dir},
  });
  const marks = Object.fromEntries([...log.matchAll(/MARK (\w+) (\d+)/g)].map(([,key,ns]) => [key, BigInt(ns)]));
  assert.ok(marks.start < marks.liveEnd && marks.liveEnd < marks.replayBegin && marks.replayBegin < marks.replayEnd, log);
  for (const [name,left,right] of [["live",marks.start,marks.liveEnd], ["replay",marks.replayBegin,marks.replayEnd],
    ["total",marks.start,marks.replayEnd]]) {
    const sample = {interval:name, wallMs:Number(right-left)/1e6};
    for (const role of ["service","local"]) {
      let calls = 0, time = 0n;
      for (const entry of readFileSync(join(dir,role),"utf8").trim().split("\n")) {
        const [start,end,,result] = entry.split(" ");
        if (BigInt(start) < left || BigInt(start) >= right) continue;
        assert.equal(result, "0", entry);
        calls++;
        time += BigInt(end)-BigInt(start);
      }
      assert.ok(calls > 0, "missing " + role + " syncs");
      sample[role] = {calls, syncMs:Number(time)/1e6};
    }
    console.log(JSON.stringify(sample));
  }
} finally {
  rmSync(dir,{recursive:true,force:true});
}
