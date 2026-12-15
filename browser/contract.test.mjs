// Mutate the served IR in isolation. Both the original and replacement clients
// are plexus-gen output, and every diagnostic must point at our real call site.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const root = import.meta.dirname;
const tsc = process.env.TSC ?? join(root, "node_modules/.bin/tsc");
const gen = join(process.env.RELAY_BUILD_TARGET ?? resolve(root, "../target"), "debug/plexus-gen");
for (const variant of ["renamed method", "changed parameter type"]) {
  test(variant + " fails at the generated send call", t => {
    const dir = mkdtempSync(join(root, "build/contract-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    for (const name of ["relay.ts", "channel.ts", "paired.ts", "terminals.ts", "pairing.ts", "storage.ts", "host.d.ts"]) cpSync(join(root, name), join(dir, name));
    for (const name of ["simple-relay.plexus.ts", "outbox.plexus.ts", "echo.plexus.ts", "desktop.plexus.ts", "turn.plexus.ts", "transfer.plexus.ts", "locus.plexus.ts", "plexus-rt.ts", "pkg/plexus_mls_browser.d.ts"]) {
      cpSync(join(root, "build", name), join(dir, name));
    }
    const config = JSON.parse(readFileSync(join(root, "tsconfig.json"), "utf8"));
    config.compilerOptions.rootDir = ".";
    config.compilerOptions.noEmit = true;
    config.files = ["relay.ts"];
    writeFileSync(join(dir, "tsconfig.json"), JSON.stringify(config));
    execFileSync(tsc, ["-p", dir], { cwd: dir });
    const ir = JSON.parse(readFileSync(join(root, "build/simple-relay.json"), "utf8"));
    delete ir.hash;
    const method = ir.methods.find(m => m.name === "send");
    if (variant === "renamed method") {
      method.name = "transmit";
      method.grant = "simple-relay.transmit";
      ir.roles[0].grants = ir.roles[0].grants.map(g => g === "simple-relay.send" ? method.grant : g);
    } else {
      method.params.find(p => p.name === "sealed").type = "string";
    }
    writeFileSync(join(dir, "simple-relay.plexus.ts"), execFileSync(gen, ["ts", "-"], { input: JSON.stringify(ir) }));
    const result = spawnSync(tsc, ["-p", dir], { cwd: dir, encoding: "utf8" });
    assert.equal(result.status, 2, result.stdout + result.stderr);
    const source = readFileSync(join(dir, "relay.ts"), "utf8").split("\n");
    for (const diagnostic of result.stdout.trim().split("\n")) {
      const line = diagnostic.match(/^relay\.ts\((\d+),\d+\): error TS\d+: /);
      assert.ok(line, diagnostic);
      assert.match(source[Number(line[1]) - 1], /relay\.send\(/);
      assert.match(diagnostic, variant === "renamed method" ? /Property 'send' does not exist/ : /not assignable to parameter of type 'string'/);
    }
  });
}

// Exercise the actual browser runtime with a counted source. Each open grants
// the first item. Only consuming an item can replenish credit.
test("a sustained stream replenishes at a quarter without exceeding the reader's window", async () => {
  const { Connection } = await import("./dist/plexus-rt.js");
  async function observe(target, count) {
    let sink, cancelled = false, credit = 1;
    const grants = [];
    const transport = {
      channel: { streamWindow: () => target },
      open(_method, _params, feed) { sink = feed; return 1; },
      send(_id, _kind, n) { credit += n; grants.push(n); },
      cancel() { cancelled = true; },
    };
    const iterator = Connection.prototype.stream.call(transport, "service.events", {})[Symbol.asyncIterator]();
    for (let i = 1; i <= count; i++) {
      assert.ok(credit > 0 && credit <= target);
      credit--;
      sink.item(i, 80);
      assert.equal((await iterator.next()).value, i);
    }
    assert.ok(credit <= target);
    await iterator.return();
    assert.ok(cancelled);
    return grants;
  }
  assert.deepEqual(await observe(256, 192), [256]);
  assert.deepEqual(await observe(256, 193), [256, 192]);
  assert.deepEqual(await observe(2, 3), [2, 1, 1]);
  assert.deepEqual(await observe(1, 2), [1, 1]);
});
