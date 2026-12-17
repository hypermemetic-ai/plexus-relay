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
    for (const name of ["simple-relay.plexus.ts", "outbox.plexus.ts", "echo.plexus.ts", "desktop.plexus.ts", "turn.plexus.ts", "transfer.plexus.ts", "dispatch.plexus.ts", "provisioning.plexus.ts", "plexus-rt.ts", "pkg/plexus_mls_browser.d.ts"]) {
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

test("Dispatch binds once, streams typed events, cancels, and never repeats a write", async () => {
  const { DispatchClient } = await import("./dist/dispatch.plexus.js");
  const { bindTerminals } = await import("./dist/terminals.js");
  const calls = [];
  let cancelled = false;
  const choice = {id:"test",label:"Test",provider:"studio",profile:"p",access:"portable_key",
    availability:"ready",source:"machine",binding:"account-version",selection:"opaque",efforts:["high"]};
  const terms = await bindTerminals({
    async call(method, params) {
      calls.push(method);
      if (method === "dispatch._hash") return DispatchClient.interface;
      if (method === "dispatch.catalog") {
        assert.deepEqual(params, {kind:"codex",cwd:"/project"});
        return {"requires-model":true,attachments:true,models:[choice],efforts:[],modes:["plan"],
          commands:[{name:"$check",description:"Check tests",kind:"skill"}]};
      }
      if (method === "dispatch.start") {
        assert.deepEqual(params.options,{selection:"opaque",model:"test",effort:"high",mode:"plan"});
        return {id:"x", kind:params.kind, started:1, choice, options:params.options};
      }
      if (method === "dispatch.messages") {
        assert.deepEqual(params, {id:"x",started:1,before:undefined,limit:30});
        return {cursor:7,previous:7,truncated:false,messages:[
          {session:"x",agent:"codex",time:1,offset:7,response:{message:{text:"previous reply"}}}
        ]};
      }
      if (method === "dispatch.write") throw new Error("ack lost");
      if (method === "dispatch.send") {
        if (params.action === "interrupt") return {};
        assert.deepEqual(params,{id:"x",action:{prompt:"line one\n  line two"}});
        throw new Error("send ack lost");
      }
      assert.fail(method);
    },
    async *stream(method, params) {
      calls.push(method);
      assert.deepEqual(params, {id:"x", after:7});
      try {
        const origin = {session:"x", time:1, agent:"codex", turn:"t", item:"m"};
        yield {...origin, offset:8, response:{"text.delta":{text:"ready"}}};
        yield {...origin, offset:9, response:{"codex.plan":{steps:[{step:"Verify",status:"inProgress"}]}}};
        yield {...origin, offset:10, response:{native:{name:"custom.note",data:{title:"Review",index:2}}}};
        yield {...origin, offset:11, response:{tokens:{usage:{input:2,output:3,"cache-read":4,"cache-write":5}}}};
        yield {...origin, offset:12, response:{"claude.rate_limit":{status:"allowed","resets-at":123}},agent:"claude"};
      } finally {
        cancelled = true;
      }
    },
  }, {canWrite:true});
  const catalog = await terms.catalog("codex", "/project");
  assert.equal(catalog.commands[0].name, "$check");
  assert.equal(catalog.models[0].access,"portable-key");
  assert.equal(catalog.models[0].provider,"studio");
  assert.equal(catalog.attachments,true);
  assert.equal(catalog.requiresModel,true);
  assert.equal(catalog.models[0].binding,"account-version");
  const options = {selection:catalog.models[0].selection, model:catalog.models[0].id, effort:catalog.models[0].efforts[0], mode:catalog.modes[0]};
  const session = await terms.start("codex", "/project", undefined, undefined, undefined, options);
  assert.equal(session.started, 1n);
  assert.deepEqual(session.options,options);
  assert.deepEqual(session.choice,catalog.models[0]);
  const page = await terms.messages(session.id, session.started, undefined, 30);
  assert.equal(page.previous,7n);
  assert.equal(page.messages[0].response.val.text,"previous reply");
  const stream = terms.events(session.id, page.cursor)[Symbol.asyncIterator]();
  const {value} = await stream.next();
  assert.equal(value.offset, 8n);
  assert.equal(value.turn, "t");
  assert.deepEqual(value.response, {tag:"text-delta", val:{text:"ready"}});
  const next = async () => (await stream.next()).value.response;
  const plan = await next();
  assert.equal(plan.tag,"codex-plan");
  assert.equal(plan.val.steps[0].status,"inProgress");
  const custom = await next();
  assert.equal(custom.tag,"native");
  assert.equal(custom.val.name,"custom.note");
  assert.deepEqual(JSON.parse(custom.val.data),{title:"Review",index:2});
  assert.equal((await next()).val.usage.cacheRead,4n);
  assert.equal((await next()).val.resetsAt,123n);
  await stream.return();
  assert.ok(cancelled);
  await assert.rejects(terms.write(session.id, new Uint8Array([13])), /ack lost/);
  await assert.rejects(terms.send(session.id,{tag:"prompt",val:"line one\n  line two"}),/send ack lost/);
  await terms.send(session.id,{tag:"interrupt"});
  assert.deepEqual(calls, ["dispatch._hash", "dispatch.catalog", "dispatch.start", "dispatch.messages", "dispatch.events", "dispatch.write",
    "dispatch.send","dispatch.send"]);
});

test("Dispatch exposes all shared agent responses with distinct provider extensions", async () => {
  const {dispatchIr} = await import("./dist/dispatch.plexus.js");
  const declarations = dispatchIr.types.find(t => t.name === "agent-response").variant;
  const shared = [
    "session.started","run.ended","turn.started","turn.parked","turn.terminal","user.message",
    "text.delta","thinking.delta","message","tool.call","tool.result","tokens","input.requested",
    "input.resolved","input.rerouted","input.outcome_unknown","subagent.started","subagent.progress",
    "subagent.ended","task.started","task.ended","native",
  ];
  const extensions = ["codex.diff","codex.plan","codex.goal","claude.status","claude.rate_limit","claude.compact","gap"];
  const wires = declarations.map(d => d.wire ?? d.name);
  assert.deepEqual(wires.slice().sort(), [...shared,...extensions].sort());
  assert.equal(new Set(declarations.map(d=>d.name)).size,wires.length);
});

test("read-only access can list sessions and a denied write stays denied", async () => {
  const { DispatchClient } = await import("./dist/dispatch.plexus.js");
  const { bindTerminals } = await import("./dist/terminals.js");
  const calls = [];
  const terms = await bindTerminals({
    async call(method) {
      calls.push(method);
      if (method === "dispatch._hash") return DispatchClient.interface;
      if (method === "dispatch.sessions") return [{id:"x", started:1}];
      if (method === "dispatch.write") throw new Error("forbidden");
      assert.fail(method);
    },
  }, {canWrite:false});
  const [session] = await terms.sessions();
  assert.equal(session.id, "x");
  await assert.rejects(terms.write(session.id, new Uint8Array([13])), /forbidden/);
  assert.deepEqual(calls, ["dispatch._hash", "dispatch.sessions", "dispatch.write"]);
});

test("malformed access, an older host without Dispatch, a denial or a mismatch stops the bind", async () => {
  const { bindTerminals } = await import("./dist/terminals.js");
  for (const access of [null, {}, {canWrite:"yes"}]) {
    await assert.rejects(bindTerminals({call:assert.fail}, access), /Invalid computer access/);
  }
  for (const outcome of ["not-found", "forbidden", "wrong hash"]) {
    const calls = [];
    const connection = {async call(method) {
      calls.push(method);
      if (outcome === "wrong hash") return "different";
      throw Object.assign(new Error(outcome), {code:outcome});
    }};
    await assert.rejects(bindTerminals(connection, {canWrite:true}),
      outcome === "wrong hash" ? /dispatch serves interface different/ : {code:outcome});
    assert.deepEqual(calls, ["dispatch._hash"]);
  }
});

test("provider management binds separately and relays an opaque, typed envelope only on request", async () => {
  const {bindProvisioning} = await import("./dist/terminals.js");
  const {ProvisioningClient} = await import("./dist/provisioning.plexus.js");
  let calls = [];
  const row={id:"team",group:"studio",peer:"test",provider:"gateway",profile:"lab",direction:"target",
    method:"portable_key",scope:"code",version:1,duration:120,program:"code",project:"test",models:["team/writer"],state:"available",rotation:false};
  const connection = {async call(method, args) {
    calls.push(method);
    if (method==="provisioning._hash") return ProvisioningClient.interface;
    if (method==="provisioning.links") return [row];
    if (method==="provisioning.offer") return "AQID";
    if (method==="provisioning.accept") {
      assert.deepEqual(args,{id:"team",request:"a".repeat(32),packet:"AQID"});
      return {...row,state:"active",expires:120,request:args.request};
    }
    if(method==="provisioning.withdraw")return {...row,state:"withdrawn",rotation:true};
    assert.fail(method);
  }};
  await assert.rejects(bindProvisioning(connection,{canWrite:true}),/unavailable/);
  assert.deepEqual(calls,[]);
  await assert.rejects(bindProvisioning({call:async()=>"old"},{canProvision:true}),/serves interface/);
  const api=await bindProvisioning(connection,{canProvision:true});
  const [link]=await api.links();
  assert.equal(link.method,"portable-key");
  assert.deepEqual(calls,["provisioning._hash","provisioning.links"]);
  const request="a".repeat(32), packet=await api.offer(link.id,request);
  assert.deepEqual(Array.from(packet),[1,2,3]);
  const active=await api.accept(link.id,request,packet);
  assert.equal(active.expires,120n);
  assert.equal((await api.withdraw(link.id,request)).rotation,true);
});

test("generated Dispatch pages saved harness sessions and messages over a Plexus channel", async () => {
  const {Codec, Connection, Server, pair} = await import("./dist/plexus-rt.js");
  const {DispatchClient, serveDispatch} = await import("./dist/dispatch.plexus.js");
  const {bindTerminals} = await import("./dist/terminals.js");
  const [browser,host] = pair(), codec = await Codec.load();
  const connection = new Connection(browser,codec), server = new Server(host,codec);
  const calls = [], reference = "history-0123456789abcdef", next = "history-0000000000000001";
  const session = {agent:"codex",reference,title:"A saved conversation",project:"Demo",updated:1797000000123n,
    archived:true,resumable:false,reason:"Archived conversations are read-only."};
  const eligible = {...session,reference:next,title:"Continue the review",archived:false,resumable:true,reason:undefined};
  const item = {session:reference,agent:"codex",time:session.updated};
  serveDispatch({
    async history(agent,after,limit) {
      calls.push(["history",agent,after,limit]);
      return after ? {sessions:[eligible],unavailable:[],truncated:false} :
        {sessions:[session],next,unavailable:["claude"],truncated:true};
    },
    async conversation(ref,before,limit) {
      calls.push(["conversation",ref,before,limit]);
      if (ref!==reference) throw {payload:{tag:"not-found",val:"Conversation unavailable"}};
      const reply = {tag:"message",val:{text:"Ready"}};
      const prompt = {tag:"user-message",val:{text:"Check this"}};
      return {cursor:500n,previous:before ? undefined : 208n,truncated:false,
        messages:[{...item,offset:before ? 14n : 208n,response:before ? prompt : reply}]};
    },
  },server);
  server.hello(DispatchClient.interface);
  const terms = await bindTerminals(connection,{canWrite:true,canReadHistory:true});
  const first = await terms.history(undefined,undefined,1);
  assert.deepEqual(first,{sessions:[session],next,unavailable:["claude"],truncated:true});
  assert.deepEqual(await terms.history("codex",first.next,10),
    {sessions:[eligible],next:undefined,unavailable:[],truncated:false});
  const page = await terms.conversation(first.sessions[0].reference,undefined,1);
  assert.equal(page.cursor,500n);
  assert.equal(page.previous,208n);
  assert.equal(page.messages[0].session,reference);
  assert.equal(page.messages[0].time,session.updated);
  assert.deepEqual(page.messages[0].response,{tag:"message",val:{text:"Ready"}});
  const earlier = await terms.conversation(reference,page.previous,1);
  assert.equal(earlier.previous,undefined);
  assert.equal(earlier.messages[0].offset,14n);
  assert.equal(earlier.messages[0].response.tag,"user-message");
  assert.equal(earlier.messages[0].response.val.text,"Check this");
  await assert.rejects(terms.conversation("expired",undefined,1),{code:"not-found",
    payload:{tag:"not-found",val:"Conversation unavailable"}});
  assert.deepEqual(calls,[
    ["history",undefined,undefined,1],["history","codex",next,10],
    ["conversation",reference,undefined,1],["conversation",reference,208n,1],
    ["conversation","expired",undefined,1],
  ]);
});

test("a host history denial never falls back to live sessions or another method", async () => {
  const {DispatchClient} = await import("./dist/dispatch.plexus.js");
  const {bindTerminals} = await import("./dist/terminals.js");
  for (const access of [{canWrite:false},{canWrite:true},{canWrite:true,canReadHistory:true}]) {
    const calls = [];
    const terms = await bindTerminals({async call(method,params) {
      calls.push([method,params]);
      if (method==="dispatch._hash") return DispatchClient.interface;
      throw Object.assign(new Error("Access denied"),{code:"forbidden"});
    }},access);
    await assert.rejects(terms.history("claude","next",12),{code:"forbidden"});
    await assert.rejects(terms.conversation("known",41n,20),{code:"forbidden"});
    assert.deepEqual(calls,[
      ["dispatch._hash",{}],
      ["dispatch.history",{agent:"claude",after:"next",limit:12}],
      ["dispatch.conversation",{reference:"known",before:41,limit:20}],
    ]);
  }
});
