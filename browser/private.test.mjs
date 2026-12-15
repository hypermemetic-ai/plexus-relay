import {fileURLToPath} from "node:url";
import {WebSocketServer} from "ws";
import {once} from "node:events";
import {spawn} from "node:child_process";
import {createInterface} from "node:readline";
import {readFileSync,mkdtempSync,writeFileSync,rmSync} from "node:fs";
import {randomBytes,sign,createPrivateKey} from "node:crypto";
import assert from "node:assert/strict";
import {test} from "node:test";
import init,{Chat,principal} from "./dist/pkg/locus_private.js";
await init({module_or_path:readFileSync(new URL("./dist/pkg/locus_private_bg.wasm",import.meta.url))});
test("host enforces every actor, local ceiling, signed intent, live revocation and text-only effects",{timeout:15000},async t=>{
 const dir=mkdtempSync("/tmp/group-test-");
 const door=randomBytes(32),issuer=principal(door);
 const seed=randomBytes(32), host=principal(seed), client=randomBytes(32),browser=principal(client),user="person:alice",group="test";
 writeFileSync(dir+"/key",seed,{mode:0o600});
 const server=new WebSocketServer({host:"127.0.0.1",port:0});
 t.after(()=>{server.close();rmSync(dir,{recursive:true})});
 await once(server,"listening");
 for (const mode of ["connect","chat"]) {
 const p=spawn(process.env.LOCUS??fileURLToPath(new URL("../target/debug/locus",import.meta.url)),["group","--origin","http://127.0.0.1:"+server.address().port,"--group",group,"--key-file",dir+"/key","--mode",mode,"--server-key",issuer],{env:{...process.env,PLEXUS_DATA:dir}});
 p.stderr.pipe(process.stderr);
 t.after(()=>p.kill());
 const [ws]=await once(server,"connection");
 t.after(()=>ws.terminate());
 const rpc=async data=>{ws.send(typeof data==="string"?data:JSON.stringify(data));return JSON.parse((await once(ws,"message"))[0])};
 assert.equal((await rpc("a".repeat(64))).host,host);
 const actors=[user,browser,host,"agent:inbox","app:menger"];
 const policy=(actors,cap=true)=>rpc({op:"policy",cap,actors,generation:"first"}).then(r=>r.ok);
 async function start({prefix,revisions}){
 const id=prefix+randomBytes(16).toString("hex");
 const [read,write]=revisions.map((rev,i)=>new Chat(client,group,host,user,id,i===0,rev,Math.floor(Date.now()/1000)));
 const meta={id,browser,user};
 const permit={group,host,user,browser,generation:"first",revision:0,operations:["chat"]},expires=Math.floor(Date.now()/1000)+9;
 const key=createPrivateKey({key:Buffer.concat([Buffer.from("302e020100300506032b657004220420","hex"),door]),type:"pkcs8",format:"der"});
 const signature=sign(null,Buffer.from(JSON.stringify(["plexus/computer/v1",permit,id,expires])),key).toString("hex");
 const v={...meta,op:"open",delegation:{permit,expires,nonce:id,signature},read:JSON.parse(read.request()),write:JSON.parse(write.request())};
 return {v,read,write,meta,result:await rpc(v)};
 }
 for (const a of actors) assert.ok((await start(await policy(actors.filter(x=>x!==a)))).result.denied);
 assert.ok((await start(await policy(actors,false))).result.denied);
 const {v,read,write,meta,result}=await start(await policy(actors));
 if(mode==="connect"){assert.ok(result.denied); p.kill();continue}
 assert.ok(result.ok);
 read.join(result.ok.read);write.join(result.ok.write);
 assert.ok((await rpc(v)).denied);
 for(const op of ["desktop.control","agent.run","terminal"])assert.ok((await rpc({...meta,op})).denied);
 const line=once(createInterface({input:p.stdout}),"line");
 const frame=write.send("Hello");
 assert.ok((await rpc({...meta,op:"send",frame})).ok.received);
 const msg=JSON.parse((await line)[0]);
 assert.equal(msg.text,"Hello");
 p.stdin.write(JSON.stringify({...msg,text:"Welcome"})+"\n");
 let answer;
 for(let i=0;i<20 && !answer;i++)answer=(await rpc({...meta,op:"poll"})).ok.frame;
 assert.equal(read.receive(answer),"Welcome");
 await policy(actors.slice(1));
 assert.ok((await rpc({...meta,op:"send",frame:write.send("after")})).denied);
 await policy(actors);
 assert.ok((await rpc(v)).denied);
 p.kill();
 }
});
