import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {test} from "node:test";
import init,{Client} from "./dist/pkg/plexus_mls_browser.js";
import {decode,encode} from "./dist/pairing.js";
import {PrivateLink} from "./dist/paired.js";

await init({module_or_path:readFileSync(new URL("./dist/pkg/plexus_mls_browser_bg.wasm",import.meta.url))});
const utf8=new TextEncoder(), machine="key:"+"ab".repeat(32);
const serialize=value=>utf8.encode(JSON.stringify(value));
function endpoints(t) {
  const link=new PrivateLink(machine,new Uint8Array(32).fill(17));
  t.after(()=>link.free());
  const req=JSON.parse(new TextDecoder().decode(link.request()));
  const invite=offer=>{
    const peer=new Client(utf8.encode("paired-host"));
    t.after(()=>peer.free());
    const w=peer.invite_destination(decode(offer.id),utf8.encode("paired-browser"),decode(offer.key),decode(offer.package));
    peer.acknowledge(w);
    return [peer,{id:offer.id,key:encode(peer.key()),welcome:encode(w)}];
  };
  const [reader,read]=invite(req.read),[writer,write]=invite(req.write);
  const reply={...req,read,write};
  return {link,reader,writer,reply,open(){link.receive(serialize(reply),assert.fail)}};
}

test("refuse application traffic before two welcomes and refuse mixed replies",t=>{
  const a=endpoints(t),b=endpoints(t);
  assert.throws(()=>a.link.send(serialize({method:"dispatch.sessions"}),assert.fail));
  assert.throws(()=>a.link.receive(serialize({hello:"plaintext"}),assert.fail));
  for(const altered of [{host:"other"},{browser:"other"},{protocol:"old"},{read:b.reply.read},{read:a.reply.write}]){
    assert.throws(()=>a.link.receive(serialize({...a.reply,...altered}),assert.fail));
  }
  const corrupt=endpoints(t);
  assert.throws(()=>corrupt.link.receive(serialize({...corrupt.reply,write:{...corrupt.reply.write,welcome:encode(new Uint8Array(7))}}),assert.fail));
  assert.throws(()=>corrupt.link.send(Uint8Array.of(1),assert.fail));
});

test("two fresh MLS directions carry whole frames, with replay and cross-session rejection",t=>{
  const a=endpoints(t),b=endpoints(t);
  a.open();b.open();
  const n=768*1024, sent=new Uint8Array(n+59).fill(25), frames=[];
  assert.throws(()=>a.link.send(new Uint8Array(),assert.fail));
  assert.throws(()=>a.link.send(new Uint8Array(32*1024*1024+1),assert.fail));
  a.link.send(sent,record=>frames.push(record));
  assert.equal(frames.length,2);
  const received=[];
  for(const [i,record] of frames.entries()) {
    const opened=a.writer.open_from_at(record,BigInt(i+1));
    try{
      const body=opened.plaintext;
      assert.equal(body[0],i);
      assert.deepEqual(body.subarray(1),sent.subarray(i*n,(i+1)*n));
      const response=a.reader.seal_bytes(body);
      a.reader.acknowledge(response);
      a.link.receive(response,frame=>received.push(frame));
      assert.equal(received.length,i);
      if(i===1){
        assert.throws(()=>b.link.receive(response,assert.fail));
        assert.throws(()=>a.link.receive(response,assert.fail));
      }
    } finally {opened.free()}
  }
  assert.deepEqual(received,[sent]);
  assert.throws(()=>a.link.receive(serialize({method:"dispatch.start"}),assert.fail));
});
