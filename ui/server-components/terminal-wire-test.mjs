import assert from 'node:assert/strict';
import {codec,bindTerminalPackets,HEADER,MAX_INPUT} from './terminal-wire.mjs';
const nonce=new Uint8Array(16).fill(7);
const tx=codec('connector',nonce),rx=codec('connector',nonce);
const one=tx.encode({type:'input',bytes:Uint8Array.of(0,255,10)});
assert.equal(Buffer.from(one).toString('hex'),'41545634'+'07'.repeat(16)+'0000000000000000'+'01'+'00000003'+'00ff0a');
assert.deepEqual(rx.decode(one),{type:'input',bytes:Uint8Array.of(0,255,10)});
const resize=tx.encode({type:'resize',cols:500,rows:200});
assert.deepEqual(rx.decode(resize),{type:'resize',cols:500,rows:200});
assert.deepEqual(rx.decode(tx.encode({type:'close'})),{type:'close'});
assert.throws(()=>rx.decode(one));
for(const bad of [one.slice(0,10),one.slice(0,-1),Uint8Array.from([...one,0]),Uint8Array.from(one, (x,i)=>i===4?8:x)]){
 const c=codec('connector',nonce);assert.throws(()=>c.decode(bad));assert(c.ended);assert.throws(()=>c.decode(one));
}
const duplicate=codec('connector',nonce);duplicate.decode(one);assert.throws(()=>duplicate.decode(one));
assert.throws(()=>codec('bridge',nonce).decode(one));
assert.throws(()=>codec('connector',nonce).encode({type:'input',bytes:new Uint8Array(MAX_INPUT+1)}));
assert.throws(()=>codec('connector',nonce).encode({type:'resize',cols:501,rows:20}));
const sent=[],output=[];let receive,disconnect,closed=0,unsubscribed=0;
const channel={async send(b){sent.push(b);},close(){closed++;},subscribe(fn,done){receive=fn;disconnect=done;return ()=>unsubscribed++;}};
let reason;
const transport=bindTerminalPackets(channel,nonce,{onBytes:b=>output.push(b),onClose:r=>reason=r});
await transport.send(Uint8Array.of(65));await transport.resize(80,24);
const connector=codec('connector',nonce);assert.equal(connector.decode(sent[0]).bytes[0],65);assert.equal(connector.decode(sent[1]).cols,80);
const server=codec('bridge',nonce);const reply=server.encode({type:'output',bytes:Uint8Array.of(66)});receive(reply);assert.equal(output[0][0],66);
receive(reply);assert.equal(reason,'Invalid terminal output');assert.equal(closed,1);assert.equal(unsubscribed,1);
await assert.rejects(transport.send(Uint8Array.of(1)));disconnect();assert.equal(closed,1);
console.log('ATV4 browser codec and packet transport tests passed');
