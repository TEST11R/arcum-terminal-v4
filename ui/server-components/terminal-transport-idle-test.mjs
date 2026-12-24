// AI work, NOT RELEASE, not independently reviewed by a human specialist.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';
const source=(await readFile(new URL('../../crates/arcum-control/src/native_bridge_assets/console/terminal-client.mjs',import.meta.url),'utf8'))
 .replace(/^import .*;$/gm,'').replace('export async function connectConsole','async function connectConsole');
const id='00000000-0000-0000-0000-000000000013';
const pendingTimers=new Map(), calls=[], held=[], delayedOpens=[], delays=[], delivered=[];
let next=0, firstExchange=true, holdInputs=true, holdOpen=false, invalidExpiry=false, notified=0;
const result=(bytes=[],closed=false)=>({ok:true,async json(){return {bytes,closed};}});
const context=vm.createContext({
 AbortController,Uint8Array,Number,Date,Promise,Array,Error,
 setTimeout(fn,ms){const token=++next;pendingTimers.set(token,{fn,ms});delays.push(ms);return token;},
 clearTimeout(token){pendingTimers.delete(token);},
 async mountTerminal(host,open,options){return open({cols:80,rows:24,lifetimeSignal:options.signal,onBytes(bytes){delivered.push(Array.from(bytes));},onClose(){notified++;}});},
 async fetch(url,opts){
  const path=url.split('/').at(-1),body=JSON.parse(opts.body);
  calls.push({path,input:body.input});
  if(path==='open'){
   const open={ok:true,async json(){return {session:id,expires:invalidExpiry?0:Math.floor(Date.now()/1000)+500};}};
   return holdOpen?new Promise(resolve=>delayedOpens.push(()=>resolve(open))):open;
  }
  if(path==='close')return result();
  if(firstExchange){firstExchange=false;return result([65]);}
  if(body.input&&holdInputs)return new Promise(resolve=>held.push(resolve));
  return result();
 }
});
const connect=vm.runInContext(source+'\nconnectConsole;',context);
const view={terminal_ready:true,resource:{id,name:"fixture"},tools:[{operation:"TerminalOpen",availability:"candidate",id,grants:[id]}]};
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const idle=()=>[...pendingTimers].filter(([,x])=>x.ms===1200||x.ms===125);
const probeAbort=process.argv.includes('--probe-abort'),probeTiming=process.argv.includes('--probe-timing');
if(probeAbort){
 const aborter=new AbortController(), channel=await connect({},view,id,aborter.signal), start=calls.length;
 const first=channel.send(Uint8Array.of(69)), queued=channel.send(Uint8Array.of(70));
 const outcomes=Promise.allSettled([first,queued]);
 await tick();assert.equal(held.length,1);
 aborter.abort();holdInputs=false;held.shift()(result());await outcomes;await tick();
 const emitted=calls.slice(start).map(x=>x.path);
 console.log('Abort during held input: '+emitted.join(','));
 await channel.close();await tick();
 assert.deepEqual(emitted,['exchange','close']);
}else if(!probeTiming){
 const transport=await connect({},view,id);

assert.equal(idle().length,1);
const stale=idle()[0][1].fn;
const a=transport.send(Uint8Array.of(65));
const b=transport.send(Uint8Array.of(66));
await tick();
assert.equal(held.length,1);
assert.equal(idle().length,0);
stale();
held.shift()(result());await a;await tick();
assert.equal(held.length,1);
assert.deepEqual(calls.filter(x=>x.path==='exchange').map(x=>x.input?.bytes??null),[null,[65],[66]]);
held.shift()(result());await b;await tick();
assert.equal(idle().length,1);
assert.equal(idle()[0][1].ms,125);
const scheduledId=idle()[0][0];stale();
assert.equal(idle()[0][0],scheduledId);
const [token,job]=idle()[0];pendingTimers.delete(token);
holdInputs=false;job.fn();await tick();
assert.deepEqual(calls.filter(x=>x.path==='exchange').map(x=>x.input?.bytes??null),[null,[65],[66],null]);
assert.equal(idle().length,1);
assert.equal(idle()[0][1].ms,1200);
await transport.close();await tick();
assert.equal(idle().length,0);
assert.equal(calls.filter(x=>x.path==='close').length,1);
assert.equal(notified,0);
// An uncertain or refused exchange still closes the stream rather than
// replaying either the failed input or a newer queued input.
firstExchange=true;holdInputs=true;
const other=await connect({},view,id), start=calls.length;
const bad=other.send(Uint8Array.of(67)), queued=other.send(Uint8Array.of(68));
const both=Promise.allSettled([bad,queued]);
await tick();assert.equal(held.length,1);
held.shift()({ok:false,status:503});
assert.deepEqual((await both).map(x=>x.status),['rejected','rejected']);
await tick();
assert.deepEqual(calls.slice(start).filter(x=>x.path==='exchange').map(x=>x.input?.bytes),[[67]]);
assert.equal(calls.slice(start).filter(x=>x.path==='close').length,1);
assert.equal(notified,1);
assert.equal(idle().length,0);

// A selection closed before open completes closes the known session exactly
// once, without an authorization exchange or an idle timer.
holdOpen=true;firstExchange=true;
const opening=new AbortController(), startOpen=calls.length;
const abandoned=connect({},view,id,opening.signal);
const abandonedCheck=assert.rejects(abandoned,/selection closed/);
await tick();assert.equal(delayedOpens.length,1);
opening.abort();delayedOpens.shift()();await abandonedCheck;await tick();
assert.deepEqual(calls.slice(startOpen).map(x=>x.path),['open','close']);
assert.equal(idle().length,0);

// Aborting during a send preserves order and never sends queued input.
holdOpen=false;firstExchange=true;holdInputs=true;
const sending=new AbortController();
const opened=await connect({},view,id,sending.signal), startSend=calls.length;
const aSend=opened.send(Uint8Array.of(69)), bSend=opened.send(Uint8Array.of(70));
const outcomes=Promise.allSettled([aSend,bSend]);
await tick();assert.equal(held.length,1);
sending.abort();held.shift()(result());await outcomes;await tick();
assert.deepEqual(calls.slice(startSend).map(x=>x.path),['exchange','close']);
assert.equal(idle().length,0);

// A known ID with unusable expiry is cleaned up rather than orphaning an
// open session. No initial read or timer is started.
invalidExpiry=true;
const invalidStart=calls.length;
await assert.rejects(connect({},view,id),/Invalid terminal session/);
await tick();
assert.deepEqual(calls.slice(invalidStart).map(x=>x.path),['open','close']);
assert.equal(idle().length,0);

// A pending exchange can return after the enclosing view deadline even
// when the browser has not delivered its abort or timer callback.
invalidExpiry=false;firstExchange=true;holdInputs=true;
let current=true;
const scoped=await connect({},view,id,undefined,()=>current), startScoped=calls.length;
const late=scoped.send(Uint8Array.of(71)), later=scoped.send(Uint8Array.of(72));
const lateOutcome=Promise.allSettled([late,later]);
await tick();assert.equal(held.length,1);
const beforeOutput=delivered.length;
current=false;held.shift()(result([88]));assert.deepEqual((await lateOutcome).map(x=>x.status),['rejected','rejected']);await tick();
assert.equal(delivered.length,beforeOutput,'late output under an expired enclosing scope must not render');
assert.deepEqual(calls.slice(startScoped).map(x=>x.path),['exchange','close']);
assert.equal(idle().length,0);
// Late open with a known ID after the enclosing scope expires must never
// send a readiness exchange and uses the existing one local close.
holdOpen=true;firstExchange=true;current=true;
const staleStart=calls.length;
const lateOpen=connect({},view,id,undefined,()=>current);
const lateOpenCheck=assert.rejects(lateOpen,/selection closed/);
await tick();assert.equal(delayedOpens.length,1);
current=false;delayedOpens.shift()();await lateOpenCheck;await tick();
assert.deepEqual(calls.slice(staleStart).map(x=>x.path),['open','close']);
assert.equal(idle().length,0);

}

// A worker byte arriving just after an early, empty follow-up used to wait
// an entire idle interval. Run the actual transport against a virtual clock
// and check activity as well as elapsed time. No HTTP/worker timing claims.
async function delayedWorkerByte(readyAt){
 const timers=new Map(),exchanges=[],received=[];
 let now=0,seq=0,wrote=false,echoed=false;
 const clockContext=vm.createContext({
  AbortController,Uint8Array,
  Date:{now:()=>1700000000000+now},
  setTimeout(fn,ms){const key=++seq;timers.set(key,{fn,due:now+ms});return key;},
  clearTimeout(key){timers.delete(key);},
  async mountTerminal(host,open){return open({cols:80,rows:24,onBytes(bytes){received.push([now,...bytes]);},onClose(){}});},
  async fetch(url,opts){
   const path=url.split('/').at(-1),body=JSON.parse(opts.body);
   if(path==='open')return {ok:true,async json(){return {session:id,expires:1700000500};}};
   if(path==='close')return result();
   assert.equal(path,'exchange');
   exchanges.push([now,body.input?.type??null]);
   if(exchanges.length===1)return result([65]);
   if(body.input){wrote=true;return result();}
   if(wrote&&!echoed&&now>=readyAt){echoed=true;return result([66]);}
   return result();
  }
 });
 const open=vm.runInContext(source+'\nconnectConsole;',clockContext);
 const channel=await open({},view,id);
 await channel.send(Uint8Array.of(10));
 await tick();
 for(;;){
  const timer=[...timers].sort((a,b)=>a[1].due-b[1].due)[0];
  if(!timer||timer[1].due>1275)break;
  const [token,{fn,due}]=timer;
  timers.delete(token);now=due;fn();await tick();
 }
 await channel.close();await tick();
 assert.equal(timers.size,0);
 return {received,exchanges};
}
if(!probeAbort){
const observations=[];
for(const readyAt of [25,100]){
 const {received,exchanges}=await delayedWorkerByte(readyAt);
 console.log('Mock output ready at +%d ms, rendered at +%d ms: %d post-input reads by +1275 ms',readyAt,received.at(-1)[0],exchanges.length-2);
 observations.push({received,exchanges});
}
for(const {received,exchanges} of observations){
 assert.deepEqual(received,[[0,65],[125,66]]);
 assert.deepEqual(exchanges,[[0,null],[0,'input'],[125,null]]);
}
}
