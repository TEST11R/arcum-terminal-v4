import assert from 'node:assert/strict';
import {assessCycle,assessRun,TARGET_CYCLES} from './console-acceptance.mjs';
const prefix='/v4/ship/console/';
const baseline={regular_files:2,apparent_bytes:512,allocated_bytes:4096};
const row={operation_ms:999,visible_operation:true,storage:baseline,cycle:1,open_ms:400,echo_ms:999,close_ms:300,statuses:[['open',200],['exchange',200],['close',200]].map(([p,s])=>[prefix+p,s]),local_worker_exit:true,storage_within_budget:true,visible_echo:true,csp_violations:0,transport_failures:0};
assert.equal(assessCycle(row,baseline),true);
for(const patch of [{operation_ms:undefined},{operation_ms:1000},{operation_ms:NaN},{operation_ms:-1},{visible_operation:false},{echo_ms:1000},{echo_ms:NaN},{local_worker_exit:false},{storage_within_budget:false},{visible_echo:false},{csp_violations:1},{transport_failures:1},{statuses:[...row.statuses,[prefix+'exchange',403]]},{statuses:[...row.statuses,[prefix+'close',409]]},{statuses:[...row.statuses,[prefix+'open',200]]}])
  assert.equal(assessCycle({...row,...patch},baseline),false);
const rows=Array.from({length:TARGET_CYCLES},(_,i)=>({...row,cycle:i+1}));
assert.deepEqual(assessRun(rows,baseline),{browser_target_met:true,qualified:false,independent_closure:'UNQUALIFIED'});
assert.equal(assessRun(rows.slice(0,19),baseline).browser_target_met,false);
assert.equal(assessRun([...rows.slice(0,19),rows[0]],baseline).browser_target_met,false);
const [opened,exchange,closed]=row.statuses;
for(const statuses of [[closed,exchange,opened],[opened,exchange,closed,exchange],
  [opened,[prefix+'unknown',200],exchange,closed],[opened,,closed],[opened,null,closed]])
  assert.equal(assessCycle({...row,statuses},baseline),false);
assert.equal(assessCycle({...row,statuses:[opened,exchange,exchange,closed]},baseline),true);
assert.equal(assessRun(Array(20),baseline).browser_target_met,false);
assert.equal(assessRun(rows).browser_target_met,false);
for(const key of ['allocated_bytes','apparent_bytes']) {
  const measured=n=>({...row,storage:{...baseline,[key]:n}});
  const cap=baseline[key]+64*1024*1024;
  assert.equal(assessCycle(measured(cap),baseline),true);
  for(const n of [cap+1,-1,0.5,null,NaN,undefined])
    assert.equal(assessCycle(measured(n),baseline),false);
  const high={...baseline,[key]:256*1024*1024};
  assert.equal(assessCycle(measured(high[key]+1),high),false);
  assert.equal(assessCycle(row,{...high,[key]:high[key]+1}),false);
  const growing=rows.map(r=>({...r,storage:{...baseline,[key]:r.cycle*4*1024*1024}}));
  assert.equal(assessRun(growing,baseline).browser_target_met,false);
}
console.log('Repeated Console acceptance evaluator passed: incomplete/slow/denied/duplicate/unobserved cases refused; no independent closure claim.');
import {createCycleEchoMatcher} from './console-acceptance.mjs';
const session='11111111-1111-4111-8111-111111111111';
const split=createCycleEchoMatcher(1,session);
assert.equal(await split.observe(async()=>({session,bytes:Array.from(Buffer.from('arcum-pty')),closed:false})),false);
assert.equal(await split.observe(async()=>({session,bytes:Array.from(Buffer.from('-cycle-01')),closed:false})),true,'valid ordered native chunks rendered as one marker must satisfy acceptance');
split.dispose();
import {watchCycleEcho} from './console-acceptance.mjs';
import {EventEmitter} from 'node:events';
const wire=(value,scope=session)=>({session:scope,bytes:Array.from(Buffer.from(value)),closed:false});
const marker='arcum-pty-cycle-01';
// Exact every intra-marker split, also across one-byte chunks and unrelated
// bounded prefix bytes, never retaining more than marker length minus one.
for(let i=1;i<marker.length;i++){
 const m=createCycleEchoMatcher(1,session);
 assert.equal(await m.observe(async()=>wire('unrelated\n'+marker.slice(0,i))),false);
 assert.ok(m.carryBytes()<=marker.length-1);
 assert.equal(await m.observe(async()=>wire(marker.slice(i)+'\n')),true);
 assert.equal(m.carryBytes(),0);m.dispose();
}
const singles=createCycleEchoMatcher(1,session);
for(let i=0;i<marker.length;i++){
 assert.equal(await singles.observe(async()=>wire(marker[i])),i===marker.length-1);
 assert.ok(singles.carryBytes()<=marker.length-1);
}
singles.dispose();
const large=createCycleEchoMatcher(1,session);
assert.equal(await large.observe(async()=>wire('x'.repeat(32768))),false);
assert.equal(large.carryBytes(),marker.length-1);large.dispose();
const different='22222222-2222-4222-8222-222222222222';
const cross=createCycleEchoMatcher(1,session);
assert.equal(await cross.observe(async()=>wire('arcum-pty')),false);
assert.equal(await cross.observe(async()=>wire('-cycle-01',different)),false);
assert.equal(await cross.observe(async()=>wire('-cycle-01')),false);
cross.dispose();
const next=createCycleEchoMatcher(2,different);
assert.equal(await next.observe(async()=>wire(marker,different)),false);
assert.equal(await next.observe(async()=>wire('-cycle-02',different)),false);
next.dispose();
const stale=createCycleEchoMatcher(3,session);
let releaseStale;
const staleBody=stale.observe(()=>new Promise(resolve=>{releaseStale=resolve;}));
await Promise.resolve();stale.dispose();releaseStale(wire('arcum-pty-cycle-03'));
assert.equal(await staleBody,false);
assert.equal(stale.carryBytes(),0);
for(const bytes of [Array(32769).fill(1),[256],[-1],[1.5],null]){
 const bad=createCycleEchoMatcher(1,session);
 await assert.rejects(bad.observe(async()=>({session,closed:false,bytes})),/invalid fixture exchange/);
 assert.equal(bad.carryBytes(),0);
}
const wrongClosed=createCycleEchoMatcher(1,session);
await assert.rejects(wrongClosed.observe(async()=>({session,closed:true,bytes:wire(marker).bytes})),/invalid fixture exchange/);

// Exercise the actual watcher used by native-bridge-browser-test, without
// Chromium or sockets. The second body is already available while the
// first awaits decode; the response event order is what matters.
const page=new EventEmitter(), url='https://fixture.invalid/v4/ship/console/exchange';
const response=(scope,body,code=200,address=url)=>({url:()=>address,status:()=>code,
 request:()=>({method:()=> 'POST',postData:()=>JSON.stringify({session:scope,input:null})}),
 json:()=>body});
const watch=watchCycleEcho(page,url,1,session,1000);
let firstResolve;
const first=new Promise(resolve=>{firstResolve=resolve;});
page.emit('response',response(session,first));
page.emit('response',response(session,Promise.resolve(wire('-cycle-01'))));
page.emit('response',response(different,Promise.resolve(wire(marker,different)),403));
page.emit('response',response(session,Promise.resolve(wire(marker)),200,url+'/not-exchange'));
await Promise.resolve();
firstResolve(wire('arcum-pty'));
await watch.promise;
assert.equal(page.listenerCount('response'),0);
watch.dispose();
const disposed=watchCycleEcho(page,url,2,different,1000);
disposed.dispose();
await assert.rejects(disposed.promise,/disposed/);
assert.equal(page.listenerCount('response'),0);
const fallback=watchCycleEcho(page,url,1,session,1000);
page.emit('response',{...response(session,Promise.resolve(wire(marker))),
 request:()=>({method:()=> 'POST',postData:()=>undefined,fetchPostData:async()=>JSON.stringify({session,input:null})})});
await fallback.promise;
assert.equal(page.listenerCount('response'),0);
const timed=watchCycleEcho(page,url,1,session,1);
await assert.rejects(timed.promise,/timed out/);
assert.equal(page.listenerCount('response'),0);
const capped=createCycleEchoMatcher(1,session);
let releaseFirst;
const cappedReads=[capped.observe(()=>new Promise(resolve=>{releaseFirst=resolve;}))];
await Promise.resolve();
for(let i=1;i<128;i++)cappedReads.push(capped.observe(async()=>wire('x')));
await assert.rejects(capped.observe(async()=>wire(marker)),/observation limit/);
releaseFirst(wire(marker));
assert.ok((await Promise.all(cappedReads)).every(v=>v===false));
assert.equal(capped.carryBytes(),0);
assert.throws(()=>createCycleEchoMatcher(0,session));
assert.throws(()=>createCycleEchoMatcher(21,session));
assert.throws(()=>createCycleEchoMatcher(1,'00000000-0000-0000-0000-000000000000'));
console.log('Repeated native echo watcher: every split, bounded carry, event-order decode, exact session/cycle isolation, disposal and malformed output passed. No browser or native operation executed.');

import {watchFixedOperation,operationRendered} from './console-acceptance.mjs';
const op=watchFixedOperation(page,url,1,session);
assert.match(op.challenge,/^probe-01-[a-f0-9]{16}$/);
assert.equal(op.marker,'done-01-'+[...op.challenge.slice(9)].reverse().join(''));
const emit=(text,scope=session)=>page.emit('response',response(scope,wire(text,scope)));
emit('Arcum fixture ready\n'+marker+'\n'+op.challenge);
emit(op.marker,different);
emit(op.marker.replace('done-01','done-02'));
emit(op.marker.slice(0,10));
emit('other',different);
emit(op.marker.slice(10));
let completed=false;
op.promise.then(()=>{completed=true;});
await new Promise(resolve=>setImmediate(resolve));
assert.equal(completed,false);
emit(op.marker.slice(0,10));
emit(op.marker.slice(10));
await op.promise;
op.dispose();
const late=watchFixedOperation(page,url,1,session);
emit(op.marker); // stale response for a prior challenge
emit(late.challenge); // line discipline echo only
await assert.rejects(late.promise,/timed out/);
emit(late.marker);
assert.equal(page.listenerCount('response'),0);
try {
  for(const [text,expected] of [[marker+op.challenge,false],[op.marker+marker,false],
    [marker+late.marker,false],[marker+'\n'+op.marker,true]]) {
    globalThis.document={querySelector:()=>({textContent:text})};
    assert.equal(operationRendered(marker,op.marker),expected);
  }
} finally {delete globalThis.document;}
console.log('Fixed operation requires fresh, ordered, visible, same-session completion below one second.');
