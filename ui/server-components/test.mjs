import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';
const code=await readFile(new URL('../../crates/arcum-control/src/native_bridge_assets/server-files.js',import.meta.url),'utf8');
const ctx={TextEncoder,TextDecoder,Uint8Array};vm.createContext(ctx);vm.runInContext(code,ctx);
const f=ctx.ArcumFiles;
assert.equal(f.join('docs','test.txt'),'docs/test.txt');
assert.equal(f.parent('docs/test.txt'),'docs');
for(const p of ['..','.','x/y','x\\y','\u0000bad',''])assert.throws(()=>f.join('',p));
assert.equal(f.toolFor({tools:[{operation:'FileCreate',availability:'no_grant',grants:['x']}]},'FileCreate'),undefined);
assert.equal(f.toolFor({tools:[{operation:'FileRead',availability:'candidate',grants:['x']}]},'FileRead').grants[0],'x');
assert.deepEqual(Array.from(f.decode([0,255,42])),[0,255,42]);assert.throws(()=>f.decode([256]));
console.log('File Manager helper checks passed.');

class Element extends EventTarget {
  children=[];
  append(...items){this.children.push(...items);}
  replaceChildren(...items){this.children=items;}
  setAttribute(){}
  removeAttribute(){}
}
const timers=new Map();
let timerId=0;
let reopenCalls=0, fetchCalls=0;
let finish;
Object.assign(ctx,{
  document:{createElement:()=>new Element()},
  AbortController,
  AbortSignal,
  setTimeout(fn,delay){
    assert.ok([90000,300000].includes(delay));
    timers.set(++timerId,{fn,delay});
    return timerId;
  },
  clearTimeout(id){timers.delete(id);},
  fetch(_url,{signal}){
    fetchCalls++;
    return new Promise((resolve,reject)=>{
      finish=resolve;
      signal.addEventListener('abort',()=>reject(signal.reason),{once:true});
    });
  },
});
const host=new Element();
const view={resource:{id:'resource'},tools:[{id:'list',operation:'DirectoryList',availability:'candidate',grants:['grant']}]};
const dispose=f.mount(host,view,'visibility',()=>{reopenCalls++;});
assert.equal(fetchCalls,1);
assert.deepEqual([...timers.values()].map(t=>t.delay),[90000],'Only the request deadline runs while busy');
finish({ok:true,json:async()=>({bytes:Array.from(new TextEncoder().encode('{"entries":[]}'))})});
await new Promise(resolve=>setImmediate(resolve));
assert.equal(timers.size,1);
const [before]=timers.keys();
host.dispatchEvent(new Event('keydown'));
assert.ok(!timers.has(before),'Activity must reset the idle timer');
const [{fn:pause}]=timers.values();
pause();
assert.equal(host.children[1].textContent,'Reopen File Manager');
host.children[1].dispatchEvent(new Event('click'));
assert.equal(reopenCalls,1);
assert.equal(fetchCalls,1,'Reopen delegates to fresh workspace authorization');
const resume=host.children[1];
dispose();
resume.dispatchEvent(new Event('click'));
assert.equal(reopenCalls,1,'Leaving the panel must remove the reopen action');
assert.equal(timers.size,0);
console.log('File Manager idle and reopen checks passed.');

const cleanup=f.mount(host,view,'visibility',()=>{reopenCalls++;});
const [{fn:timeout,delay}]=timers.values();
assert.equal(delay,90000);
timeout();
await new Promise(resolve=>setImmediate(resolve));
assert.match(host.children[3].textContent,/Check operation history/);
assert.equal(fetchCalls,2,'A timed-out request must never be retried automatically');
assert.deepEqual([...timers.values()].map(t=>t.delay),[300000]);
cleanup();
assert.equal(timers.size,0);
console.log('File Manager request deadline checks passed.');

// A scoped native denial during a new read must not leave a previously read
// preview or operation controls usable in the stale file-manager view.
const readView={resource:{id:'resource'},tools:['DirectoryList','FileRead','FileStat','FileReplace','FileRemove','FileMove'].map(operation=>({id:operation,operation,availability:'candidate',grants:['grant']}))};
const closeDenied=f.mount(host,readView,'visibility',()=>{reopenCalls++;});
const bytes=value=>({bytes:Array.from(new TextEncoder().encode(value))});
finish({ok:true,json:async()=>bytes('{"entries":[{"name":"example.txt","kind":"file"}]}')});
await new Promise(resolve=>setImmediate(resolve));
host.children[4].children[0].dispatchEvent(new Event('click'));
finish({ok:true,json:async()=>bytes('synthetic preview')});
await new Promise(resolve=>setImmediate(resolve));
const toolbar=host.children[1];
assert.equal(host.children[5].children.at(-1).textContent,'synthetic preview');
assert.equal(toolbar.children.find(b=>b.textContent==='Edit text').disabled,false);
const beforeDenial=fetchCalls;
toolbar.children.find(b=>b.textContent==='Download').dispatchEvent(new Event('click'));
finish({ok:false,status:403});
await new Promise(resolve=>setImmediate(resolve));
assert.equal(fetchCalls,beforeDenial+1,'Denied stat must not automatically read or retry');
assert.equal(host.children[5].children.length,0,'Stale preview must be cleared');
assert.equal(host.children[4].children.length,0,'Stale directory choices must be cleared');
for(const label of ['Rename / move','Edit text','Delete file','Download'])assert.equal(toolbar.children.find(b=>b.textContent===label).disabled,true,label+' disabled after native denial');
assert.match(host.children[3].textContent,/Access denied/);
closeDenied();
console.log('File Manager native denial invalidates stale visible state without retry.');

for(const status of [401,409,503]){
  const close=f.mount(host,readView,'visibility',()=>{reopenCalls++;});
  finish({ok:true,json:async()=>bytes('{"entries":[{"name":"example.txt","kind":"file"}]}')});
  await new Promise(resolve=>setImmediate(resolve));
  host.children[4].children[0].dispatchEvent(new Event('click'));
  finish({ok:true,json:async()=>bytes('synthetic preview')});
  await new Promise(resolve=>setImmediate(resolve));
  const tools=host.children[1];
  tools.children.find(b=>b.textContent==='Download').dispatchEvent(new Event('click'));
  finish({ok:true,json:async()=>bytes('{"size_bytes":3}')});
  await new Promise(resolve=>setImmediate(resolve));
  const beforeRefusal=fetchCalls;
  finish({ok:false,status});
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(fetchCalls,beforeRefusal);
  if(status===503){
    assert.equal(host.children[5].children.at(-1).textContent,'synthetic preview','A service fault is not an authority denial');
  }else{
    assert.equal(host.children[5].children.length,0);
    assert.equal(host.children[4].children.length,0);
    assert.equal(tools.children.find(b=>b.textContent==='Delete file').disabled,true);
    tools.children.find(b=>b.textContent==='Refresh').dispatchEvent(new Event('click'));
    assert.equal(fetchCalls,beforeRefusal+1,'Only explicit refresh may fetch the directory again');
    finish({ok:true,json:async()=>bytes('{"entries":[{"name":"fresh.txt","kind":"file"}]}')});
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(host.children[4].children.length,1);
    assert.equal(host.children[5].children.length,0,'No old preview is restored');
    assert.equal(tools.children.find(b=>b.textContent==='Delete file').disabled,true);
  }
  close();
}
console.log('File Manager source session/authority denial, explicit refresh and independent service failure passed.');
