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

let downloadClicks=0;
class Element extends EventTarget {
  constructor(tag){super();this.tag=tag;}
  children=[];
  click(){if(this.tag==='a')downloadClicks++;this.dispatchEvent(new Event('click'));}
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
  document:{createElement:tag=>new Element(tag)},
  AbortController,
  AbortSignal,
  setTimeout(fn,delay){
    assert.ok([1000,90000,300000].includes(delay));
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

// Mock the exact native bounded-read behavior: return at most requested length,
// even if the file grew after its independently authorized FileStat.
const blobs=[];
ctx.Blob=Blob;
ctx.URL={createObjectURL(blob){blobs.push(blob);return 'blob:fixture';},revokeObjectURL(){}};
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const identity=Array(32).fill(7);
async function downloadCase({size,actual,deny=false,postSize=size,postIdentity=identity,preIdentity=identity,denyPost=false}){
  const host=new Element('div');
  const calls=[];let preview=true,statCount=0;
  ctx.fetch=async(_url,{body})=>{
    const operation=JSON.parse(body).operation;
    calls.push(operation);
    if(operation.operation==='directory_list')return {ok:true,json:async()=>bytes('{"entries":[{"name":"example.txt","kind":"file"}]}')};
    if(operation.operation==='file_stat'){
      ++statCount;
      if(statCount===2&&denyPost)return {ok:false,status:403};
      const meta={size_bytes:statCount===1?size:postSize,identity:statCount===1?preIdentity:postIdentity};
      return {ok:true,json:async()=>bytes(JSON.stringify(meta))};
    }
    assert.equal(operation.operation,'file_read');
    if(preview){preview=false;return {ok:true,json:async()=>bytes('synthetic preview')};}
    if(deny)return {ok:false,status:403};
    return {ok:true,json:async()=>({bytes:Array.from(actual.slice(0,operation.length))})};
  };
  const startBlobs=blobs.length,startClicks=downloadClicks;
  const close=f.mount(host,readView,'visibility',()=>{});await tick();
  host.children[4].children[0].dispatchEvent(new Event('click'));await tick();
  host.children[1].children.find(b=>b.textContent==='Download').dispatchEvent(new Event('click'));await tick();
  const result={calls:calls.slice(2),blobs:blobs.slice(startBlobs),clicks:downloadClicks-startClicks,message:host.children[3].textContent,listing:host.children[4].children.length};
  close();
  for(const [id,t] of [...timers])if(t.delay===1000){timers.delete(id);t.fn();}
  return result;
}
const grown=await downloadCase({size:2,actual:Uint8Array.of(1,2,3)});
const deniedEmpty=await downloadCase({size:0,actual:new Uint8Array(),deny:true});
assert.deepEqual([grown.clicks,deniedEmpty.clicks],[0,0],'No falsely complete growing-file download or stat-only empty download on denied read');

const small=await downloadCase({size:2,actual:Uint8Array.of(1,2)});
assert.equal(small.clicks,1);
assert.deepEqual(small.calls.map(x=>[x.operation,x.length??null]),[['file_stat',null],['file_read',3]]);
assert.deepEqual(new Uint8Array(await small.blobs[0].arrayBuffer()),Uint8Array.of(1,2));
const empty=await downloadCase({size:0,actual:new Uint8Array()});
assert.equal(empty.clicks,1);assert.equal(empty.blobs[0].size,0);
assert.deepEqual(empty.calls.map(x=>[x.operation,x.length??null]),[['file_stat',null],['file_read',1]]);
assert.deepEqual(deniedEmpty.calls.map(x=>[x.operation,x.length??null]),[['file_stat',null],['file_read',1]]);
assert.equal(deniedEmpty.blobs.length,0);assert.match(deniedEmpty.message,/Access denied/);
assert.equal(grown.blobs.length,0);assert.equal(grown.listing,0);assert.match(grown.message,/File changed/);
assert.equal(grown.calls[1].length,3);
const shrunk=await downloadCase({size:3,actual:Uint8Array.of(1,2)});
assert.equal(shrunk.clicks,0);assert.equal(shrunk.listing,0);assert.match(shrunk.message,/File changed/);
const cap=32768,atCap=new Uint8Array(cap).fill(9);
const belowCap=await downloadCase({size:cap-1,actual:new Uint8Array(cap-1)});
assert.equal(belowCap.clicks,1);
assert.deepEqual(belowCap.calls.map(x=>[x.operation,x.length??null]),[['file_stat',null],['file_read',cap]]);
const exact=await downloadCase({size:cap,actual:atCap});
assert.equal(exact.clicks,1);assert.deepEqual(new Uint8Array(await exact.blobs[0].arrayBuffer()),atCap);
assert.deepEqual(exact.calls.map(x=>[x.operation,x.length??null]),[['file_stat',null],['file_read',cap],['file_stat',null]]);
for(const options of [{size:cap,actual:new Uint8Array(cap+1),postSize:cap+1}, {size:cap,actual:atCap,postIdentity:Array(32).fill(8)}, {size:cap,actual:atCap,postIdentity:null}, {size:cap,actual:atCap,denyPost:true}]){
  const result=await downloadCase(options);
  assert.equal(result.clicks,0);assert.equal(result.blobs.length,0);
  assert.deepEqual(result.calls.map(x=>[x.operation,x.length??null]),[['file_stat',null],['file_read',cap],['file_stat',null]]);
}
const exactShrunk=await downloadCase({size:cap,actual:new Uint8Array(cap-1)});
assert.equal(exactShrunk.clicks,0);assert.equal(exactShrunk.calls.length,2);
const tooLarge=await downloadCase({size:cap+1,actual:atCap});
assert.equal(tooLarge.clicks,0);assert.equal(tooLarge.calls.length,1);assert.match(tooLarge.message,/32 KiB/);
const noIdentity=await downloadCase({size:cap,actual:atCap,preIdentity:null});
assert.equal(noIdentity.clicks,0);assert.equal(noIdentity.calls.length,1);
console.log('File Manager download fresh empty grant, lookahead growth/shrink, exact-cap signed stat checks and no false Blob passed.');

// A suspended Bridge timer cannot let a delayed file reply render data
// after the enclosing Inventory/Workspace lifetime ceases to be current.
const lifetimeHost=new Element('div');
let scopeCurrent=true,scopeCalls=0,scopeReply;
ctx.fetch=async(_url,{body})=>{
 scopeCalls++;
 if(JSON.parse(body).operation.operation==='directory_list')return {ok:true,json:async()=>bytes('{"entries":[{"name":"scope.txt","kind":"file"}]}')};
 return {ok:true,json:()=>new Promise(resolve=>{scopeReply=resolve;})};
};
const scopeDispose=f.mount(lifetimeHost,readView,'visibility',()=>{},[],()=>scopeCurrent);
await tick();
const staleRow=lifetimeHost.children[4].children[0];
staleRow.click();await tick();assert.equal(scopeCalls,2);
scopeCurrent=false;
scopeReply(bytes('must not render after expiry'));await tick();
assert.equal(lifetimeHost.children.length,0,'expired response must remove stale File Manager');
staleRow.click();await tick();assert.equal(scopeCalls,2,'detached expired row must not issue a new read');
scopeDispose();assert.equal(timers.size,0);
scopeCurrent=true;
const beforeNew=scopeCalls;
const scopeDispose2=f.mount(lifetimeHost,readView,'visibility',()=>{},[],()=>scopeCurrent);
await tick();
const nextRow=lifetimeHost.children[4].children[0];
scopeCurrent=false;nextRow.click();await tick();
assert.equal(scopeCalls,beforeNew+1,'expired workspace must not issue a newly selected file read');
assert.equal(lifetimeHost.children.length,0);
scopeDispose2();assert.equal(timers.size,0);
console.log('File Manager enclosing view expiry refuses a delayed body and detached actions.');
