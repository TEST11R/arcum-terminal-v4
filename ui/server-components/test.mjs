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
}
const timers=new Map();
let timerId=0;
let reopenCalls=0, fetchCalls=0;
let finish;
Object.assign(ctx,{
  document:{createElement:()=>new Element()},
  AbortController,
  setTimeout(fn,delay){
    assert.equal(delay,300000);
    timers.set(++timerId,fn);
    return timerId;
  },
  clearTimeout(id){timers.delete(id);},
  fetch(){
    fetchCalls++;
    return new Promise(resolve=>{finish=resolve;});
  },
});
const host=new Element();
const view={resource:{id:'resource'},tools:[{id:'list',operation:'DirectoryList',availability:'candidate',grants:['grant']}]};
const dispose=f.mount(host,view,'visibility',()=>{reopenCalls++;});
assert.equal(fetchCalls,1);
assert.equal(timers.size,0,'A running file action must not be aborted by idle pause');
finish({ok:true,json:async()=>({bytes:Array.from(new TextEncoder().encode('{"entries":[]}'))})});
await new Promise(resolve=>setImmediate(resolve));
assert.equal(timers.size,1);
const [before]=timers.keys();
host.dispatchEvent(new Event('keydown'));
assert.ok(!timers.has(before),'Activity must reset the idle timer');
const [pause]=timers.values();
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
