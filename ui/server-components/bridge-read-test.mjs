import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';
const code=await readFile(new URL('../../crates/arcum-control/src/native_bridge_assets/bridge.js',import.meta.url),'utf8');
const elements=new Map();
function element(){
 return {children:[],hidden:false,value:'grant',dataset:{},classList:{toggle(){},remove(){},add(){}},
  replaceChildren(){this.children=[];this.textContent='';},append(...nodes){this.children.push(...nodes);},
  addEventListener(type,fn){this[type]=fn;},querySelectorAll(){return [];},setAttribute(){}};
}
const document={body:element(),createElement:element,querySelectorAll:()=>[],addEventListener(){},
 getElementById(id){if(!elements.has(id))elements.set(id,{...element(),parentElement:element()});return elements.get(id);}};
let fetcher;
const ctx=vm.createContext({document,fetch:(...args)=>fetcher(...args),AbortController,DOMException,setTimeout,clearTimeout});
const setup=code.slice(0,code.indexOf("document.querySelectorAll('[data-page]')"));
vm.runInContext(setup,ctx);
const read=(path,opts)=>ctx.get(path,opts);
const stalled=(_url,{signal})=>new Promise((_,reject)=>signal.addEventListener('abort',()=>reject(signal.reason),{once:true}));
fetcher=stalled;
await assert.rejects(read('/read',{timeout:10}),{name:'TimeoutError',message:'Bridge read timed out'});
fetcher=(_url,opts)=>Promise.resolve({ok:true,json:()=>stalled('',opts)});
await assert.rejects(read('/read',{timeout:10}),{name:'TimeoutError'});
fetcher=async()=>({ok:false,status:504});
await assert.rejects(read('/read'),/Bridge read timed out/);
const a={id:'first',name:'First',revision:1,resource_type:{id:'server',version:1}};
const b={...a,id:'second',name:'Second'};
ctx.a=a;ctx.b=b;
vm.runInContext("shipId='ship';inventoryData={resources:[a,b],relations:[]}",ctx);
fetcher=stalled;
const first=ctx.workspace(a,'files');
assert.equal(document.getElementById('server-tabs').hidden,false);
assert.equal(document.getElementById('file-manager').hidden,true);
assert.match(document.getElementById('workspace-tab-note').textContent,/No operations are enabled/);
fetcher=async()=>({ok:false,status:504});
await ctx.workspace(b,'terminal');
await first;
assert.equal(document.getElementById('workspace-title').textContent,'Second');
assert.equal(document.getElementById('workspace-state').textContent,'Bridge read timed out');
assert.equal(document.getElementById('workspace-state').children.at(-1).textContent,'Retry server details');
assert.equal(document.getElementById('file-manager').hidden,true);
console.log('Bridge read timeout, stalled body, proxy timeout, safe tabs and stale selection checks passed.');
