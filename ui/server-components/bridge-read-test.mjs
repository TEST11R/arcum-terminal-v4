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
const enrollmentStart=code.indexOf('function clearEnrollment()');
const enrollmentEnd=code.indexOf("el('enroll-open').addEventListener",enrollmentStart);
assert.ok(enrollmentStart>=0 && enrollmentEnd>enrollmentStart);
vm.runInContext(code.slice(enrollmentStart,enrollmentEnd),ctx);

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
assert.match(document.getElementById('workspace-state').textContent,/Bridge read timed out/);
assert.equal(document.getElementById('workspace-state').children.at(-1).textContent,'Retry server details');
assert.equal(document.getElementById('file-manager').hidden,true);
console.log('Bridge read timeout, stalled body, proxy timeout, safe tabs and stale selection checks passed.');

// Superseded dashboard refreshes must abort their transport and cannot reset
// the new generation's state. This does not promise server-side cancellation.
let oldSignal;
fetcher=(_url,opts)=>{oldSignal=opts.signal;return stalled('',opts);};
const oldRefresh=ctx.refresh();
fetcher=async()=>({ok:false,status:503});
await ctx.refresh();
await oldRefresh;
assert.ok(oldSignal.aborted);
assert.match(document.getElementById('status').textContent,/Native authority temporarily unavailable/);
assert.equal(document.getElementById('reload').disabled,false);
const grant='11111111-1111-4111-8111-111111111111';
document.getElementById('grant').value=grant;
vm.runInContext("shipId='ship'",ctx);
let oldInventorySignal;
fetcher=(_url,opts)=>{oldInventorySignal=opts.signal;return stalled('',opts);};
const oldInventory=ctx.inventory();
fetcher=async()=>({ok:false,status:504});
await ctx.inventory();
await oldInventory;
assert.ok(oldInventorySignal.aborted);
assert.match(document.getElementById('inventory-state').textContent,/Bridge read timed out/);
console.log('Superseded dashboard and inventory request cancellation passed.');

vm.runInContext("shipId='ship';selected='11111111-1111-4111-8111-111111111111';inventoryData={resources:[a,b],relations:[]}",ctx);
let oldJobsSignal;
fetcher=(path,options)=>{assert.equal(path,'/v4/ship/jobs');oldJobsSignal=options.signal;return stalled(path,options);};
const oldJobs=ctx.refreshJobs(true);
fetcher=async()=>({ok:true,json:async()=>({ship:'ship',jobs:[
 {id:'33333333-3333-4333-8333-333333333333',resource:grant,capability:'FilesRead',phase:'Succeeded',admitted_at:1,ended_at:2},
 {id:'44444444-4444-4444-8444-444444444444',resource:'22222222-2222-4222-8222-222222222222',capability:'FilesWrite',phase:'Admitted',admitted_at:3},
]})});
await ctx.refreshJobs(true);
await oldJobs;
assert.ok(oldJobsSignal.aborted);
assert.equal(document.getElementById('resource-jobs').children.length,1);
assert.match(document.getElementById('resource-jobs').children[0].textContent,/FilesRead.*Succeeded/);
assert.equal(document.getElementById('resource-jobs-state').textContent,'Operation history updated.');
assert.equal(document.getElementById('resource-jobs-refresh').disabled,false);
fetcher=async()=>({ok:false,status:503});
await ctx.refreshJobs(true);
assert.match(document.getElementById('resource-jobs-state').textContent,/temporarily unavailable/);
assert.equal(document.getElementById('resource-jobs').children.length,1);
assert.match(document.getElementById('resource-jobs').children[0].textContent,/unavailable/);
assert.equal(document.getElementById('jobs').children.length,0);
assert.equal(document.getElementById('server-jobs').textContent,'—');
console.log('Resource operation history refresh checks passed.');

assert.equal(vm.runInContext("moduleFor(a,'files').id",ctx),'server.file-manager');
assert.equal(vm.runInContext("moduleFor(a,'terminal').id",ctx),'server.xterm');
assert.equal(vm.runInContext("moduleFor({...a,resource_type:{id:'server',version:2}},'files')",ctx),undefined);
assert.equal(vm.runInContext("moduleFor({...a,resource_type:{id:'storage',version:1}},'files')",ctx),undefined);
vm.runInContext("workspaceData={resource:a,tools:[],file_manager:false};setTab('files')",ctx);
assert.equal(document.getElementById('workspace-tab-note').dataset.inventoryModule,'server.file-manager');
assert.match(document.getElementById('workspace-tab-note').textContent,/File Manager is unavailable/);
assert.equal(document.getElementById('file-manager').hidden,true);
vm.runInContext("setTab('overview')",ctx);
assert.equal(document.getElementById('workspace-tab-note').dataset.inventoryModule,undefined);
const mapping=JSON.parse(await readFile(new URL('../../docs/reference/inventory-mapping.json',import.meta.url),'utf8'));
const implemented=mapping.inventory_modules['server/1'].filter(module=>module.status!=='reserved');
const runtimeModules=JSON.parse(vm.runInContext("JSON.stringify(modulesFor(a).map(({label,...module})=>module))",ctx));
assert.deepEqual(runtimeModules,implemented,'Keep the runtime and developer module mappings in sync');
console.log('Inventory module mapping and authorization display checks passed.');

// A newer Server schema is still Inventory, but must not inherit v1 module tabs.
const unsupported={...a,id:'future-server',resource_type:{id:'server',version:2},ship_id:'ship'};
ctx.unsupported=unsupported;
vm.runInContext("inventoryData={resources:[a,unsupported],relations:[]};workspaceData={resource:a,tools:[],file_manager:false};setTab('files')",ctx);
assert.equal(document.getElementById('workspace-tab-note').dataset.inventoryModule,'server.file-manager');
fetcher=stalled;
const pendingUnsupported=ctx.workspace(unsupported,'files');
assert.equal(document.getElementById('server-tabs').hidden,true);
assert.equal(document.getElementById('workspace-tab-note').dataset.inventoryModule,undefined);
assert.equal(document.getElementById('file-manager').hidden,true);
fetcher=async()=>({ok:true,json:async()=>({resource:unsupported,tools:[],file_manager:false,mode:'ready',origin:'fixture',visibility_expires:Math.floor(Date.now()/1000)+60})});
await ctx.workspace(unsupported,'terminal');
await pendingUnsupported;
assert.equal(document.getElementById('server-tabs').hidden,true);
assert.equal(document.getElementById('workspace-tab-note').dataset.inventoryModule,undefined);
ctx.setTab('files');
assert.equal(document.getElementById('file-manager').hidden,true);
assert.equal(document.getElementById('workspace-tab-note').dataset.inventoryModule,undefined);
ctx.clearWork();
console.log('Unsupported resource versions cannot inherit Server v1 module tabs or stale module metadata.');

// Freshness uses the earliest authority or sample deadline. No polling is
// added to the SSDB request path. Malformed and future-dated views fail closed.
const observation={server:{expires_at:250},visibility_expires:260,observation:{observed_at:100}};
assert.equal(ctx.observationDeadline(observation),220);
assert.equal(ctx.freshObservation(observation,219.999),true);
assert.equal(ctx.freshObservation(observation,220),false);
assert.equal(ctx.freshObservation(observation,95),true);
assert.equal(ctx.freshObservation(observation,94.999),false);
assert.equal(ctx.freshObservation({...observation,visibility_expires:190},190),false);
assert.equal(ctx.freshObservation({...observation,server:{expires_at:180}},180),false);
assert.equal(ctx.freshObservation({...observation,server:{expires_at:null}},219),true);
for(const value of [undefined,null,{}, {...observation,observation:null},{...observation,visibility_expires:null},{...observation,server:{expires_at:'250'}},{...observation,observation:{observed_at:NaN}},{...observation,observation:{observed_at:Number.MAX_SAFE_INTEGER}}])assert.equal(ctx.freshObservation(value,100),false);
assert.equal(ctx.freshObservation(observation,Infinity),false);
// An expired signed sample cannot remain labeled live after re-rendering.
ctx.expiredView={...observation,resource:a,tools:[],observation:{observed_at:100}};
vm.runInContext("workspaceData=expiredView;el('workspace-state').textContent='Signed device observation received';renderObservation('monitoring')",ctx);
assert.equal(document.getElementById('workspace-state').textContent,'Signed device sample expired or unavailable');
assert.match(document.getElementById('observation').children.at(-1).textContent,/No fresh signed sample/);
vm.runInContext("clearWork()",ctx);
console.log('Signed observation expiry display checks passed.');
