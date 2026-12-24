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
const docEvents=new Map();
const document={body:element(),createElement:element,querySelectorAll:()=>[],addEventListener(type,fn){docEvents.set(type,fn);},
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
const grant='11111111-1111-4111-8111-111111111111';
ctx.fixtureGrant=grant;
const bindFixture=()=>vm.runInContext("el('grant').value=fixtureGrant;inventoryGrants.set(fixtureGrant,{id:fixtureGrant,capability:'InventoryRead',target:'Ship',expires:Math.floor(Date.now()/1000)+8_000_000});inventoryScope={ship:shipId,grant:fixtureGrant,expires:inventoryGrants.get(fixtureGrant).expires}",ctx);
const a={id:'first',name:'First',revision:1,resource_type:{id:'server',version:1}};
const b={...a,id:'second',name:'Second'};
ctx.a=a;ctx.b=b;
vm.runInContext("shipId='ship';inventoryData={resources:[a,b],relations:[]}",ctx);bindFixture();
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
document.getElementById('grant').value=grant;
document.getElementById('search').value='';
vm.runInContext("shipId='ship'",ctx);bindFixture();
let oldInventorySignal;
fetcher=(_url,opts)=>{oldInventorySignal=opts.signal;return stalled('',opts);};
const oldInventory=ctx.inventory();
fetcher=async()=>({ok:false,status:504});
await ctx.inventory();
await oldInventory;
assert.ok(oldInventorySignal.aborted);
assert.match(document.getElementById('inventory-state').textContent,/Bridge read timed out/);
console.log('Superseded dashboard and inventory request cancellation passed.');

vm.runInContext("shipId='ship';selected='11111111-1111-4111-8111-111111111111';inventoryData={resources:[a,b],relations:[]}",ctx);bindFixture();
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
vm.runInContext("workspaceData={resource:a,tools:[],file_manager:false,visibility_expires:Math.floor(Date.now()/1000)+60};setTab('files')",ctx);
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
vm.runInContext("inventoryData={resources:[a,unsupported],relations:[]};workspaceData={resource:a,tools:[],file_manager:false,visibility_expires:Math.floor(Date.now()/1000)+60};setTab('files')",ctx);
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

// A resource workspace cannot remain operational while the navigation hides it.
// Mock the renderer's File Manager mount only; the actual Bridge lifecycle is executed.
let mountCalls=0,disposeCalls=0;
ctx.ArcumFiles={mount(){mountCalls++;return ()=>{disposeCalls++;};}};
const currentResource={...a,ship_id:'ship'};
ctx.currentResource=currentResource;
const liveView=()=>({resource:currentResource,tools:[{id:'read',operation:'FileRead',capability:'FilesRead',version:1,availability:'candidate',grants:[grant],valid_until:Math.floor(Date.now()/1000)+60}],file_manager:true,mode:'ready',origin:'fixture',visibility_expires:Math.floor(Date.now()/1000)+60});
vm.runInContext("shipId='ship';inventoryData={resources:[currentResource],relations:[]};navigate('servers')",ctx);
fetcher=async()=>({ok:true,json:async()=>liveView()});
await ctx.workspace(currentResource,'files');
assert.equal(mountCalls,1);
assert.equal(document.getElementById('file-manager').hidden,false);
ctx.navigate('terminal');
const hiddenDisposes=disposeCalls,hiddenFileManager=document.getElementById('file-manager').hidden,hiddenView=vm.runInContext('workspaceData',ctx);
ctx.clearWork();ctx.navigate('servers');
const beforeExpired=mountCalls;
fetcher=async()=>({ok:true,json:async()=>({...liveView(),visibility_expires:Math.floor(Date.now()/1000)-1})});
await ctx.workspace(currentResource,'files');
const staleMounts=mountCalls-beforeExpired;
ctx.clearWork();
assert.deepEqual([hiddenDisposes,hiddenFileManager,hiddenView===null,staleMounts],[1,true,true,0],'Hidden workspace disposed and already-expired reply never mounted');
console.log('Bridge hidden workspace disposal and expired authority reply refusal passed.');

// A late response from a transport that disregards cancellation must never
// render or mount while the operator is on a non-workspace page.
let lateResolve,lateSignal;
fetcher=(_url,options)=>{lateSignal=options.signal;return new Promise(resolve=>{lateResolve=resolve;});};
const beforeLate=mountCalls;
const lateWorkspace=ctx.workspace(currentResource,'files');
ctx.navigate('activity');
assert.equal(lateSignal.aborted,true);
lateResolve({ok:true,json:async()=>liveView()});
await lateWorkspace;
assert.equal(mountCalls,beforeLate);
assert.equal(vm.runInContext('workspaceData',ctx),null);
assert.equal(document.getElementById('workspace-title').textContent,'Select a resource');
// Returning to Servers only restores a view after an explicit resource choice.
ctx.navigate('servers');
assert.equal(mountCalls,beforeLate);

// Leaving the workspace also cancels pending/open Console lifetime, even
// though no actual remote transport is used in this fixture.
let consoleClosed=0;
ctx.closeTestConsole=()=>{consoleClosed++;};
vm.runInContext("consoleAbort=new AbortController();consoleDispose=closeTestConsole;globalThis.pendingConsoleSignal=consoleAbort.signal",ctx);
ctx.navigate('ships');
assert.equal(ctx.pendingConsoleSignal.aborted,true);
assert.equal(consoleClosed,1);
ctx.navigate('servers');

// Virtual clock simulates a suspended browser whose timer has not run yet.
const nativeDate=Date;let clock=Date.now();
ctx.Date=class extends nativeDate{static now(){return clock;}};
let timerKey=0;const fakeTimers=new Map();
ctx.setTimeout=(fn,ms)=>{const id=++timerKey;fakeTimers.set(id,{fn,ms});return id;};
ctx.clearTimeout=id=>fakeTimers.delete(id);
const until=Math.floor(clock/1000)+10;
const boundedView={...liveView(),visibility_expires:until,tools:[{...liveView().tools[0],valid_until:until}]};
fetcher=async()=>({ok:true,json:async()=>boundedView});
await ctx.workspace(currentResource,'files');
const beforeTab=mountCalls,beforeDispose=disposeCalls;
clock=(until+1)*1000;
ctx.setTab('files');
assert.equal(mountCalls,beforeTab,'Tab activation must re-check expiry even if timer has not fired');
assert.equal(disposeCalls,beforeDispose+1);
assert.equal(vm.runInContext('workspaceData',ctx),null);
assert.match(document.getElementById('workspace-state').textContent,/Authority view expired/);

// Missing/malformed or expired candidate/tool/visibility deadlines never mount.
const nextExpiry=Math.floor(clock/1000)+60;
const good={...boundedView,visibility_expires:nextExpiry,tools:[{...boundedView.tools[0],valid_until:nextExpiry}]};
for(const candidate of [{...good,visibility_expires:'bad'}, {...good,tools:[{...good.tools[0],valid_until:null}]}, {...good,tools:[{...good.tools[0],valid_until:nextExpiry-61}]}, {...good,server:{expires_at:0}}]){
 const before=mountCalls;
 fetcher=async()=>({ok:true,json:async()=>candidate});
 await ctx.workspace(currentResource,'files');
 assert.equal(mountCalls,before);
 assert.equal(vm.runInContext('workspaceData',ctx),null);
}

// Console connect click also checks expiry before dynamic import/open, so a
// delayed timer cannot enter the native transport path with a stale view.
const consoleUntil=Math.floor(clock/1000)+1;
ctx.consoleView={...good,terminal_ready:true,file_manager:false,visibility_expires:consoleUntil,tools:[{...good.tools[0],operation:'TerminalOpen',valid_until:consoleUntil}]};
vm.runInContext("workspaceData=consoleView;tab='terminal';showConsole(consoleView)",ctx);
const openConsole=document.getElementById('native-console').children[0];
clock=(consoleUntil+1)*1000;
await openConsole.click();
assert.equal(vm.runInContext('workspaceData',ctx),null);
assert.equal(document.getElementById('native-console').hidden,true);
assert.match(document.getElementById('workspace-state').textContent,/Authority view expired/);

// For a long valid deadline, the platform's maximum timer interval is only
// a checkpoint. It must re-arm without clearing a still-current view.
const longUntil=Math.floor(clock/1000)+4_000_000;
const longView={...good,visibility_expires:longUntil,tools:[{...good.tools[0],valid_until:longUntil}]};
fetcher=async()=>({ok:true,json:async()=>longView});
await ctx.workspace(currentResource,'files');
const [longTimer]=[...fakeTimers].filter(([,t])=>t.ms===2147483647);
assert.ok(longTimer);
clock+=longTimer[1].ms;fakeTimers.delete(longTimer[0]);longTimer[1].fn();
assert.equal(vm.runInContext('workspaceData!==null',ctx),true);
assert.ok([...fakeTimers.values()].some(t=>t.ms<2147483647));
ctx.clearWork();
assert.equal(fakeTimers.size,0);
// Returning to a visible browser tab must also re-check before exposing data.
const resumeUntil=Math.floor(clock/1000)+5;
fetcher=async()=>({ok:true,json:async()=>({...longView,visibility_expires:resumeUntil,tools:[{...longView.tools[0],valid_until:resumeUntil}]})});
await ctx.workspace(currentResource,'files');
clock=(resumeUntil+1)*1000;
const beforeVisible=mountCalls;
docEvents.get('visibilitychange')();
assert.equal(mountCalls,beforeVisible);
assert.equal(vm.runInContext('workspaceData',ctx),null);
assert.deepEqual([...fakeTimers.keys()],[vm.runInContext('inventoryGrantTimer',ctx)]);
console.log('Bridge late hidden response, Console close, delayed expiry, malformed deadlines and long timer checkpoint passed.');

// Real bootstrap + Inventory response lifecycle: a selected grant is
// short-lived even when the browser's timer callback has not run.
const expiryShip='55555555-5555-4555-8555-555555555555';
const secondaryGrant='66666666-6666-4666-8666-666666666666';
const expiryResource={...a,id:'77777777-7777-4777-8777-777777777777',ship_id:expiryShip};
const boot=(expires,extra=[])=>({ship:expiryShip,role:'Pilot',mode:'ready',membership_revision:1,policy_revision:1,fence:1,grants:[{id:grant,capability:'InventoryRead',target:'Ship',expires},...extra]});
const inv={ship:expiryShip,fence:1,resources:[expiryResource],relations:[]};
const response=v=>({ok:true,json:async()=>v});
const untilInventory=Math.floor(clock/1000)+5;
const other={id:secondaryGrant,capability:'InventoryRead',target:'Ship',expires:untilInventory+60};
document.getElementById('grant').value=grant;
document.getElementById('search').value='';
let invCalls=0;
fetcher=async path=>{
 if(path==='/v4/ship/bootstrap')return response(boot(untilInventory,[other]));
 if(path.startsWith('/v4/ship/inventory')){invCalls++;return response(inv);}
 if(path==='/v4/ship/jobs')return response({ship:expiryShip,jobs:[]});
 if(path==='/v4/terminal/orders')return response({ship:expiryShip,orders:[]});
 throw Error(path);
};
await ctx.refresh();
assert.equal(invCalls,1);
assert.equal(vm.runInContext('inventoryData.resources.length',ctx),1);
const detachedCard=document.getElementById('resources').children[0].children[0];
const savedFetcher=fetcher;
let workspaceCalls=0;
fetcher=async(path,options)=>{
 if(path.startsWith('/v4/ship/workspace')){workspaceCalls++;return response({...liveView(),resource:expiryResource,visibility_expires:untilInventory+50,tools:[{...liveView().tools[0],valid_until:untilInventory+50}]});}
 return savedFetcher(path,options);
};
await ctx.workspace(expiryResource,'files');
const expiryDisposals=disposeCalls;
assert.ok(vm.runInContext('workspaceData!==null',ctx));
clock=untilInventory*1000;
docEvents.get('visibilitychange')();
const staleView=vm.runInContext('inventoryData!==null',ctx);
const staleCards=document.getElementById('resources').children.length;
const staleGrant=document.getElementById('grant').value;
assert.deepEqual([staleView,staleCards,staleGrant,invCalls],[false,0,'',1],'Expired selected Inventory grant must remove data and selection without automatically switching scope or issuing a new request');

assert.equal(disposeCalls,expiryDisposals+1);
assert.equal(vm.runInContext('workspaceData',ctx),null);
assert.equal(document.getElementById('file-manager').hidden,true);
assert.equal(document.getElementById('types').children.length,0);
assert.equal(document.getElementById('relations').children.length,0);
assert.equal(document.getElementById('server-total').textContent,'—');
detachedCard.click();
assert.equal(workspaceCalls,1,'detached expired card must not issue a read');
assert.deepEqual(document.getElementById('grant').children.map(x=>x.value),[secondaryGrant]);
// Choosing the surviving scope is an explicit new selection, not a retry.
document.getElementById('grant').value=secondaryGrant;
await ctx.inventory();
assert.equal(invCalls,2);
assert.equal(vm.runInContext('inventoryData.resources.length',ctx),1);
detachedCard.click();
assert.equal(workspaceCalls,1,'an old card cannot be reused under a different captured grant');

// Expiring a sibling preserves the selected current view without a read.
let primaryEnd=Math.floor(clock/1000)+100, siblingEnd=Math.floor(clock/1000)+3;
fetcher=async path=>{
 if(path==='/v4/ship/bootstrap')return response(boot(primaryEnd,[{...other,expires:siblingEnd}]));
 if(path.startsWith('/v4/ship/inventory')){invCalls++;return response(inv);}
 if(path==='/v4/ship/jobs')return response({ship:expiryShip,jobs:[]});
 if(path==='/v4/terminal/orders')return response({ship:expiryShip,orders:[]});
 throw Error(path);
};
await ctx.refresh();
const siblingBaseline=invCalls;
const previousScope=vm.runInContext('inventoryScope',ctx);
clock=siblingEnd*1000;docEvents.get('visibilitychange')();
assert.equal(document.getElementById('grant').value,grant);
assert.deepEqual(document.getElementById('grant').children.map(x=>x.value),[grant]);
assert.equal(vm.runInContext('inventoryScope',ctx),previousScope);
assert.equal(invCalls,siblingBaseline);

// A transport that ignores abort cannot resurrect Inventory after expiry.
let ignoredResolve,ignoredSignal;
const lateEnd=Math.floor(clock/1000)+2;
fetcher=async(path,opts)=>{
 if(path==='/v4/ship/bootstrap')return response(boot(lateEnd));
 if(path.startsWith('/v4/ship/inventory'))return new Promise(resolve=>{ignoredResolve=resolve;ignoredSignal=opts.signal;});
 if(path==='/v4/ship/jobs')return response({ship:expiryShip,jobs:[]});
 if(path==='/v4/terminal/orders')return response({ship:expiryShip,orders:[]});
 throw Error(path);
};
const lateInventory=ctx.refresh();
while(!ignoredResolve)await new Promise(resolve=>setImmediate(resolve));
clock=lateEnd*1000;
docEvents.get('visibilitychange')();
assert.equal(ignoredSignal.aborted,true);
ignoredResolve(response(inv));await lateInventory;
assert.equal(vm.runInContext('inventoryData',ctx),null);
assert.equal(document.getElementById('resources').children.length,0);

// An already-expired or malformed bootstrap deadline cannot cause a read.
let invalidReads=0;
fetcher=async path=>{
 if(path==='/v4/ship/bootstrap')return response(boot(Math.floor(clock/1000),[{...other,expires:'bad'}]));
 if(path.startsWith('/v4/ship/inventory')){invalidReads++;return response(inv);}
 if(path==='/v4/ship/jobs')return response({ship:expiryShip,jobs:[]});
 if(path==='/v4/terminal/orders')return response({ship:expiryShip,orders:[]});
 throw Error(path);
};
await ctx.refresh();
assert.equal(invalidReads,0);
assert.equal(document.getElementById('grant').disabled,true);
assert.equal(document.getElementById('grant').value,'');
// A real scheduled expiry clears a held workspace response, even if its
// response carries an unexpectedly later (synthetic) workspace deadline.
const pendingEnd=Math.floor(clock/1000)+3;
fetcher=async path=>{
 if(path==='/v4/ship/bootstrap')return response(boot(pendingEnd));
 if(path.startsWith('/v4/ship/inventory'))return response(inv);
 if(path==='/v4/ship/jobs')return response({ship:expiryShip,jobs:[]});
 if(path==='/v4/terminal/orders')return response({ship:expiryShip,orders:[]});
 throw Error(path);
};
await ctx.refresh();
let workspaceResolve,workspaceSignal;
fetcher=(_path,opts)=>new Promise(resolve=>{workspaceResolve=resolve;workspaceSignal=opts.signal;});
const previousMounts=mountCalls;
const pendingWorkspace=ctx.workspace(expiryResource,'files');
const expiryTimerId=vm.runInContext('inventoryGrantTimer',ctx);
const grantTick=fakeTimers.get(expiryTimerId);
assert.ok(grantTick);
clock=pendingEnd*1000;fakeTimers.delete(expiryTimerId);grantTick.fn();
assert.equal(workspaceSignal.aborted,true);
workspaceResolve(response({...liveView(),resource:expiryResource,visibility_expires:pendingEnd+50}));await pendingWorkspace;
assert.equal(mountCalls,previousMounts);
assert.equal(vm.runInContext('workspaceData',ctx),null);
assert.equal(vm.runInContext('inventoryData',ctx),null);

// A long browser grant duration must re-arm, not expire early at the
// platform's maximum timer interval.
const farEnd=Math.floor(clock/1000)+4_000_000;
fetcher=async path=>{
 if(path==='/v4/ship/bootstrap')return response(boot(farEnd));
 if(path.startsWith('/v4/ship/inventory'))return response(inv);
 if(path==='/v4/ship/jobs')return response({ship:expiryShip,jobs:[]});
 if(path==='/v4/terminal/orders')return response({ship:expiryShip,orders:[]});
 throw Error(path);
};
await ctx.refresh();
const farTimer=vm.runInContext('inventoryGrantTimer',ctx),farTick=fakeTimers.get(farTimer);
assert.equal(farTick.ms,2147483647);
clock+=farTick.ms;fakeTimers.delete(farTimer);farTick.fn();
assert.ok(vm.runInContext('inventoryData!==null',ctx));
assert.ok(fakeTimers.get(vm.runInContext('inventoryGrantTimer',ctx)).ms<2147483647);
ctx.clear();assert.equal(fakeTimers.size,0);
console.log("Selected Inventory expiry disposes visible and pending work, blocks detached cards and late replies, preserves the surviving explicit scope and rejects malformed deadlines.");
