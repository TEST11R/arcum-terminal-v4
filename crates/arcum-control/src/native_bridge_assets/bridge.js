'use strict';
// Signed observations are historical data after their freshness deadline.
// This helper does not fetch, poll, or grant any execution permission.
function observationDeadline(view){
 const sample=view?.observation,server=view?.server;
 if(!server||!sample||!Number.isSafeInteger(sample.observed_at)||sample.observed_at<=0||!Number.isSafeInteger(view.visibility_expires))return null;
 const ends=[sample.observed_at+120,view.visibility_expires];
 if(server.expires_at!=null){if(!Number.isSafeInteger(server.expires_at))return null;ends.push(server.expires_at);}
 if(!ends.every(Number.isSafeInteger))return null;
 return Math.min(...ends);
}
function freshObservation(view,now=Date.now()/1000){
 const end=observationDeadline(view);
 return end!==null&&Number.isFinite(now)&&view.observation.observed_at<=now+5&&now<end;
}
const el=id=>document.getElementById(id);
const node=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=String(text);if(cls)e.className=cls;return e;};
let gen=0, invGen=0, workGen=0, shipId=null, inventoryData=null, jobData=[], selected=null, selectedType='all';
let generatedCommand='',generatedToken='',generatedTokenId=null,enrollmentEpoch=0;
let disposeFileManager=null;
let consoleDispose=null,consoleEpoch=0,consoleAbort=null;
function clearConsole(){consoleEpoch++;consoleAbort?.abort();consoleAbort=null;consoleDispose?.();consoleDispose=null;const h=el('native-console');if(h){h.hidden=true;h.replaceChildren();}}
function showConsole(view){
 const host=el('native-console');if(!host)return;host.hidden=false;
 const open=node('button','Connect xterm','primary');open.type='button';host.append(open);
 open.addEventListener('click',async()=>{
  const seq=++consoleEpoch,controller=new AbortController();consoleAbort=controller;open.disabled=true;host.replaceChildren(node('p','Opening an authorized terminal…','meta'));
  try{const {connectConsole}=await import('/v4/console-assets/terminal-client.mjs');
   if(seq!==consoleEpoch||workspaceData!==view||tab!=='terminal')return;
   const dispose=await connectConsole(host,view,el('grant').value,controller.signal);
   if(seq!==consoleEpoch||workspaceData!==view||tab!=='terminal'){dispose?.();return;}
   consoleDispose=dispose;
  }catch(e){if(seq===consoleEpoch)host.replaceChildren(node('p','Terminal connection failed. Re-select the server to open a new session.','error'));}
 });
}

function clearFileManager(){clearConsole();if(disposeFileManager){disposeFileManager();disposeFileManager=null;}el('file-manager').hidden=true;document.body.classList.remove('file-workspace');}
let workspaceRequest=null,inventoryRequest=null,refreshRequest=null,jobsRequest=null;
let observationTimer=null;
let expiryTimer=null,page='bridge',menu=null,workspaceData=null,tab='overview';
const uuid=v=>typeof v==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);
const date=v=>v==null?'—':new Date(v*1000).toLocaleString();
const key=r=>r.resource_type.id+' / v'+r.resource_type.version;
const inventoryModules=new Map([
 ['server / v1',[
  {tab:'monitoring',id:'server.monitoring',label:'Monitoring',operations:['HostFacts','ServerMetrics','ServerDescribe']},
  {tab:'files',id:'server.file-manager',label:'File Manager',operations:['FileRead','FileStat','DirectoryList','FileUpload','FileCreate','DirectoryCreate','DirectoryRemove','FileMove','FileReplace','FileRemove','FileSetMode']},
  {tab:'terminal',id:'server.xterm',label:'Console / xterm',operations:['TerminalOpen']},
  {tab:'services',id:'server.services',label:'Services',operations:['ServiceStatus']},
  {tab:'connection',id:'server.connection',label:'Connection & access',operations:[]},
 ]],
]);
const modulesFor=resource=>resource?(inventoryModules.get(key(resource))??[]):[];
const moduleFor=(resource,tab)=>modulesFor(resource).find(module=>module.tab===tab);

const operationNames={TerminalOpen:'Open terminal',HostFacts:'Host facts',ServerMetrics:'Server metrics',ServerDescribe:'Verify server details',ServiceStatus:'Service status',FileRead:'Read file',FileStat:'File metadata',DirectoryList:'Directory preview',FileUpload:'Upload files',FileCreate:'Create new file',DirectoryCreate:'Create folder',FileMove:'Rename / move file',FileReplace:'Edit small file',FileRemove:'Delete small file'};
const availability={candidate:'Eligible for fresh admission',no_grant:'No matching operation grant',no_binding:'No connector binding',stale_binding:'Binding stale or inactive',no_enrollment:'No compatible enrolled connector',policy_blocked:'Execution policy blocks this operation',mode_blocked:'Ship operating mode blocks this operation',issuer_unavailable:'Qualified issuer unavailable',allocation_unqualified:'Rental entitlement not qualified',provider_unavailable:'Operation unavailable on the current runtime'};
const READ_TIMEOUT_MS=70000;
const WORKSPACE_SLOW_MS=5000;
async function get(path,{controller=new AbortController(),timeout=READ_TIMEOUT_MS}={}){
 const timer=setTimeout(()=>controller.abort(new DOMException('Bridge read timed out','TimeoutError')),timeout);
 try{
  const r=await fetch(path,{credentials:'same-origin',cache:'no-store',redirect:'error',signal:controller.signal,headers:{Accept:'application/json'}});
  if(!r.ok)throw Error(r.status===401?'Session expired or invalid; sign in again':r.status===403?'Access denied':r.status===409?'Authority changed; refresh':r.status===504?'Bridge read timed out; refresh to retry':r.status===503?'Native authority temporarily unavailable; refresh to retry':'Native service unavailable');
  return await r.json();
 }finally{clearTimeout(timer);}
}
function field(target,label,value){el(target).append(node('dt',label),node('dd',value));}
function clearWork(){clearTimeout(observationTimer);observationTimer=null;workspaceRequest?.abort();workspaceRequest=null;clearFileManager();++workGen;selected=null;workspaceData=null;el('server-tabs').hidden=true;el('observation').hidden=true;el('observation').replaceChildren();el('server-related').parentElement.hidden=false;el('workspace-tab-note').replaceChildren();delete el('workspace-tab-note').dataset.inventoryModule;el('resource-detail').hidden=false;el('tools').hidden=false;clearTimeout(expiryTimer);el('resource-detail').replaceChildren();el('tools').replaceChildren();el('resource-jobs').replaceChildren();el('resource-jobs-refresh').hidden=true;el('resource-jobs-state').textContent='';el('server-related').replaceChildren();el('workspace-title').textContent='Select a resource';el('workspace-state').textContent='Only operations registered for the selected type are shown.';}
function clearInventory(){if(inventoryRequest){inventoryRequest.abort();inventoryRequest=null;}inventoryData=null;selectedType='all';renderCollections();el('resources').replaceChildren();el('relations').replaceChildren();el('types').replaceChildren();el('boxes').replaceChildren();el('server-total').textContent='—';clearWork();}
function clear(){el('enroll-open').hidden=true;clearEnrollment();el('enroll-panel').hidden=true;shipId=null;clearInventory();jobData=[];el('ship').replaceChildren();el('grant').replaceChildren();el('grant').disabled=true;el('jobs').replaceChildren();el('orders').replaceChildren();el('orders-state').textContent='';el('inventory-state').textContent='';el('jobs-state').textContent='';}
function status(text,error=false){el('status').textContent=text;el('status').className=error?'error':'';}
function grantTitle(g){let t=g.target;return (typeof t==='string'?t:t.Resource?'Resource '+t.Resource:t.Group?'Group '+t.Group.id:'Scoped')+' · '+date(g.expires);}
function isServer(r){return r.resource_type.id==='server';}
function closeMenu(){if(menu){menu.remove();menu=null;}}
function navigate(p){closeMenu();page=p;el('server-summary').hidden=p!=='servers';document.body.dataset.page=p;for(const b of document.querySelectorAll('#pages button')){b.classList.toggle('selected',b.dataset.page===p);b.setAttribute('aria-current',b.dataset.page===p?'page':'false');}const names={bridge:['Bridge','Your command center for infrastructure.'],inventory:['Universal Inventory','Find and organize every visible resource aboard your Ship.'],servers:['Servers','Monitor and manage compute resources aboard your Ship.'],terminal:['The Terminal','Marketplace and your native acquisition records.'],ships:['Ships','Your authenticated Ship membership.'],activity:['Activity','Your recorded operations.']};el('page-title').textContent=names[p][0];el('page-description').textContent=names[p][1];el('inventory-title').textContent=p==='servers'?'Server inventory':'Inventory boxes';selectedType='all';if(selected&&p==='servers'&&!inventoryData?.resources.some(r=>r.id===selected&&isServer(r)))clearWork();renderTypes();renderResources();}
function renderTypes(){el('server-total').textContent=inventoryData?inventoryData.resources.filter(isServer).length:'—';el('types').replaceChildren();el('boxes').replaceChildren();if(!inventoryData)return;const counts=new Map();for(const r of inventoryData.resources)counts.set(key(r),(counts.get(key(r))||0)+1);for(const [t,count] of [['all',inventoryData.resources.length],...counts.entries()]){const name=t==='all'?'All resources':t;const select=()=>{selectedType=t;renderTypes();renderResources();};const b=node('button',name+' · '+count,t===selectedType?'selected':'');b.type='button';b.setAttribute('aria-pressed',String(t===selectedType));b.addEventListener('click',select);el('types').append(b);if(t!=='all'){const box=node('button',undefined,'box-type'+(t===selectedType?' selected':''));box.append(node('span','▧','cube'),node('strong',t.split(' / ')[0]),node('span',count+' resources','meta'));box.addEventListener('click',select);el('boxes').append(box);}}}
function quickActions(r,wrap){closeMenu();const m=node('div',undefined,'quick-menu');menu=m;m.append(node('strong',r.name),node('p',key(r),'meta'),node('h3','WORKSPACE'));const open=node('button','↗ Open workspace');open.addEventListener('click',()=>{closeMenu();workspace(r);});m.append(open);for(const {tab:t,label,id} of modulesFor(r)){const b=node('button',label);b.dataset.inventoryModule=id;b.addEventListener('click',()=>{closeMenu();workspace(r,t);el('workspace-title').scrollIntoView({block:'nearest'});});m.append(b);}const copy=node('button','▧ Copy resource name');copy.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(r.name);copy.textContent='Copied';}catch(e){copy.textContent='Clipboard unavailable';}});m.append(copy);if(isServer(r)&&!el('enroll-open').hidden){const renew=node('button','Renew access token');renew.addEventListener('click',()=>{closeMenu();el('enroll-open').click();el('enroll-target').value=r.id;});m.append(renew);}wrap.append(m);}
function renderCollections(){
 const filter=el('collection-filter');
 const all=node('option','All groups and labels');all.value='';
 filter.replaceChildren(all);
 const collections=inventoryData?.collections??[];
 for(const [kind,label] of [['Group','Groups'],['Label','Labels']]){
  const items=collections.filter(c=>c.kind===kind);
  if(!items.length)continue;
  const group=node('optgroup');group.label=label;
  for(const c of items){const option=node('option',c.name);option.value=c.id;group.append(option);}
  filter.append(group);
 }
 filter.hidden=filter.options.length===1;
}
function renderResources(){closeMenu();el('resources').replaceChildren();if(!inventoryData)return;const q=el('search').value.trim().toLowerCase();const collection=inventoryData.collections?.find(c=>c.id===el('collection-filter').value);const members=collection?new Set(collection.resources):null;const rows=inventoryData.resources.filter(r=>(!members||members.has(r.id))&&(page!=='servers'||isServer(r))&&(selectedType==='all'||key(r)===selectedType)&&(!q||(r.name+' '+key(r)).toLowerCase().includes(q)));for(const r of rows){const wrap=node('div',undefined,'resource-wrap'+(selected===r.id?' selected':''));const card=node('button',undefined,'resource');card.type='button';card.setAttribute('aria-pressed',String(selected===r.id));card.append(node('span','▥','cube'),node('strong',r.name),node('div',key(r),'meta'),node('div','Revision '+r.revision,'meta'));card.addEventListener('click',()=>workspace(r));const quick=node('button','…','quick');quick.setAttribute('aria-label','Quick options for '+r.name);quick.addEventListener('click',e=>{e.stopPropagation();quickActions(r,wrap);});wrap.append(card,quick);el('resources').append(wrap);}if(!rows.length)el('resources').append(node('p','No matching visible resources.'));}
function renderResourceJobs(){el('resource-jobs-refresh').hidden=!selected;el('resource-jobs').replaceChildren();el('server-jobs').textContent=inventoryData?jobData.filter(j=>['DispatchClaimed','CancelRequested','Admitted'].includes(j.phase)&&inventoryData.resources.some(r=>isServer(r)&&r.id===j.resource)).length:'—';if(!selected)return;const rows=jobData.filter(j=>j.resource===selected);for(const j of rows.slice(0,10))el('resource-jobs').append(node('li',j.capability+' · '+j.phase+' · '+date(j.admitted_at)));if(!rows.length)el('resource-jobs').append(node('li','No recorded own operations for this resource.','meta'));}
async function workspace(r,requestedTab='overview'){clearWork();selected=r.id;const seq=++workGen,ship=shipId,grant=el('grant').value;renderResources();el('workspace-title').textContent=r.name;el('workspace-state').textContent='Resolving registered operations…';renderResourceJobs();
 const controller=new AbortController();workspaceRequest=controller;
 const supported=modulesFor(r).length>0;el('server-tabs').hidden=!supported;setTab(moduleFor(r,requestedTab)?requestedTab:'overview');
 const slow=setTimeout(()=>{if(seq===workGen)el('workspace-state').textContent='Server details are taking longer than expected. You can select another server.';},WORKSPACE_SLOW_MS);
 try{const v=await get('/v4/ship/workspace?grant='+encodeURIComponent(grant)+'&resource='+encodeURIComponent(r.id),{controller});if(seq!==workGen||ship!==shipId)return;
 if(v.resource.ship_id!==ship||v.resource.id!==r.id||v.resource.revision!==r.revision||key(v.resource)!==key(r))throw Error('Inventory changed; refresh');
 field('resource-detail','Type',key(v.resource));field('resource-detail','Origin',v.origin);field('resource-detail','Mode',v.mode);el('ship-mode').textContent=v.mode.toUpperCase();field('resource-detail','Resource ID',v.resource.id);
 el('workspace-state').textContent=freshObservation(v)?'Signed device observation received':v.observation?'Signed device sample expired or unavailable':v.server?.enrollment==='enrolled'?'Enrolled · waiting for device observation':v.tools.length?'Registered operations · discovery only':'No active device observation or operation adapter.';
 if(v.server){field('resource-detail','Access expires',v.server.expires_at?date(v.server.expires_at):'Legacy enrollment');field('resource-detail','Capabilities',(v.server.capabilities||[]).join(', ')||'None');const d=v.server.details;field('resource-detail','Enrollment',v.server.enrollment.replaceAll('_',' '));field('resource-detail','Connector binding',v.server.binding.replaceAll('_',' '));field('resource-detail','Generation',v.server.generation??'Not enrolled');field('resource-detail','Last verified sample',v.observation?date(v.observation.observed_at):'Not observed');if(d){field('resource-detail','Kernel',d.os_name+' '+d.os_version);field('resource-detail','Architecture',d.architecture);field('resource-detail','Logical CPUs',d.cpu_count);field('resource-detail','RAM bytes',d.ram_bytes);field('resource-detail','Details recorded',date(d.observed_at));field('resource-detail','Evidence',d.current_generation?'Current enrolled generation':'Historical; needs re-verification');}else{field('resource-detail','Verified server details','Not recorded');}}
 const related=inventoryData.relations.filter(e=>e.source===r.id||e.target===r.id);for(const e of related){const other=inventoryData.resources.find(x=>x.id===(e.source===r.id?e.target:e.source));if(!other)continue;const b=node('button',(e.source===r.id?'→ ':'← ')+e.kind+' · '+other.name);b.addEventListener('click',()=>{if(page==='servers'&&!isServer(other))navigate('inventory');workspace(other);});el('server-related').append(b);}if(!el('server-related').children.length)el('server-related').append(node('p','No visible related resources.','meta'));
 workspaceData=v;el('server-tabs').hidden=modulesFor(v.resource).length===0;setTab(moduleFor(v.resource,tab)?tab:'overview');
 const expiry=Math.min(v.visibility_expires,v.server?.expires_at??Infinity,...v.tools.filter(t=>t.valid_until).map(t=>t.valid_until));expiryTimer=setTimeout(()=>{if(seq===workGen){clearWork();renderResources();el('workspace-state').textContent='Authority view expired. Select the resource again.';}},Math.max(0,Math.min(2147483647,expiry*1000-Date.now())));
 }catch(e){if(seq!==workGen)return;el('resource-detail').replaceChildren();el('tools').replaceChildren();el('workspace-state').textContent=e.message;
 if(e.name!=='AbortError'&&!e.message.startsWith('Session expired')&&e.message!=='Access denied'&&e.message!=='Authority changed; refresh'&&e.message!=='Inventory changed; refresh'){
  const retry=node('button','Retry server details');retry.type='button';retry.addEventListener('click',()=>workspace(r,tab));el('workspace-state').append(' ',retry);
 }
 }finally{clearTimeout(slow);if(workspaceRequest===controller)workspaceRequest=null;}}
function renderTools(t){el('tools').replaceChildren();if(!workspaceData)return;const operations=moduleFor(workspaceData.resource,t)?.operations??[];const rows=workspaceData.tools.filter(x=>t==='overview'||operations.includes(x.operation));for(const x of rows){const card=node('article',undefined,'tool');card.append(node('strong',operationNames[x.operation]||x.operation),node('div',x.capability+' · tool v'+x.version,'meta'),node('div',availability[x.availability]||'Unavailable',x.availability==='candidate'?'candidate':'warning'),node('div',x.grants.length+' matching grants','meta'));if(x.valid_until)card.append(node('div','Discovery expires '+date(x.valid_until),'meta'));el('tools').append(card);}}
function renderObservation(t){
 clearTimeout(observationTimer);observationTimer=null;
 const view=workspaceData,p=el('observation'),fresh=freshObservation(view);
 if(view?.observation&&!fresh&&el('workspace-state').textContent==='Signed device observation received')el('workspace-state').textContent='Signed device sample expired or unavailable';
 if(fresh){
  const delay=Math.max(1,Math.ceil(observationDeadline(view)*1000-Date.now()));
  observationTimer=setTimeout(()=>{if(workspaceData===view)renderObservation(tab);},delay);
 }
 p.replaceChildren();p.hidden=!view?.server||!['overview','monitoring','connection'].includes(t);if(p.hidden)return;
 const o=view.observation,refresh=node('button','Refresh observation');refresh.type='button';refresh.addEventListener('click',()=>{if(workspaceData===view)workspace(view.resource,t);});p.append(node('h3','Device monitoring'),refresh);if(!fresh){p.append(node('p','No fresh signed sample. Enrollment is not a live signal.','meta'));return;}p.append(node('p','Signed sample · '+date(o.observed_at),'candidate'));const m=o.metrics,grid=node('div',undefined,'metric-grid');const metric=(label,value)=>{const c=node('div',undefined,'metric-tile');c.append(node('span',label,'meta'),node('strong',value));grid.append(c);};const gib=n=>(n/1073741824).toFixed(2)+' GiB';metric('CPU utilization',o.cpu_percent==null?'Collecting interval':o.cpu_percent.toFixed(1)+'%');metric('Logical CPUs',m.logical_cpu_count);metric('Memory used',gib(m.memory_total_bytes-m.memory_available_bytes)+' / '+gib(m.memory_total_bytes));metric('Memory usage',(100*(1-m.memory_available_bytes/m.memory_total_bytes)).toFixed(1)+'%');metric('Load averages',m.load_milli.map(x=>(x/1000).toFixed(2)).join(' / '));metric('Uptime',Math.floor(m.uptime_seconds/86400)+'d '+Math.floor(m.uptime_seconds%86400/3600)+'h');const fs=o.io?.root_filesystem,net=o.io?.network;
 if(fs)metric('Root storage available',gib(fs.available_bytes)+' / '+gib(fs.total_bytes));
 if(net){metric('Network received',gib(net.received_bytes));metric('Network transmitted',gib(net.transmitted_bytes));}
 p.append(grid,node('p',o.kernel+' · '+o.architecture,'meta'));}
function setTab(t){if(workspaceData&&t!=='overview'&&!moduleFor(workspaceData.resource,t))t='overview';clearFileManager();tab=t;const module=moduleFor(workspaceData?.resource,t),note=el('workspace-tab-note');if(module)note.dataset.inventoryModule=module.id;else delete note.dataset.inventoryModule;for(const b of el('server-tabs').querySelectorAll('button')){b.classList.toggle('selected',b.dataset.tab===t);b.setAttribute('aria-pressed',String(b.dataset.tab===t));}el('resource-detail').hidden=!['overview','connection'].includes(t);el('tools').hidden=!['files','services','terminal','overview'].includes(t);renderTools(t);el('server-related').parentElement.hidden=t!=='overview';const notes={overview:'',monitoring:'Live device-signed Linux samples. CPU utilization is calculated from consecutive samples.',terminal:workspaceData?.terminal_ready?'Connect using the current terminal operation grant.':'Console is unavailable: no current qualified terminal runtime and operation grant.',files:workspaceData?.file_manager?'Directory listing, read, create, move, edit and delete require separate operation grants.':'File Manager is unavailable: the native file runtime is not ready or no file operation grant is eligible.',services:'Exact systemd service status is read-only. Start, stop and restart require separate qualified management authority.',logs:'No qualified log stream is connected. See recorded operation history below.',connection:'Enrollment and signed observations are independent of command execution bindings.'};el('workspace-tab-note').textContent=!workspaceData&&t!=='overview'?'Checking or awaiting current server access. No operations are enabled.':notes[t]||'';if(workspaceData&&['files','terminal','services'].includes(t)){const blocked=[];if(workspaceData.mode!=='ready')blocked.push('Ship mode: '+workspaceData.mode);if(workspaceData.server?.binding!=='bound')blocked.push('Connector: '+(workspaceData.server?.binding||'unknown').replaceAll('_',' '));if(!freshObservation(workspaceData))blocked.push('No fresh signed device observation');if(blocked.length)el('workspace-tab-note').append(node('p',blocked.join(' · '),'warning'));}renderObservation(t);if(module?.id==='server.xterm'&&workspaceData?.terminal_ready)showConsole(workspaceData);if(module?.id==='server.file-manager'&&workspaceData.file_manager){el('workspace-tab-note').textContent='';const host=el('file-manager');host.hidden=false;document.body.classList.add('file-workspace');const destinations=(inventoryData?.resources??[]).filter(r=>r.id!==workspaceData.resource.id&&modulesFor(r).some(m=>m.id==='server.file-manager'));disposeFileManager=ArcumFiles.mount(host,workspaceData,el('grant').value,()=>workspace(workspaceData.resource,'files'),destinations);}}
el('server-tabs').querySelectorAll('button').forEach(b=>b.addEventListener('click',()=>setTab(b.dataset.tab)));
async function inventory(){const seq=++invGen,ship=shipId,grant=el('grant').value;clearInventory();if(!ship||!uuid(grant)){el('inventory-state').textContent='No current InventoryRead grant.';return;}el('inventory-state').textContent='Loading authorized resources…';const controller=new AbortController();inventoryRequest=controller;
 try{const v=await get('/v4/ship/inventory?grant='+encodeURIComponent(grant),{controller});if(seq!==invGen||ship!==shipId)return;if(v.ship!==ship)throw Error('Ship changed; refresh');inventoryData=v;renderCollections();renderTypes();renderResources();const names=new Map(v.resources.map(r=>[r.id,r.name]));for(const r of v.relations)if(names.has(r.source)&&names.has(r.target))el('relations').append(node('li',names.get(r.source)+' → '+r.kind+' → '+names.get(r.target)));if(!v.relations.length)el('relations').append(node('li','No visible relationships','meta'));el('inventory-state').textContent=v.resources.length+' visible resources · fence '+v.fence;renderResourceJobs();
 }catch(e){if(seq!==invGen)return;clearInventory();el('inventory-state').textContent=e.message;}finally{if(inventoryRequest===controller)inventoryRequest=null;}}
function showJobs(v){jobData=v.jobs;el('jobs').replaceChildren();for(const j of jobData){const tr=node('tr');for(const [i,t] of [j.id,j.resource,j.capability,j.phase,date(j.admitted_at),date(j.ended_at)].entries())tr.append(node('td',t,i===3&&['DispatchClaimed','CancelRequested'].includes(j.phase)?'warning':''));el('jobs').append(tr);}el('jobs-state').textContent=jobData.length?jobData.length+' own operations':'No own operations recorded.';renderResourceJobs();}
async function refreshJobs(announce=false){
 const ship=shipId,seq=gen;
 if(!ship)return;
 jobsRequest?.abort();
 const controller=new AbortController();
 jobsRequest=controller;
 const current=()=>jobsRequest===controller&&seq===gen&&ship===shipId;
 const button=el('resource-jobs-refresh'),status=el('resource-jobs-state');
 button.disabled=true;
 if(announce)status.textContent='Loading operation history…';
 try{
  const result=await get('/v4/ship/jobs',{controller});
  if(!current())return;
  if(result.ship!==ship)throw Error('Ship changed; refresh');
  showJobs(result);
  if(announce&&selected)status.textContent='Operation history updated.';
 }catch(error){
  if(current()){
   el('jobs-state').textContent=error.message;
   if(announce&&selected)status.textContent=error.message;
  }
 }finally{
  if(jobsRequest===controller){
   jobsRequest=null;
   button.disabled=false;
  }
 }
}
function showOrders(v){el('orders').replaceChildren();for(const o of v.orders){const tr=node('tr');const currency=String.fromCharCode(...o.currency);for(const t of [o.id,o.term,o.amount_minor+' '+currency,date(o.starts),date(o.ends),o.state,o.budget_held?'Held':'Not held'])tr.append(node('td',t));el('orders').append(tr);}el('orders-state').textContent=v.orders.length?v.orders.length+' own acquisitions':'No own acquisitions recorded.';}
async function refresh(){const seq=++gen;++invGen;if(refreshRequest)refreshRequest.abort();jobsRequest?.abort();const controller=new AbortController();refreshRequest=controller;clear();el('reload').disabled=true;status('Loading Ship…');try{const s=await get('/v4/ship/bootstrap',{controller});if(seq!==gen)return;if(!uuid(s.ship))throw Error('Invalid Ship identity');shipId=s.ship;el('enroll-open').hidden=s.role!=='Master';el('ship-mode').textContent=s.mode||'Unknown';el('ship-name').textContent='SHIP '+s.ship.slice(0,8).toUpperCase();el('hero-name').textContent=el('ship-name').textContent;el('ship-role').textContent=s.role+' · '+s.ship;field('ship','Ship',s.ship);field('ship','Role',s.role);field('ship','Membership revision',s.membership_revision);field('ship','Policy revision',s.policy_revision);
 if(!Array.isArray(s.grants)||!Number.isSafeInteger(s.fence)||s.fence<=0)throw Error('Invalid Ship authority view');const available=s.grants.filter(x=>x.capability==='InventoryRead'&&uuid(x.id));for(const a of available){const o=node('option',grantTitle(a));o.value=a.id;el('grant').append(o);}el('grant').disabled=!available.length;status('Ship loaded');await inventory();if(seq!==gen)return;
 await refreshJobs();
 if(seq!==gen)return;try{const o=await get('/v4/terminal/orders',{controller});if(seq!==gen)return;if(o.ship!==shipId)throw Error('Ship changed; refresh');showOrders(o);}catch(e){if(seq===gen)el('orders-state').textContent='Commercial scope unavailable: '+e.message;}
 }catch(e){if(seq===gen){clear();status(e.message,true);}}finally{if(refreshRequest===controller)refreshRequest=null;if(seq===gen)el('reload').disabled=false;}}
document.addEventListener('visibilitychange',()=>{if(workspaceData)renderObservation(tab);});
document.querySelectorAll('[data-page]').forEach(b=>b.addEventListener('click',()=>navigate(b.dataset.page)));document.addEventListener('click',e=>{if(menu&&!menu.contains(e.target))closeMenu();});document.addEventListener('keydown',e=>{if(e.key==='Escape')closeMenu();});el('board-toggle').addEventListener('click',()=>el('resources').classList.toggle('list-mode'));navigate('bridge');el('reload').addEventListener('click',refresh);el('resource-jobs-refresh').addEventListener('click',()=>refreshJobs(true));el('grant').addEventListener('change',inventory);el('search').addEventListener('input',renderResources);el('collection-filter').addEventListener('change',renderResources);refresh();

function clearEnrollmentCommand(){
 generatedCommand='';generatedToken='';generatedTokenId=null;el('enroll-command').textContent='';el('enroll-token').textContent='';
 el('enroll-command').hidden=true;el('enroll-copy').hidden=true;el('enroll-token').hidden=true;el('enroll-token-label').hidden=true;el('enroll-token-copy').hidden=true;el('enroll-result').textContent='';
}
function clearEnrollment(){
 enrollmentEpoch++;clearEnrollmentCommand();el('enroll-revoke-id').value='';
 el('enroll-revoke-result').textContent='';el('revoke-enrollment').open=false;
}
el('enroll-open').addEventListener('click',()=>{clearEnrollment();const t=el('enroll-target');t.replaceChildren();const fresh=node('option','New server · automatic registration');fresh.value='';t.append(fresh);for(const r of inventoryData?.resources.filter(isServer)||[]){const o=node('option','Renew / replace '+r.name);o.value=r.id;t.append(o);}const d=new Date(Date.now()+86400000);d.setMinutes(d.getMinutes()-d.getTimezoneOffset());el('enroll-expiry').value=d.toISOString().slice(0,16);el('enroll-panel').hidden=false;el('enroll-panel').scrollIntoView({block:'start'});});
el('enroll-close').addEventListener('click',()=>{clearEnrollment();el('enroll-panel').hidden=true;});
el('enroll-copy').addEventListener('click',async()=>{if(!generatedCommand)return;try{await navigator.clipboard.writeText(generatedCommand);el('enroll-result').textContent='Copied. Keep the token private.';}catch{el('enroll-result').textContent='Select and copy the command manually.';}});
el('enroll-token-copy').addEventListener('click',async()=>{if(!generatedToken)return;try{await navigator.clipboard.writeText(generatedToken);el('enroll-result').textContent='Token copied. Paste it into the installer prompt.';}catch{el('enroll-result').textContent='Select and copy the token manually.';}});
const installTokenId=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
el('enroll-form').addEventListener('submit',async e=>{
 e.preventDefault();
 const button=e.currentTarget.querySelector('button[type=submit]');
 if(button.disabled)return;
 clearEnrollmentCommand();
 const seq=enrollmentEpoch,read=el('enroll-read').checked,write=el('enroll-write').checked;
 const expires_at=Math.floor(new Date(el('enroll-expiry').value).getTime()/1000);
 if(!read&&!write||!Number.isFinite(expires_at)||expires_at<=Date.now()/1000){
  el('enroll-result').textContent='Select permissions and a future expiry.';return;
 }
 button.disabled=true;
 try{
  const r=await fetch('/v4/ship/install-token',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({resource:el('enroll-target').value||null,read,write,expires_at})});
  if(!r.ok)throw Error('Token creation failed ('+r.status+').');
  const {token,id,expires_at:expiry}=await r.json();
  const [tokenId,secret,extra]=typeof token==='string'?token.split('.'):[];
  if(!installTokenId.test(tokenId)||!/^[a-f0-9]{64}$/.test(secret)||extra!==undefined||
    (id!==undefined&&id!==tokenId))throw Error('Invalid token response.');
  if(seq!==enrollmentEpoch)return;
  generatedTokenId=tokenId;
  el('enroll-revoke-id').value=tokenId;
  generatedToken=token;
  const installerURL='https://raw.githubusercontent.com/TEST11R/arc-installers/main/arcum-terminal-v4/enroll.sh';
  const installerSHA='fad92bdbebf02a242a1fe6f59da29b6126dd53b271d8ff151d3f8e3fbf7693ac';
  const installerOrigin="'"+location.origin.replace(/'/g,"'\\''")+"'";
  generatedCommand=`( f=$(mktemp) && curl --disable --proto '=https' -fsSL '${installerURL}' -o "$f" && { printf '%s  %s\\n' '${installerSHA}' "$f" | sha256sum -c --status; } && sh "$f" ${installerOrigin}; rc=$?; rm -f -- "$f"; exit "$rc" )`;
  el('enroll-command').textContent=generatedCommand;el('enroll-command').hidden=false;el('enroll-copy').hidden=false;el('enroll-token').textContent=generatedToken;el('enroll-token').hidden=false;el('enroll-token-label').hidden=false;el('enroll-token-copy').hidden=false;
  el('enroll-result').textContent='One-time installer token. Device access ends '+date(expiry)+'.';
 }catch(err){if(seq===enrollmentEpoch)el('enroll-result').textContent=err.message;}
 finally{button.disabled=false;}
});
el('enroll-revoke-form').addEventListener('submit',async e=>{
 e.preventDefault();
 const button=e.currentTarget.querySelector('button[type=submit]');
 if(button.disabled)return;
 const field=el('enroll-revoke-id'),status=el('enroll-revoke-result');
 const id=field.value.trim().toLowerCase(),seq=enrollmentEpoch;
 if(!installTokenId.test(id)){status.textContent='Enter the installer token ID.';return;}
 button.disabled=true;
 status.textContent='Revoking installer token…';
 try{
  const r=await fetch('/v4/ship/install-token/revoke',{method:'POST',credentials:'same-origin',
   headers:{'Content-Type':'application/json'},body:JSON.stringify({id})});
  if(r.status!==204)throw Error('Revocation was not confirmed ('+r.status+').');
  if(seq!==enrollmentEpoch)return;
  if(generatedTokenId===id)clearEnrollmentCommand();
  if(field.value.trim().toLowerCase()===id)field.value='';
  status.textContent='Installer token revoked.';
 }catch(err){if(seq===enrollmentEpoch)status.textContent=err.message;}
 finally{button.disabled=false;}
});
