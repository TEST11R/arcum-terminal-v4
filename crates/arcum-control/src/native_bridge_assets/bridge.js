'use strict';
const el=id=>document.getElementById(id);
const node=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=String(text);if(cls)e.className=cls;return e;};
let generation=0, inventoryGeneration=0, shipId=null;
const uuid=v=>typeof v==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);
const date=v=>v==null?'—':new Date(v*1000).toLocaleString();
async function get(path){const r=await fetch(path,{credentials:'same-origin',cache:'no-store',redirect:'error',headers:{Accept:'application/json'}});if(!r.ok)throw Error(r.status===401?'Session expired':r.status===403?'Access denied':r.status===409?'Ship authority changed; refresh':'Native service unavailable');return r.json();}
function clearInventory(){el('resources').replaceChildren();el('relations').replaceChildren();}
function clear(){shipId=null;el('ship').replaceChildren();el('grant').replaceChildren();el('grant').disabled=true;clearInventory();el('jobs').replaceChildren();el('inventory-state').textContent='';el('jobs-state').textContent='';}
function status(text,error=false){el('status').textContent=text;el('status').className=error?'error':'';}
function field(key,value){el('ship').append(node('dt',key),node('dd',value));}
function grantTitle(g){let t=g.target;return (typeof t==='string'?t:t.Resource?'Resource '+t.Resource:t.Group?'Group '+t.Group.id:'Scoped')+' · expires '+date(g.expires);}
async function inventory(){
 const seq=++inventoryGeneration, ship=shipId, grant=el('grant').value;clearInventory();
 if(!ship||!uuid(grant)){el('inventory-state').textContent='No current InventoryRead grant.';return;}
 el('inventory-state').textContent='Loading authorized resources…';
 try{const v=await get('/v4/ship/inventory?grant='+encodeURIComponent(grant));
 if(seq!==inventoryGeneration||ship!==shipId)return;
 if(v.ship!==ship)throw Error('Ship changed; refresh');
 const names=new Map();
 for(const r of v.resources){names.set(r.id,r.name);const card=node('article',undefined,'resource');card.append(node('strong',r.name),node('div',r.resource_type.id+' / v'+r.resource_type.version,'meta'),node('div',r.id,'meta'),node('div','Revision '+r.revision,'meta'));el('resources').append(card);}
 for(const r of v.relations){if(names.has(r.source)&&names.has(r.target))el('relations').append(node('li',names.get(r.source)+' → '+r.kind+' → '+names.get(r.target)));}
 el('inventory-state').textContent=v.resources.length+' visible resources · authority fence '+v.fence;
 if(!v.relations.length)el('relations').append(node('li','No visible relationships','meta'));
 }catch(e){if(seq!==inventoryGeneration)return;clearInventory();el('inventory-state').textContent=e.message;}
}
function showJobs(v){for(const j of v.jobs){const tr=node('tr');for(const [i,t] of [j.id,j.resource,j.capability,j.phase,date(j.admitted_at),date(j.ended_at)].entries())tr.append(node('td',t,i===3&&['DispatchClaimed','CancelRequested'].includes(j.phase)?'warning':''));el('jobs').append(tr);}el('jobs-state').textContent=v.jobs.length?v.jobs.length+' own operations':'No own operations recorded.';}
async function refresh(){
 const seq=++generation;++inventoryGeneration;clear();el('reload').disabled=true;status('Loading current Ship…');
 try{const s=await get('/v4/ship');if(seq!==generation)return;if(!uuid(s.ship))throw Error('Invalid Ship identity');shipId=s.ship;field('Ship',s.ship);field('Role',s.role);field('Membership revision',s.membership_revision);field('Policy revision',s.policy_revision);
 const g=await get('/v4/ship/grants');if(seq!==generation)return;if(g.ship!==shipId)throw Error('Ship changed; refresh');
 const available=g.grants.filter(x=>x.capability==='InventoryRead'&&uuid(x.id));for(const a of available){const o=node('option',grantTitle(a));o.value=a.id;el('grant').append(o);}el('grant').disabled=!available.length;
 status('Current Ship loaded');await inventory();
 if(seq!==generation)return;
 try{const j=await get('/v4/ship/jobs');if(seq!==generation)return;if(j.ship!==shipId)throw Error('Ship changed; refresh');showJobs(j);}catch(e){if(seq===generation)el('jobs-state').textContent=e.message;}
 }catch(e){if(seq===generation){clear();status(e.message,true);}}finally{if(seq===generation)el('reload').disabled=false;}
}
el('reload').addEventListener('click',refresh);el('grant').addEventListener('change',inventory);refresh();
