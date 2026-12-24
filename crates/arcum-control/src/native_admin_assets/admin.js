'use strict';
const modules=[['ship_manager','Ship Manager'],['provider_manager','Provider Manager'],['verification','Verification'],['anti_cheat','Anti-Cheat'],['metering','Metering'],['billing','Billing'],['settlement','Settlement'],['disputes','Disputes'],['audit','Audit']];
const notes={ship_manager:'Verified directory metadata only; not Ship content.',provider_manager:'Reservation counts do not represent consumption or uptime.',verification:'Evidence expiry and independent verification apply. No self-qualification.',anti_cheat:'A signal is not a finding or a financial sanction.',metering:'Reservation, verified delivery and actual consumption are separate clocks.',billing:'Posted ledger projection. Corrections are separate transactions.',settlement:'Sandbox state only; no live money movement.',disputes:'Human review and appeal are independent. No automatic guilt.',audit:'Redacted committed event metadata, not raw payloads.'};
const el=id=>document.getElementById(id);
const node=(tag,value,cls)=>{const e=document.createElement(tag);e.textContent=String(value);if(cls)e.className=cls;return e;};
let grants=[],selected=null,epoch=0,request=0,timer=null,grantTimer=null;
const buttons=new Map();
const current=g=>Number.isSafeInteger(g.expires)&&g.expires>Date.now()/1000;
async function get(path){const r=await fetch(path,{credentials:'same-origin',cache:'no-store',redirect:'error',headers:{Accept:'application/json'}});if(!r.ok)throw Error(r.status===401?'Operator session expired':r.status===403?'Grant denied or revoked':r.status===404?'Authorized record not found':r.status===409?'Native revision changed':'Native source unavailable');return r.json();}
function clearRecord(){++request;clearTimeout(timer);el('record').replaceChildren();}
function showStatus(text){el('status').textContent=text;}
function navigation(){
 for(const [key,label] of modules){
  const count=grants.filter(g=>g.module===key&&current(g)).length;
  let b=buttons.get(key);
  if(!b){
   b=node('button',label);b.type='button';
   b.addEventListener('click',()=>select(key));
   buttons.set(key,b);el('modules').append(b);
  }
  // Do not replace focused controls when a module is selected.
  b.textContent=label+' · '+count;b.className=selected===key?'selected':'';
  b.disabled=count===0;b.setAttribute('aria-pressed',String(selected===key));
  if(b.disabled&&document.activeElement===b)el('refresh').focus();
 }
}
// Expiration is a local display event, not an authorization refresh. Never
// perform an automatic native read or choose a replacement scope for the user.
function scheduleGrantExpiry(){
 clearTimeout(grantTimer);grantTimer=null;
 if(!grants.length)return;
 const seq=epoch,at=Math.min(...grants.map(g=>g.expires))*1000;
 grantTimer=setTimeout(()=>{
  if(seq!==epoch)return;
  grantTimer=null;
  const id=el('grant').value,prior=selected;
  grants=grants.filter(current);
  if(prior&&!grants.some(g=>g.module===prior&&g.id===id)){
   clearRecord();selected=null;el('grant').replaceChildren();el('grant').disabled=true;el('title').textContent='Select a module';el('note').textContent='';
   if(document.activeElement===el('grant'))el('refresh').focus();
   showStatus('Grant view expired; select a current module or refresh.');
  }else if(prior){
   // Retain the chosen exact record while removing only expired alternatives.
   for(const option of Array.from(el('grant').children)){
    if(!grants.some(g=>g.module===prior&&g.id===option.value))option.remove();
   }
  }
  navigation();scheduleGrantExpiry();
 },Math.max(0,Math.min(2147483647,at-Date.now())));
}
function select(key){clearRecord();selected=key;navigation();el('title').textContent=modules.find(m=>m[0]===key)[1];el('note').textContent=notes[key];el('grant').replaceChildren();for(const g of grants.filter(g=>g.module===key&&current(g))){const o=node('option',g.subject+' / '+g.object);o.value=g.id;el('grant').append(o);}el('grant').disabled=!grants.some(g=>g.module===key&&current(g));if(el('grant').disabled){showStatus('Grant view expired; refresh.');return;}load();}
function format(k,v){if(v===null)return '—';if(k==='currency'&&Array.isArray(v))return String.fromCharCode(...v);if(Array.isArray(v)&&v.every(x=>Number.isInteger(x)&&x>=0&&x<=255))return v.map(x=>x.toString(16).padStart(2,'0')).join('');if(typeof v==='object')return JSON.stringify(v);if(typeof v==='number'&&['starts','ends','expires','measured_at','verified_at','observed_at','posted_at','committed_at'].includes(k))return new Date(v*1000).toLocaleString();return String(v);}
async function load(){clearRecord();const seq=++request,id=el('grant').value,g=grants.find(x=>x.id===id&&x.module===selected);if(!g||!current(g)){showStatus('Grant view expired; refresh.');return;}showStatus('Reading exact native record…');try{const v=await get('/v4/admin/record?grant='+encodeURIComponent(id));if(seq!==request)return;if(v.grant!==g.id||v.module!==g.module||v.subject!==g.subject||v.object!==g.object)throw Error('Scope mismatch');if(!current(v)||v.expires>g.expires)throw Error('Grant view expired; refresh.');if(!v.record||typeof v.record!=='object'||Array.isArray(v.record))throw Error('Native record unavailable');for(const [k,value] of Object.entries(v.record))el('record').append(node('dt',k.replaceAll('_',' ')),node('dd',format(k,value)));showStatus('Current scoped record');timer=setTimeout(()=>{if(seq===request){clearRecord();showStatus('Grant view expired; refresh.');}},Math.max(0,Math.min(2147483647,v.expires*1000-Date.now())));}catch(e){if(seq===request){clearRecord();showStatus(e.message);}}}
async function refresh(){const seq=++epoch;clearTimeout(grantTimer);grantTimer=null;clearRecord();grants=[];selected=null;navigation();el('grant').replaceChildren();el('grant').disabled=true;el('title').textContent='Select a module';el('note').textContent='';showStatus('Checking current operator grants…');try{const rows=await get('/v4/admin/modules');if(seq!==epoch)return;if(!Array.isArray(rows))throw Error('Native grants unavailable');grants=rows.filter(g=>g&&modules.some(m=>m[0]===g.module)&&current(g));navigation();scheduleGrantExpiry();if(grants.length)select(grants[0].module);else showStatus('No current read grants.');}catch(e){if(seq===epoch)showStatus(e.message);}}
el('refresh').addEventListener('click',refresh);el('grant').addEventListener('change',load);refresh();
