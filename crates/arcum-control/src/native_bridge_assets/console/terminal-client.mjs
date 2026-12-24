// Native Bridge xterm HTTP session transport. No credentials in URLs,
// no arbitrary hosts, no command replay after an uncertain response.
import {mountTerminal} from './terminal.mjs';
// Single short checked follow-up after a completed input burst.
const POST_INPUT_POLL_MS=125;
const uuid=v=>typeof v==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);
async function post(path,body,timeout=45000){
 const ctl=new AbortController(),timer=setTimeout(()=>ctl.abort(),timeout);
 try{
  const r=await fetch('/v4/ship/console/'+path,{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),signal:ctl.signal});
  if(!r.ok)throw Error('Console request refused ('+r.status+')');
  return await r.json();
 }finally{clearTimeout(timer);}
}
export async function connectConsole(host,view,visibility,signal,current=()=>true){
 if(signal?.aborted||!current())throw Error("Console selection closed");
 const tool=view.tools.find(t=>t.operation==='TerminalOpen'&&t.availability==='candidate'&&Array.isArray(t.grants)&&t.grants.length&&uuid(t.id)&&uuid(t.grants[0]));
 if(!view.terminal_ready||!tool||!uuid(visibility)||!uuid(view.resource.id))throw Error('Current terminal authority unavailable');
 return mountTerminal(host,async({cols,rows,lifetimeSignal,onBytes,onClose})=>{
  const open=await post('open',{resource:view.resource.id,visibility,tool:tool.id,grant:tool.grants[0],cols,rows});
  if(!uuid(open.session))throw Error('Invalid terminal session');
  if(!Number.isSafeInteger(open.expires)||open.expires<=Date.now()/1000){
   // A known returned session must be closed even when expiry is unusable.
   // Do not retry open or send a readiness exchange.
   post('close',{session:open.session},5000).catch(()=>{});
   throw Error('Invalid terminal session');
  }
  let active=true,timer=null,queue=Promise.resolve(),pending=0,needsOutputPoll=false;
  function stop(reason,notify=true){
   if(!active)return;active=false;clearTimeout(timer);timer=null;
   lifetimeSignal?.removeEventListener('abort',abort);
   // A close request is best effort and cannot replay input.
   post('close',{session:open.session},5000).catch(()=>{});
   if(notify)onClose(reason);
  }
  const abort=()=>stop('Console selection closed',false);
  // Allow the open request to return its ID; a late result is closed
  // without an extra readiness exchange.
  if(lifetimeSignal?.aborted||!current()){abort();throw Error('Console selection closed');}
  lifetimeSignal?.addEventListener('abort',abort,{once:true});
  async function exchange(input){
   if(!active||!current()||Date.now()/1000>=open.expires)throw Error('Terminal session expired');
   const r=await post('exchange',{session:open.session,input});
   if(!active)return false;
   if(!current()||Date.now()/1000>=open.expires)throw Error('Terminal session expired');
   if(typeof r.closed!=='boolean'||!Array.isArray(r.bytes)||r.bytes.length>32768||r.bytes.some(x=>!Number.isInteger(x)||x<0||x>255))throw Error('Invalid terminal response');
   if(r.bytes.length)onBytes(Uint8Array.from(r.bytes));
   if(r.closed){stop('Remote terminal closed');return false;}
   return r.bytes.length>0;
  }
  function enqueue(input){
   if(!active||!current()){stop('Terminal transport closed');return Promise.reject(Error('Terminal closed'));}
   clearTimeout(timer);timer=null;
   pending++;
   if(input?.type==='input')needsOutputPoll=true;
   const next=queue.then(()=>exchange(input));
   queue=next.catch(()=>{stop('Terminal transport closed');}).finally(()=>{
    pending--;
    poll();
   });
   return next;
  }
  function poll(){
   if(!active||pending||timer!==null)return;
   const scheduled=setTimeout(()=>{
    if(timer!==scheduled)return;
    timer=null;
    // Never queue an idle read ahead of waiting input. Every emitted
    // exchange still crosses the existing checked native endpoint.
    if(active&&!pending){needsOutputPoll=false;enqueue(null).catch(()=>{});}
   },needsOutputPoll?POST_INPUT_POLL_MS:1200);
   timer=scheduled;
  }
  try{
   // Do not present Connected until the enrolled worker actually sends bytes.
   let received=false;
   for(let i=0;i<3&&active&&!received;i++){
    received=await exchange(null);
    if(!received&&active)await new Promise(resolve=>setTimeout(resolve,500));
   }
   if(!received||!active)throw Error('Worker did not acknowledge terminal output');
   poll();
   return {send:bytes=>enqueue({type:'input',bytes:Array.from(bytes)}),resize:(cols,rows)=>enqueue({type:'resize',cols,rows}),close:()=>stop('Disconnected',false)};
  }catch(e){stop('Terminal connection failed',false);throw e;}
 },{label:view.resource.name,signal});
}

