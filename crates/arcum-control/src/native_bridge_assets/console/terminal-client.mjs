// Native Bridge xterm HTTP session transport. No credentials in URLs,
// no arbitrary hosts, no command replay after an uncertain response.
import {mountTerminal} from './terminal.mjs';
const uuid=v=>typeof v==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);
async function post(path,body,timeout=45000){
 const ctl=new AbortController(),timer=setTimeout(()=>ctl.abort(),timeout);
 try{
  const r=await fetch('/v4/ship/console/'+path,{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),signal:ctl.signal});
  if(!r.ok)throw Error('Console request refused ('+r.status+')');
  return await r.json();
 }finally{clearTimeout(timer);}
}
export async function connectConsole(host,view,visibility,signal){
 if(signal?.aborted)throw Error("Console selection closed");
 const tool=view.tools.find(t=>t.operation==='TerminalOpen'&&t.availability==='candidate'&&Array.isArray(t.grants)&&t.grants.length&&uuid(t.id)&&uuid(t.grants[0]));
 if(!view.terminal_ready||!tool||!uuid(visibility)||!uuid(view.resource.id))throw Error('Current terminal authority unavailable');
 return mountTerminal(host,async({cols,rows,onBytes,onClose,signal:transportSignal})=>{
  const open=await post('open',{resource:view.resource.id,visibility,tool:tool.id,grant:tool.grants[0],cols,rows});
  if(!uuid(open.session))throw Error('Invalid terminal session');
  let active=true,timer=null,queue=Promise.resolve();
  function stop(reason,notify=true){
   if(!active)return;active=false;clearTimeout(timer);
   transportSignal?.removeEventListener('abort',abort);
   // A close request is best effort and cannot replay input.
   post('close',{session:open.session},5000).catch(()=>{});
   if(notify)onClose(reason);
  }
  const abort=()=>stop('Disconnected',false);
  transportSignal?.addEventListener('abort',abort,{once:true});
  async function exchange(input){
   if(!active||Date.now()/1000>=open.expires)throw Error('Terminal session expired');
   const r=await post('exchange',{session:open.session,input});
   if(!active)return false;
   if(typeof r.closed!=='boolean'||!Array.isArray(r.bytes)||r.bytes.length>32768||r.bytes.some(x=>!Number.isInteger(x)||x<0||x>255))throw Error('Invalid terminal response');
   if(r.bytes.length)onBytes(Uint8Array.from(r.bytes));
   if(r.closed){stop('Remote terminal closed');return false;}
   return r.bytes.length>0;
  }
  function enqueue(input){
   if(!active)return Promise.reject(Error('Terminal closed'));
   const next=queue.then(()=>exchange(input));
   queue=next.catch(()=>{stop('Terminal transport closed');});
   return next;
  }
  function poll(){
   if(!active)return;
   timer=setTimeout(async()=>{try{await enqueue(null);poll();}catch{stop('Terminal transport closed');}},1200);
  }
  try{
   if(transportSignal?.aborted){abort();throw Error('Terminal selection closed');}
   if(!Number.isSafeInteger(open.expires)||open.expires<=Date.now()/1000)throw Error('Invalid terminal session');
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

