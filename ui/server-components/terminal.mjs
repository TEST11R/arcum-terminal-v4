// Arcum terminal renderer. Only a qualified native runtime may supply the
// transport. No local shell, fake prompt, arbitrary URL or authority fallback.
import {Terminal} from '@xterm/xterm';
import {FitAddon} from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';

const mounts=new WeakMap();
const INPUT_FRAME=8192, OUTPUT_FRAME=32768, INPUT_QUEUE=65536, OUTPUT_QUEUE=262144, EVENT_QUEUE=128;

export async function mountTerminal(host, openTransport, options={}){
  if(options.signal?.aborted)return ()=>{};
  if(typeof openTransport!=='function')throw Error('A qualified terminal transport is required');
  mounts.get(host)?.();
  host.replaceChildren();
  const toolbar=document.createElement('div'),status=document.createElement('span'),close=document.createElement('button'),viewport=document.createElement('div');
  toolbar.className='arcum-pty-toolbar';status.setAttribute('role','status');status.textContent='Connecting to authorized terminal…';close.textContent='Disconnect';close.type='button';viewport.className='arcum-pty-viewport';viewport.style.height='min(60vh, 550px)';toolbar.append(status,close);host.append(toolbar,viewport);
  const term=new Terminal({fontFamily:'ui-monospace, SFMono-Regular, Consolas, monospace',fontSize:14,scrollback:2000,cursorBlink:true,disableStdin:true,allowProposedApi:false,theme:{background:'#09142e',foreground:'#bcf4ff',cursor:'#4af2df',selectionBackground:'#315c9b',black:'#071126',red:'#ff759d',green:'#4af2df',yellow:'#ffdf87',blue:'#65a7ff',magenta:'#d399ff',cyan:'#72f2ff',white:'#d8e9ff',brightBlack:'#37568a'}});
  const fit=new FitAddon();term.loadAddon(fit);term.open(viewport);
  let active=true,channel=null,resizeObserver=null,input=null,binary=null,size=null,queue=Promise.resolve(),queuedInput=0,queuedOutput=0,queuedEvents=0;
  const lifetime=new AbortController();
  let pendingResize=null;
  function closeChannel(ch){
    try{Promise.resolve(ch?.close()).catch(()=>{});}catch{}
  }
  function stop(reason='Disconnected'){
    if(!active)return;active=false;options.signal?.removeEventListener("abort",abort);lifetime.abort();term.options.disableStdin=true;
    status.textContent=typeof reason==='string'?reason.slice(0,160):'Remote terminal closed';
    input?.dispose();binary?.dispose();size?.dispose();resizeObserver?.disconnect();
    close.disabled=true;pendingResize=null;const old=channel;channel=null;closeChannel(old);
    term.dispose();viewport.replaceChildren();
    if(mounts.get(host)===stop)mounts.delete(host);
  }
  const abort=()=>stop();
  mounts.set(host,stop);
  options.signal?.addEventListener("abort",abort,{once:true});
  close.addEventListener('click',()=>stop());
  function fitSize(){
    if(!active)return;
    const dims=fit.proposeDimensions();
    if(!dims||!Number.isFinite(dims.cols)||!Number.isFinite(dims.rows))return;
    const cols=Math.max(1,Math.min(500,Math.floor(dims.cols))),rows=Math.max(1,Math.min(200,Math.floor(dims.rows)));
    if(cols!==term.cols||rows!==term.rows)term.resize(cols,rows);
  }
  function enqueue(work,bytes=0,resize=null){
    if(!active||!channel)return;
    if(queuedEvents>=EVENT_QUEUE||queuedInput+bytes>INPUT_QUEUE){stop('Terminal input queue exceeded');return;}
    queuedEvents++;queuedInput+=bytes;pendingResize=resize;
    queue=queue.then(async()=>{
      // Once dispatched this entry is immutable, even if still in flight.
      if(pendingResize===resize)pendingResize=null;
      if(active&&channel)await work(channel);
    })
      .catch(()=>stop('Terminal transport closed'))
      .finally(()=>{queuedEvents--;queuedInput-=bytes;});
  }
  function enqueueResize(cols,rows){
    if(!active||!channel)return;
    // Only adjacent unsent resizes may be superseded. Input enqueues
    // its own bounded event and clears the previous resize candidate.
    if(pendingResize){pendingResize.cols=cols;pendingResize.rows=rows;return;}
    const resize={cols,rows};
    enqueue(ch=>ch.resize(resize.cols,resize.rows),0,resize);
  }
  function send(bytes){
    if(!active||!bytes.length)return;
    if(bytes.length>INPUT_QUEUE||queuedInput+bytes.length>INPUT_QUEUE){stop('Terminal input queue exceeded');return;}
    for(let at=0;at<bytes.length&&active;at+=INPUT_FRAME){
      const frame=bytes.slice(at,at+INPUT_FRAME);
      enqueue(ch=>ch.send(frame),frame.length);
    }
  }
  function output(bytes){
    if(!active)return;
    if(!(bytes instanceof Uint8Array)||!bytes.length||bytes.length>OUTPUT_FRAME||queuedOutput+bytes.length>OUTPUT_QUEUE){stop('Invalid or excessive terminal output');return;}
    queuedOutput+=bytes.length;
    try{term.write(bytes.slice(),()=>{queuedOutput-=bytes.length;});}catch{stop('Terminal output failed');}
  }
  try{
    fitSize();
    const opened=await openTransport({cols:term.cols,rows:term.rows,lifetimeSignal:lifetime.signal,onBytes:output,onClose(reason){stop(reason||'Remote terminal closed');}});
    if(!active){closeChannel(opened);return stop;}
    if(!opened||typeof opened.send!=='function'||typeof opened.resize!=='function'||typeof opened.close!=='function'){closeChannel(opened);throw Error('Incomplete transport');}
    channel=opened;
    status.textContent='Connected · '+(options.label||'Server');term.options.disableStdin=false;
    const encoder=new TextEncoder();
    input=term.onData(data=>{if(data.length>INPUT_QUEUE){stop('Terminal input queue exceeded');return;}send(encoder.encode(data));});
    binary=term.onBinary(data=>{if(data.length>INPUT_QUEUE){stop('Terminal input queue exceeded');return;}send(Uint8Array.from(data,c=>c.charCodeAt(0)&255));});
    size=term.onResize(({cols,rows})=>enqueueResize(cols,rows));
    resizeObserver=new ResizeObserver(()=>{try{fitSize();}catch{stop('Terminal resize failed');}});resizeObserver.observe(viewport);
    fitSize();term.focus();
  }catch{stop('Terminal connection failed');}
  return stop;
}
