// Arcum terminal renderer. A transport factory is supplied by a qualified
// native runtime; it must bind every frame to a current admitted PTY session.
// This component never creates a local shell, fake prompt, or arbitrary URL.
import {Terminal} from '@xterm/xterm';
import {FitAddon} from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';

export async function mountTerminal(host, openTransport, options={}){
  if(typeof openTransport!=='function')throw Error('A qualified terminal transport is required');
  host.replaceChildren();
  const toolbar=document.createElement('div'),status=document.createElement('span'),close=document.createElement('button'),viewport=document.createElement('div');
  toolbar.className='arcum-pty-toolbar';status.setAttribute('role','status');status.textContent='Connecting to authorized terminal…';close.textContent='Disconnect';close.type='button';viewport.className='arcum-pty-viewport';viewport.style.height='min(60vh, 550px)';toolbar.append(status,close);host.append(toolbar,viewport);
  const term=new Terminal({fontFamily:'ui-monospace, SFMono-Regular, Consolas, monospace',fontSize:14,scrollback:2000,cursorBlink:true,disableStdin:true,allowProposedApi:false,theme:{background:'#09142e',foreground:'#bcf4ff',cursor:'#4af2df',selectionBackground:'#315c9b',black:'#071126',red:'#ff759d',green:'#4af2df',yellow:'#ffdf87',blue:'#65a7ff',magenta:'#d399ff',cyan:'#72f2ff',white:'#d8e9ff',brightBlack:'#37568a'}});
  const fit=new FitAddon();term.loadAddon(fit);term.open(viewport);fit.fit();
  let active=true,channel=null,resizeObserver=null,input=null,size=null;
  function stop(reason='Disconnected'){
    if(!active)return;active=false;term.options.disableStdin=true;status.textContent=reason;input?.dispose();size?.dispose();resizeObserver?.disconnect();try{channel?.close();}catch{}close.disabled=true;term.dispose();viewport.replaceChildren();
  }
  close.addEventListener('click',()=>stop());
  try{
    channel=await openTransport({cols:term.cols,rows:term.rows,onBytes(bytes){if(active&&bytes instanceof Uint8Array)term.write(bytes);},onClose(reason){stop(reason||'Remote terminal closed');}});
    if(!active){channel?.close();return stop;}
    if(!channel||typeof channel.send!=='function'||typeof channel.resize!=='function'||typeof channel.close!=='function')throw Error('Incomplete transport');
    status.textContent='Connected · '+(options.label||'Server');term.options.disableStdin=false;
    input=term.onData(data=>{if(active)try{channel.send(new TextEncoder().encode(data));}catch{stop('Terminal transport closed');}});
    size=term.onResize(({cols,rows})=>{if(active)try{channel.resize(cols,rows);}catch{stop('Terminal transport closed');}});
    resizeObserver=new ResizeObserver(()=>{if(active)fit.fit();});resizeObserver.observe(viewport);
    term.focus();
  }catch(e){stop(e.message||'Terminal connection failed');}
  return stop;
}
