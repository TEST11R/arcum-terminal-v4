// Browser counterpart of the Rust ATV4 codec. No network or authority
// establishment: the owner supplies an already admitted packet channel.
export const HEADER=33,MAX_INPUT=8192,MAX_OUTPUT=32768;
const MAX_SEQ=(1n<<64n)-1n;
const SEND_DEADLINE_MS=5000;
const invalid=()=>new Error('Invalid terminal packet');
function shape(direction,kind,n){
 return direction==='connector'
   ? (kind===1&&n>=1&&n<=MAX_INPUT)||(kind===2&&n===4)||(kind===3&&n===0)
   : (kind===4&&n>=1&&n<=MAX_OUTPUT)||(kind===5&&n===0);
}
function dimensions(cols,rows){
 if(!Number.isInteger(cols)||!Number.isInteger(rows)||cols<1||cols>500||rows<1||rows>200)throw invalid();
}
export function codec(direction,nonce){
 if(!['connector','bridge'].includes(direction)||!(nonce instanceof Uint8Array)||nonce.length!==16||nonce.every(x=>x===0))throw invalid();
 nonce=nonce.slice();
 let next=0n,ended=false,mode;
 function begin(writing){
  if(ended||(mode!==undefined&&mode!==writing)||next===MAX_SEQ){ended=true;throw invalid();}
  mode=writing;ended=true;return next++;
 }
 function encode(frame){
  const seq=begin(true);let kind,body;
  switch(frame?.type){
   case 'input':kind=1;body=frame.bytes;break;
   case 'resize':kind=2;dimensions(frame.cols,frame.rows);body=new Uint8Array(4);new DataView(body.buffer).setUint16(0,frame.cols);new DataView(body.buffer).setUint16(2,frame.rows);break;
   case 'close':kind=3;body=new Uint8Array();break;
   case 'output':kind=4;body=frame.bytes;break;
   case 'closed':kind=5;body=new Uint8Array();break;
   default:throw invalid();
  }
  if(!(body instanceof Uint8Array)||!shape(direction,kind,body.length))throw invalid();
  const packet=new Uint8Array(HEADER+body.length),v=new DataView(packet.buffer);
  packet.set([65,84,86,52]);packet.set(nonce,4);v.setBigUint64(20,seq);packet[28]=kind;v.setUint32(29,body.length);packet.set(body,HEADER);
  ended=kind===3||kind===5;return packet;
 }
 function decode(packet){
  const seq=begin(false);
  if(!(packet instanceof Uint8Array)||packet.length<HEADER||packet.length>HEADER+MAX_OUTPUT)throw invalid();
  const v=new DataView(packet.buffer,packet.byteOffset,packet.byteLength);
  const kind=packet[28],n=v.getUint32(29);
  if(v.getUint32(0)!==0x41545634||!nonce.every((b,i)=>packet[i+4]===b)||v.getBigUint64(20)!==seq||!shape(direction,kind,n)||packet.length!==HEADER+n)throw invalid();
  let frame;
  if(kind===1||kind===4)frame={type:kind===1?'input':'output',bytes:packet.slice(HEADER)};
  else if(kind===2){const cols=v.getUint16(HEADER),rows=v.getUint16(HEADER+2);dimensions(cols,rows);frame={type:'resize',cols,rows};}
  else frame={type:kind===3?'close':'closed'};
  ended=kind===3||kind===5;return frame;
 }
 return {encode,decode,get ended(){return ended;}};
}

// The packet channel has send(bytes), close(), and subscribe(onPacket,onClose)
// returning an unsubscribe function. Callers must establish authentication,
// the exact lease, confidential transport and I/O deadlines before invoking.
export function bindTerminalPackets(channel,nonce,{onBytes,onClose}){
 if(!channel||typeof channel.send!=='function'||typeof channel.close!=='function'||typeof channel.subscribe!=='function'||typeof onBytes!=='function'||typeof onClose!=='function')throw invalid();
 const tx=codec('connector',nonce),rx=codec('bridge',nonce);
 let closed=false,unsubscribe,sending=false,cancelSend;
 function shutdown(reason,notify=true){
  if(closed)return;closed=true;
  cancelSend?.();
  try{unsubscribe?.();}catch{}
  try{Promise.resolve(channel.close()).catch(()=>{});}catch{}
  if(notify)onClose(reason);
 }
 async function send(frame){
  if(closed||sending){shutdown('Terminal transport unavailable');throw invalid();}
  sending=true;
  let timer;
  try{
   const packet=tx.encode(frame);
   const cancelled=new Promise((_,reject)=>{cancelSend=()=>reject(invalid());timer=setTimeout(cancelSend,SEND_DEADLINE_MS);});
   // Always release the pending operation if the underlying channel never settles.
   await Promise.race([cancelled,Promise.resolve().then(()=>{if(closed)throw invalid();return channel.send(packet);})]);
  }
  catch(e){shutdown('Terminal transport failed');throw e;}
  finally{clearTimeout(timer);cancelSend=undefined;sending=false;}
 }
 try{
  unsubscribe=channel.subscribe(packet=>{
   if(closed)return;
   try{
    const frame=rx.decode(packet);
    if(frame.type==='closed')shutdown('Remote terminal closed');
    else onBytes(frame.bytes);
   }catch{shutdown('Invalid terminal output');}
  },()=>shutdown('Terminal transport closed'));
  if(typeof unsubscribe!=='function')throw invalid();
  if(closed)unsubscribe();
 }catch(e){shutdown('Terminal transport failed');throw e;}
 return {
  send:bytes=>send({type:'input',bytes}),
  resize:(cols,rows)=>send({type:'resize',cols,rows}),
  async close(){
   if(closed)return;
   // Best-effort close frame; never wait for a stalled network write.
   if(!sending){
    try{Promise.resolve(channel.send(tx.encode({type:'close'}))).catch(()=>{});}catch{}
   }
   shutdown('Disconnected',false);
  }
 };
}
