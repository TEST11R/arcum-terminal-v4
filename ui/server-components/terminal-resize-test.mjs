// AI work, NOT RELEASE, not independently reviewed by a human specialist.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';

const paths=['./terminal.mjs','../../crates/arcum-control/src/native_bridge_assets/console/terminal.mjs'];
for(const path of paths){
 let input,resize;
 const element=()=>({style:{},append(){},replaceChildren(){},setAttribute(){},addEventListener(){}});
 class FakeTerminal{
  cols=80;rows=24;
  constructor(options){this.options=options;}
  loadAddon(){} open(){} focus(){} dispose(){}
  onData(fn){input=fn;return {dispose(){}};}
  onBinary(){return {dispose(){}};}
  onResize(fn){resize=fn;return {dispose(){}};}
 }
 class FakeFit{proposeDimensions(){return {cols:80,rows:24};}}
 class FakeObserver{observe(){} disconnect(){}}
 const context=vm.createContext({Terminal:FakeTerminal,FitAddon:FakeFit,ResizeObserver:FakeObserver,
  document:{createElement:element},Uint8Array,TextEncoder,AbortController});
 const source=(await readFile(new URL(path,import.meta.url),'utf8'))
  .replace(/^import .*;$/gm,'').replace('export async function mountTerminal','async function mountTerminal');
 const mount=vm.runInContext(source+'\nmountTerminal;',context);
 const settled=()=>new Promise(resolve=>setImmediate(resolve));
 async function fixture(){
  const sent=[];let closed=0,release,hold=true;
  const first=new Promise(resolve=>{release=resolve;});
  const stop=await mount(element(),async()=>({
   async send(bytes){sent.push(['input',Buffer.from(bytes)]);},
   async resize(cols,rows){sent.push(['resize',cols,rows]);if(hold){hold=false;await first;}},
   async close(){closed++;}
  }));
  return {sent,stop,release,closed:()=>closed};
 }
 let f=await fixture();
 resize({cols:81,rows:24});await settled();
 assert.deepEqual(f.sent,[['resize',81,24]]);
 for(let cols=82;cols<=210;cols++)resize({cols,rows:24});
 f.release();await settled();
 console.log('%s storm: %d resizes, %d closes, final %s',path,f.sent.length,f.closed(),f.sent.at(-1).slice(1).join('x'));
 assert.equal(f.closed(),0);
 assert.deepEqual(f.sent,[['resize',81,24],['resize',210,24]]);
 f.stop();await settled();assert.equal(f.closed(),1);

 f=await fixture();
 resize({cols:81,rows:24});await settled();
 resize({cols:82,rows:24});resize({cols:83,rows:25});
 input('do not merge across me');
 resize({cols:84,rows:25});resize({cols:85,rows:26});
 f.release();await settled();
 assert.deepEqual(f.sent,[['resize',81,24],['resize',83,25],
  ['input',Buffer.from('do not merge across me')],['resize',85,26]]);
 assert.equal(f.closed(),0);
 f.stop();await settled();assert.equal(f.closed(),1);

 f=await fixture();
 resize({cols:81,rows:24});await settled();
 resize({cols:82,rows:24});resize({cols:83,rows:24});
 input('discard on disconnect');f.stop();f.release();await settled();
 assert.deepEqual(f.sent,[['resize',81,24]]);
 assert.equal(f.closed(),1);

 // The original limits still fail closed on a genuinely full queue.
 f=await fixture();
 resize({cols:81,rows:24});await settled();
 for(let i=0;i<128;i++)input('x');
 f.release();await settled();
 assert.equal(f.closed(),1);
 assert.deepEqual(f.sent,[['resize',81,24]]);
 console.log('%s: input barriers, in-flight resize immutability, disconnect and original queue bounds passed',path);
}

