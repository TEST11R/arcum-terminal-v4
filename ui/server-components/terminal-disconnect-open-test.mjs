// AI work, NOT RELEASE, not independently reviewed by a human specialist.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';

for(const renderer of ['../../crates/arcum-control/src/native_bridge_assets/console/terminal.mjs','./terminal.mjs']){
let disconnect, finishOpen;
const id='00000000-0000-0000-0000-000000000013', requests=[];
const element=()=>({style:{},append(){},replaceChildren(){},setAttribute(){},
  addEventListener(name,fn){if(name==='click'&&this.textContent==='Disconnect')disconnect=fn;}});
class FakeTerminal {
  cols=80; rows=24;
  constructor(options){this.options=options;}
  loadAddon(){} open(){} focus(){} dispose(){}
}
class FakeFit {proposeDimensions(){return {cols:80,rows:24};}}
const reply=payload=>({ok:true,async json(){return payload;}});
const context=vm.createContext({AbortController, Terminal:FakeTerminal, FitAddon:FakeFit,
  document:{createElement:element}, Uint8Array, TextEncoder, setTimeout, clearTimeout,
  async fetch(url,opts) {
    const method=url.split('/').at(-1);
    requests.push([method,JSON.parse(opts.body).session]);
    if(method==='open')return new Promise(resolve=>{
      finishOpen=()=>resolve(reply({session:id,expires:Math.floor(Date.now()/1000)+60}));
    });
    return reply({closed:false,bytes:[65]});
  },
});
const asset=async file=>(await readFile(new URL(file,import.meta.url),'utf8'))
  .replace(/^import .*;$/gm,'').replace(/^export /gm,'');
const connect=vm.runInContext(await asset(renderer)+'\n'+await asset('../../crates/arcum-control/src/native_bridge_assets/console/terminal-client.mjs')+'\nconnectConsole;',context);
const view={terminal_ready:true,resource:{id,name:'fixture'},tools:[
  {operation:'TerminalOpen',availability:'candidate',id,grants:[id]}]};
const pending=connect(element(),view,id);
assert.equal(typeof disconnect,'function');
assert.equal(typeof finishOpen,'function');
disconnect();
finishOpen();
await pending;
assert.deepEqual(requests,[['open',undefined],['close',id]]);
console.log('Disconnect during open: late session closed once, no readiness exchange.');
}
