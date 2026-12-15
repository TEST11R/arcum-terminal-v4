import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {test} from 'node:test';
const source=await readFile(new URL('../../crates/arcum-control/src/native_bridge_assets/console/terminal-client.mjs',import.meta.url),'utf8');
const marker="import {mountTerminal} from './terminal.mjs';";
assert.ok(source.includes(marker));
const {connectConsole}=await import('data:text/javascript;base64,'+Buffer.from(source.replace(marker,'const mountTerminal=(...args)=>globalThis.__mount(...args);')).toString('base64'));
const id='11111111-1111-1111-1111-111111111111';
const view={terminal_ready:true,resource:{id,name:'lab'},tools:[{id,operation:'TerminalOpen',availability:'candidate',grants:[id]}]};
const deferred=()=>{let resolve;const promise=new Promise(r=>resolve=r);return {promise,resolve};};
const response=body=>({ok:true,json:async()=>body});
const opened=()=>response({session:id,expires:Math.floor(Date.now()/1000)+120});
function harness(t,handler){
 const calls=[],out=[],ctl=new AbortController();
 t.after(()=>{delete globalThis.__mount;delete globalThis.fetch;});
 globalThis.__mount=(_,open)=>open({cols:80,rows:24,onBytes:b=>out.push(b),onClose(){},signal:ctl.signal});
 globalThis.fetch=(url,options)=>{const route=url.split('/').at(-1);calls.push(route);return handler(route,JSON.parse(options.body));};
 return {ctl,calls,out};
}
test('late open after disconnect closes without polling',async t=>{
 const pending=deferred();const h=harness(t,route=>route==='open'?pending.promise:response({}));
 const connection=connectConsole({},view,id);h.ctl.abort();pending.resolve(opened());
 await assert.rejects(connection);assert.deepEqual(h.calls,['open','close']);assert.equal(h.out.length,0);
});
test('disconnect during initial exchange closes immediately and discards late bytes',async t=>{
 const pending=deferred(),entered=deferred();const h=harness(t,route=>{if(route==='open')return opened();if(route==='exchange'){entered.resolve();return pending.promise;}return response({});});
 const connection=connectConsole({},view,id);await entered.promise;h.ctl.abort();assert.deepEqual(h.calls,['open','exchange','close']);
 pending.resolve(response({closed:false,bytes:[65]}));await assert.rejects(connection);assert.equal(h.out.length,0);
});
test('invalid expiry closes known session without polling',async t=>{
 const h=harness(t,route=>route==='open'?response({session:id,expires:0}):response({}));
 await assert.rejects(connectConsole({},view,id));assert.deepEqual(h.calls,['open','close']);
});
test('normal initial bytes and manual close remain functional',async t=>{
 const h=harness(t,route=>route==='open'?opened():route==='exchange'?response({closed:false,bytes:[65]}):response({}));
 const channel=await connectConsole({},view,id);assert.deepEqual(h.out,[Uint8Array.of(65)]);channel.close();h.ctl.abort();assert.deepEqual(h.calls,['open','exchange','close']);
});
