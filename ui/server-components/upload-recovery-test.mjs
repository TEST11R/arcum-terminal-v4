import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {test} from 'node:test';
const source=await readFile(new URL('../../crates/arcum-control/src/native_bridge_assets/server-files.js',import.meta.url),'utf8');
const extract=(name,next)=>{
 const start=source.indexOf('    async function '+name+'('),end=source.indexOf('    async function '+next+'(',start+1);
 assert.ok(start>=0&&end>start);return source.slice(start,end);
};
const send=extract('sendUpload','reconcilePublication');
const discard=extract('discardUpload','submitCreate');
function harness(storage,reply={discarded:false}){
 const state={size:0,verified:true,digest:Array(32).fill(1),file:{},publishing:false,persistent:false};
 const calls=[],saved=[],message={textContent:''};let cleared=false;
 const env={stagedUpload:state,active:true,serial:1,message,update(){},run:fn=>fn(1),
  saveUpload(s){saved.push(s.publishing);return storage(saved.length);},
  uploadStep:async(s,action)=>{calls.push(action.step);return action.step==='status'?{received:0,staged:false}:action.step==='publish'?{published:true,size_bytes:0}:reply;},
  clearUpload(){cleared=true;},mutationDone:async()=>{},invalidateListing(){},decode:x=>x};
 const code=send.replace("const {sha256}=await import('/v4/file-sha256.mjs');",'');
 // Only the verified-file path is under test. The actual browser hash
 // and network transport are exercised by the existing browser suite.
 const load=new Function(...Object.keys(env),code+discard+'return {sendUpload,discardUpload};');
 return {...load(...Object.values(env)),state,calls,saved,message,get cleared(){return cleared;}};
}
test('storage denial prevents any new remote upload write, even after retry',async()=>{
 let allowed=false;const h=harness(()=>allowed);
 await assert.rejects(h.sendUpload(),/Cannot save upload recovery/);
 assert.deepEqual(h.calls,[]);assert.equal(h.state.sending,false);
 allowed=true;await h.sendUpload();assert.deepEqual(h.calls,['status','publish']);assert.deepEqual(h.saved,[false,false,true]);assert.equal(h.cleared,true);
});
test('publication flag must be durable before publish',async()=>{
 const h=harness(n=>n===1);
 await assert.rejects(h.sendUpload(),/Cannot record publication safely/);
 assert.deepEqual(h.calls,['status']);assert.equal(h.state.publishing,false);assert.equal(h.cleared,false);
});
test('false discard preserves uncertain publication recovery',async()=>{
 const h=harness(()=>true);h.state.publishing=true;
 await h.discardUpload();assert.equal(h.cleared,false);assert.match(h.message.textContent,/Publication may already exist/);
});
test('ordinary absent staging reports absence, not deletion',async()=>{
 const h=harness(()=>true);await h.discardUpload();assert.equal(h.cleared,true);assert.equal(h.message.textContent,'No staged upload found.');
});
