/** Real disposable Chromium transfer picker fixture; no remote execution. */
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {once} from 'node:events';
import chromium from '@sparticuz/chromium';
import puppeteer from 'puppeteer-core';

const asset=await readFile(new URL('../../crates/arcum-control/src/native_bridge_assets/server-files.js',import.meta.url));
const source={resource:{id:'source'},tools:['DirectoryList','FileRead','FileStat','FileRemove'].map(operation=>({id:'s-'+operation,operation,availability:'candidate',grants:['g-'+operation]}))};
const destination={resource:{id:'dest'},file_manager:true,tools:[{id:'d-create',operation:'FileCreate',availability:'candidate',grants:['d-grant']}]};
const calls=[];
let mode='copy', entries=['a.txt'], deny=false, stream=false, folderMode=false, delayFolderCopy=false,duplicateFolder=false,readOnlyTarget=false;
const folderCalls=[];
const previousTransfer='1e4dfd57-258a-456b-9564-7ef42a4fb23d';
const json=(res,v)=>res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify(v));
const server=createServer(async(req,res)=>{
 try{
  const u=new URL(req.url,'http://localhost');
  if(u.pathname==='/')return res.writeHead(200,{'Content-Type':'text/html'}).end('<!doctype html><script src="/files.js"></script><main id="files"></main><script>window.dispose=ArcumFiles.mount(document.querySelector("main"),'+JSON.stringify(source)+',"visibility",()=>{},[{id:"dest",name:"Destination"}])</script>');
  if(u.pathname==='/files.js')return res.writeHead(200,{'Content-Type':'text/javascript'}).end(asset);
  if(u.pathname==='/v4/ship/workspace'){
   assert.equal(req.method,'GET');assert.equal(u.searchParams.get('grant'),'visibility');assert.equal(u.searchParams.get('resource'),'dest');
   calls.push('workspace');if(deny)return res.writeHead(403).end();
   if(readOnlyTarget)return json(res,{...destination,tools:[
    {...destination.tools[0],availability:"provider_unavailable"},
    {id:"d-read",operation:"FileRead",availability:"candidate",grants:["g-d-read"]}
   ]});
   return json(res,stream?{...destination,tools:[...destination.tools,{id:"d-upload",operation:"FileUpload",availability:"candidate",grants:["g-upload"]},{id:"d-mkdir",operation:"DirectoryCreate",availability:"candidate",grants:["g-mkdir"]}]}:destination);
  }
  assert.equal(req.method,'POST');let body='';for await(const part of req)body+=part;
  const q=JSON.parse(body);
  if(folderMode&&u.pathname==='/v4/ship/files'){
   assert.equal(q.visibility,'visibility');
   if(q.resource==='dest'){
    assert.equal(q.tool,'d-mkdir');assert.equal(q.grant,'g-mkdir');assert.equal(q.operation.operation,'directory_create');
    folderCalls.push(['mkdir',q.operation.path]);
    return json(res,{bytes:Array.from(Buffer.from('{"created":true}'))});
   }
   assert.equal(q.resource,'source');assert.equal(q.tool,'s-DirectoryList');
   assert.equal(q.operation.operation,'directory_page');
   assert.equal(q.operation.contains,undefined);
   const path=q.operation.path;
   const cursor=q.operation.cursor;
   const page=path===null?{entries:[{name:'folder',kind:'directory'}]}:
    path==='folder'&&!cursor?{entries:[{name:'a.txt',kind:'file'}],next:{after:'a.txt',identity:Array(32).fill(2)}}:
    path==='folder'?{entries:[{name:duplicateFolder?'a.txt':'nested',kind:duplicateFolder?'file':'directory'}]}:
    path==='folder/nested'?{entries:[{name:'b.txt',kind:'file'}]}:null;
   assert.ok(page);
   return json(res,{bytes:Array.from(Buffer.from(JSON.stringify({...page,omitted_names:false})))});
  }
  if(folderMode&&u.pathname==='/v4/ship/files/copy-stream'){
   assert.equal(q.source.resource,'source');assert.equal(q.source.grant,'g-FileRead');
   assert.equal(q.destination.resource,'dest');assert.equal(q.destination.grant,'g-upload');
   assert.equal(q.stat.grant,'g-FileStat');assert.deepEqual(q.source.path,q.destination.path);
   folderCalls.push(['copy',q.source.path]);
   if(delayFolderCopy)await new Promise(resolve=>setTimeout(resolve,400));
   return json(res,{copied_bytes:3,upload:q.upload});
  }
  if(u.pathname==='/v4/ship/files'){
   assert.equal(q.resource,'source');assert.equal(q.visibility,'visibility');calls.push(q.operation.operation);
   if(q.operation.operation==='directory_page')return json(res,{bytes:Array.from(Buffer.from(JSON.stringify({entries:entries.map(name=>({kind:'file',name}))})))});
   assert.equal(q.operation.operation,'file_read');return json(res,{bytes:[97,98,99]});
  }
  if(['/v4/ship/files/copy-stream','/v4/ship/files/move-stream'].includes(u.pathname)){
   const moving=u.pathname.endsWith('/move-stream');
   calls.push(moving?'move-stream':'stream');
   assert.deepEqual(q.source,{resource:'source',visibility:'visibility',tool:'s-FileRead',grant:'g-FileRead',path:'a.txt'});
   assert.deepEqual(q.destination,{resource:'dest',visibility:'visibility',tool:'d-upload',grant:'g-upload',path:'a.txt'});
   assert.deepEqual(q.stat,{tool:'s-FileStat',grant:'g-FileStat'});
   assert.match(q.upload,/^[0-9a-f-]{36}$/);
   if(mode==='resume'){assert.equal(q.upload,previousTransfer);assert.equal(q.resume,true);}
   else assert.equal(q.resume,undefined);
   if(moving)assert.deepEqual(q.remove,{tool:'s-FileRemove',grant:'g-FileRemove'});
   else assert.equal(q.remove,undefined);
   return json(res,{copied_bytes:2061,upload:q.upload,...(moving?{source_removal:'unconfirmed'}:mode==='copy-removal-job'?{removal_job:'unexpected'}:{})});
  }
  assert.ok(['/v4/ship/files/copy','/v4/ship/files/move'].includes(u.pathname));
  const moving=u.pathname.endsWith('/move');calls.push(moving?'move':'copy');
  assert.deepEqual(q.source,{resource:'source',visibility:'visibility',tool:'s-FileRead',grant:'g-FileRead',path:'a.txt'});
  assert.deepEqual(q.destination,{resource:'dest',visibility:'visibility',tool:'d-create',grant:'d-grant',path:'a.txt'});
  if(moving){assert.deepEqual(q.stat,{tool:'s-FileStat',grant:'g-FileStat'});assert.deepEqual(q.remove,{tool:'s-FileRemove',grant:'g-FileRemove'});}
  else{assert.equal(q.stat,undefined);assert.equal(q.remove,undefined);}
  if(mode==='timeout'){await new Promise(resolve=>setTimeout(resolve,600));return json(res,{copied_bytes:3,source_removal:'unconfirmed'});}
  if(mode==='failed')return res.writeHead(503).end();
  if(mode==='malformed')return json(res,{copied_bytes:3,source_removal:'invalid'});
  if(mode==='copy-removal')return json(res,{copied_bytes:3,source_removal:'confirmed'});
  if(mode==='confirmed'){entries=[];return json(res,{copied_bytes:3,source_removal:'confirmed'});}
  if(mode==='partial')return json(res,{copied_bytes:3,source_removal:'unconfirmed'});
  return json(res,{copied_bytes:3});
 }catch(e){console.error(e);res.writeHead(500).end();}
});
let browser;
try{
 server.listen(0,'127.0.0.1');await once(server,'listening');
 browser=await puppeteer.launch({executablePath:await chromium.executablePath(),args:chromium.args,headless:true});
 const page=await browser.newPage(),errors=[];page.on('pageerror',e=>errors.push(e.message));
 const click=async(selector,label)=>{
  await page.waitForFunction((s,t)=>[...document.querySelectorAll(s)].some(b=>b.textContent===t&&!b.disabled),{},selector,label);
  await page.evaluate((s,t)=>[...document.querySelectorAll(s)].find(b=>b.textContent===t&&!b.disabled).click(),selector,label);
 };
 const status=t=>page.waitForFunction(v=>document.querySelector('main > .fm-status')?.textContent.includes(v),{},t);
 const select=async()=>{await page.waitForSelector('.fm-entry');await page.click('.fm-entry');await status('File preview');};
 const open=async(moving)=>{await click('.fm-toolbar button',moving?'Move to resource':'Copy to resource');await page.waitForSelector('dialog[open]');await page.select('dialog select[required]','dest');};
 const send=()=>page.click('dialog button[type=submit]');
 const closed=()=>page.waitForFunction(()=>!document.querySelector('dialog[open]'));
 await page.goto('http://127.0.0.1:'+server.address().port+'/',{waitUntil:'networkidle0'});
 await select();await open(false);await send();await closed();await status('Copied to Destination.');
 assert.equal(calls.filter(x=>x==='copy').length,1);
 stream=true;await select();await open(false);await send();await closed();await status('Copied to Destination.');
 assert.equal(calls.filter(x=>x==='stream').length,1);
 mode='resume';await select();await open(false);
 await page.type('dialog input[maxlength="36"]',previousTransfer);
 await send();await closed();await status('Copied to Destination.');
 assert.equal(calls.filter(x=>x==='stream').length,2);mode='copy';stream=false;
 stream=true;await select();await open(true);await send();await closed();await status('Source removal is unconfirmed');
 assert.equal(calls.filter(x=>x==='move-stream').length,1);stream=false;
 // Context picker and cancellation issue no transfer POST.
 await page.click('.fm-entry',{button:'right'});await page.waitForSelector('dialog[open]');assert.deepEqual(await page.$$eval('dialog select:not([required]) option',els=>els.map(e=>e.value)),['copy','move']);await page.select('dialog select:not([required])','move');assert.match(await page.$eval('dialog form',e=>e.textContent),/source file will be removed/);await click('dialog button','Cancel');await closed();
 assert.equal(calls.filter(x=>x==='copy'||x==='move').length,1);
 // Denial before a POST may be corrected within the open dialog.
 deny=true;await select();await open(true);await send();await status('no transfer submitted');assert.equal(await page.$eval('dialog[open] button[type=submit]',e=>e.disabled),false);assert.equal(calls.filter(x=>x==='move').length,0);
 deny=false;mode='partial';await send();await closed();await status('Source removal is unconfirmed');assert.equal(calls.filter(x=>x==='move').length,1);assert.equal(await page.$$eval('.fm-entry',e=>e.length),1);
 // A non-success after submitting cannot replay through the old dialog.
 await select();await open(true);mode='failed';await send();await closed();await status('refresh before a new transfer');assert.equal(await page.$$eval('.fm-entry',e=>e.length),0);assert.equal(await page.$eval('.fm-toolbar button:nth-last-of-type(1)',e=>e.disabled),true);
 assert.equal(calls.filter(x=>x==='move').length,2);
 await click('.fm-toolbar button','Refresh');await select();await open(true);mode='malformed';await send();await closed();await status('Transfer outcome could not be confirmed');assert.equal(await page.$$eval('.fm-entry',e=>e.length),0);assert.equal(calls.filter(x=>x==='move').length,3);
 // Exercise the actual deadline path with a short browser-local clock; the
 // fixture receives the POST once, then completes after the browser aborts.
 await click('.fm-toolbar button','Refresh');await select();await open(true);mode='timeout';
 await page.evaluate(()=>{const original=window.setTimeout.bind(window);window.restoreDeadline=()=>window.setTimeout=original;let count=0;window.setTimeout=(fn,ms,...args)=>original(fn,ms===90000&&++count===2?200:ms,...args);});
 await send();await closed();await status('timed out');assert.equal(await page.$$eval('.fm-entry',e=>e.length),0);
 await page.evaluate(()=>window.restoreDeadline());await new Promise(resolve=>setTimeout(resolve,750));assert.equal(calls.filter(x=>x==='move').length,4);
 await click('.fm-toolbar button','Refresh');await select();await open(true);mode='confirmed';const before=calls.filter(x=>x==='directory_page').length;await send();await closed();await status('Moved to Destination.');assert.equal(calls.filter(x=>x==='directory_page').length,before+1);assert.equal(await page.$$eval('.fm-entry',e=>e.length),0);assert.equal(calls.filter(x=>x==='move').length,5);
 // Mount with only list/read scopes: neither toolbar nor context picker may offer a move.
 entries=['a.txt'];await page.evaluate(v=>{window.dispose();window.dispose=ArcumFiles.mount(document.querySelector('main'),v,'visibility',()=>{},[{id:'dest',name:'Destination'}]);},{...source,tools:source.tools.filter(t=>!['FileStat','FileRemove'].includes(t.operation))});
 await select();assert.equal(await page.$eval('.fm-toolbar button:nth-last-of-type(1)',e=>e.disabled),true);
 await page.click('.fm-entry',{button:'right'});await page.waitForSelector('dialog[open]');assert.deepEqual(await page.$$eval('dialog select:not([required]) option',els=>els.map(e=>e.value)),['copy']);await click('dialog button','Cancel');await closed();
 folderMode=true;stream=true;
 await page.reload({waitUntil:'networkidle0'});
 await page.waitForSelector('.fm-entry');
 assert.equal(await page.$eval('.fm-entry span:nth-child(2)',e=>e.textContent),'folder');
 await page.click('.fm-entry');
 await page.waitForFunction(()=>document.querySelector('.fm-path')?.textContent==='/folder');
 await click('.fm-toolbar button','Copy folder');
 await page.select('dialog select[required]','dest');
 await send();await closed();await status('2 files and 2 folders copied to Destination.');
 assert.deepEqual(folderCalls,[['mkdir','folder'],['copy','folder/a.txt'],['mkdir','folder/nested'],['copy','folder/nested/b.txt']]);
 folderCalls.length=0;duplicateFolder=true;
 await click('.fm-toolbar button','Copy folder');
 await page.select('dialog select[required]','dest');
 await send();await status('no transfer submitted');
 assert.match(await page.$eval('dialog .fm-status',e=>e.textContent),/duplicate entries/);
 assert.deepEqual(folderCalls,[]);
 await click('dialog button','Cancel');await closed();
 duplicateFolder=false;delayFolderCopy=true;
 await click('.fm-toolbar button','Copy folder');
 await page.select('dialog select[required]','dest');
 await Promise.all([page.waitForRequest(r=>r.url().endsWith('/v4/ship/files/copy-stream')),send()]);
 await click('dialog button','Cancel');
 await closed();await status('Folder copy stopped.');
 assert.deepEqual(folderCalls,[['mkdir','folder'],['copy','folder/a.txt']]);
 // A direct Copy does not contain the Move choice. Even changing the hidden
 // field cannot turn an explicit Copy command into a source removal request.
 folderMode=false;stream=false;mode='copy';entries=['a.txt'];
 await page.reload({waitUntil:'networkidle0'});
 const copyCount=()=>calls.filter(x=>x==='copy').length;
 const streamCount=()=>calls.filter(x=>x==='stream').length;
 const moveCount=()=>calls.filter(x=>x==='move'||x==='move-stream').length;
 const originalCopies=copyCount(),originalStreams=streamCount(),originalMoves=moveCount();
 await select();await open(false);
 assert.deepEqual(await page.$$eval('dialog select:not([required]) option',els=>els.map(e=>e.value)),['copy']);
 assert.match(await page.$eval('dialog form',e=>e.textContent),/without removing the source.*2 KiB/);
 await page.$eval('dialog select:not([required])',select=>{
  select.add(new Option('Move','move'));select.value='move';select.dispatchEvent(new Event('change'));
 });
 await send();await closed();await status('Copied to Destination.');
 assert.equal(copyCount(),originalCopies+1);assert.equal(moveCount(),originalMoves);

 // A read-ready V2 target can show matching write grants without a qualified
 // write provider. Do not submit either legacy transfer route against it.
 readOnlyTarget=true;
 await select();await open(false);await send();await status('no transfer submitted');
 assert.match(await page.$eval('dialog .fm-status',e=>e.textContent),/no eligible file create or upload/);
 assert.equal(copyCount(),originalCopies+1);assert.equal(streamCount(),originalStreams);
 await click('dialog button','Cancel');await closed();readOnlyTarget=false;

 // Neither transfer path accepts removal-marked replies as a confirmed copy.
 // A failed acknowledgement never resends the POST.
 mode='copy-removal';
 await open(false);await send();await closed();await status('Transfer outcome could not be confirmed');
 assert.equal(await page.$$eval('.fm-entry',els=>els.length),0);
 assert.equal(copyCount(),originalCopies+2);assert.equal(moveCount(),originalMoves);
 await click('.fm-toolbar button','Refresh');await select();
 stream=true;mode='copy-removal-job';
 await open(false);await send();await closed();await status('Transfer outcome could not be confirmed');
 assert.equal(await page.$$eval('.fm-entry',els=>els.length),0);
 assert.equal(streamCount(),originalStreams+1);assert.equal(moveCount(),originalMoves);
 assert.deepEqual(errors,[]);
 console.log('PASS transfer browser: copy, context cancellation, destination denial, exact grants, partial move, uncertain POST, malformed receipt, timeout without replay, confirmed move, one listing refresh, missing move grants, paginated recursive folder copy, cancellation between files, fixed Copy intent, read-only V2 destination denial and unexpected removal receipt refusal.');
}finally{if(browser)await browser.close();server.closeAllConnections();await new Promise(r=>server.close(r));}

