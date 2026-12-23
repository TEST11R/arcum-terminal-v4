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
let lookup;
let mode='copy', entries=['a.txt'], deny=false;
const json=(res,v)=>res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify(v));
const server=createServer(async(req,res)=>{
 try{
  const u=new URL(req.url,'http://localhost');
  if(u.pathname==='/')return res.writeHead(200,{'Content-Type':'text/html'}).end('<!doctype html><script src="/files.js"></script><main id="files"></main><script>window.dispose=ArcumFiles.mount(document.querySelector("main"),'+JSON.stringify(source)+',"visibility",()=>{},[{id:"dest",name:"Destination"}])</script>');
  if(u.pathname==='/files.js')return res.writeHead(200,{'Content-Type':'text/javascript'}).end(asset);
  if(u.pathname==='/v4/ship/workspace'){
   assert.equal(req.method,'GET');assert.equal(u.searchParams.get('grant'),'visibility');assert.equal(u.searchParams.get('resource'),'dest');
   calls.push('workspace');
   if(lookup){lookup.started();await lookup.release;}
   if(deny)return res.writeHead(403).end();return json(res,destination);
  }
  assert.equal(req.method,'POST');let body='';for await(const part of req)body+=part;
  const q=JSON.parse(body);
  if(u.pathname==='/v4/ship/files'){
   assert.equal(q.resource,'source');assert.equal(q.visibility,'visibility');calls.push(q.operation.operation);
   if(q.operation.operation==='directory_list')return json(res,{bytes:Array.from(Buffer.from(JSON.stringify({entries:entries.map(name=>({kind:'file',name}))})))});
   assert.equal(q.operation.operation,'file_read');return json(res,{bytes:[97,98,99]});
  }
  assert.ok(['/v4/ship/files/copy','/v4/ship/files/move'].includes(u.pathname));
  const moving=u.pathname.endsWith('/move');calls.push(moving?'move':'copy');
  assert.deepEqual(q.source,{resource:'source',visibility:'visibility',tool:'s-FileRead',grant:'g-FileRead',path:'a.txt'});
  assert.deepEqual(q.destination,{resource:'dest',visibility:'visibility',tool:'d-create',grant:'d-grant',path:'a.txt'});
  if(moving){assert.deepEqual(q.stat,{tool:'s-FileStat',grant:'g-FileStat'});assert.deepEqual(q.remove,{tool:'s-FileRemove',grant:'g-FileRemove'});}
  else{assert.equal(q.stat,undefined);assert.equal(q.remove,undefined);}
  if(mode==='expired')return res.writeHead(403).end();
  if(mode==='oversized')return json(res,{copied_bytes:2049});
  if(mode==='timeout'){await new Promise(resolve=>setTimeout(resolve,600));return json(res,{copied_bytes:3,source_removal:'unconfirmed'});}
  if(mode==='failed')return res.writeHead(503).end();
  if(mode==='malformed')return json(res,{copied_bytes:3,source_removal:'invalid'});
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
 const shortenDeadline=()=>page.evaluate(()=>{
  const original=window.setTimeout.bind(window);window.restoreDeadline=()=>window.setTimeout=original;
  let count=0;window.setTimeout=(fn,ms,...args)=>original(fn,ms===90000&&++count===2?200:ms,...args);
 });
 const send=()=>page.click('dialog button[type=submit]');
 const closed=()=>page.waitForFunction(()=>!document.querySelector('dialog[open]'));
 await page.goto('http://127.0.0.1:'+server.address().port+'/',{waitUntil:'networkidle0'});
 await select();await open(false);await send();await closed();await status('Copied 3 bytes to Destination.');
 assert.equal(calls.filter(x=>x==='copy').length,1);
 // Context picker and cancellation issue no transfer POST.
 await page.click('.fm-entry',{button:'right'});await page.waitForSelector('dialog[open]');assert.deepEqual(await page.$$eval('dialog select:not([required]) option',els=>els.map(e=>e.value)),['copy','move']);await page.select('dialog select:not([required])','move');assert.match(await page.$eval('dialog form',e=>e.textContent),/source file will be removed/);await click('dialog button','Cancel');await closed();
 assert.equal(calls.filter(x=>x==='copy'||x==='move').length,1);
 // Denial before a POST may be corrected within the open dialog.
 deny=true;await open(true);await send();await status('no transfer submitted');assert.equal(await page.$eval('dialog[open] button[type=submit]',e=>e.disabled),false);assert.equal(calls.filter(x=>x==='move').length,0);
 deny=false;mode='partial';await send();await closed();await status('Source removal is unconfirmed');assert.equal(calls.filter(x=>x==='move').length,1);assert.equal(await page.$$eval('.fm-entry',e=>e.length),1);
 // A non-success after submitting cannot replay through the old dialog.
 await select();await open(true);mode='failed';await send();await closed();await status('refresh before a new transfer');assert.equal(await page.$$eval('.fm-entry',e=>e.length),0);assert.equal(await page.$eval('.fm-toolbar button:nth-last-of-type(1)',e=>e.disabled),true);
 assert.equal(calls.filter(x=>x==='move').length,2);
 await click('.fm-toolbar button','Refresh');await select();await open(true);mode='malformed';await send();await closed();await status('Transfer outcome could not be confirmed');assert.equal(await page.$$eval('.fm-entry',e=>e.length),0);assert.equal(calls.filter(x=>x==='move').length,3);
 // Exercise the actual deadline path with a short browser-local clock; the
 // fixture receives the POST once, then completes after the browser aborts.
 await click('.fm-toolbar button','Refresh');await select();await open(true);mode='timeout';
 await shortenDeadline();
 await send();await closed();await status('timed out');assert.equal(await page.$$eval('.fm-entry',e=>e.length),0);
 await page.evaluate(()=>window.restoreDeadline());await new Promise(resolve=>setTimeout(resolve,750));assert.equal(calls.filter(x=>x==='move').length,4);
 await click('.fm-toolbar button','Refresh');await select();await open(true);mode='confirmed';const before=calls.filter(x=>x==='directory_list').length;await send();await closed();await status('Moved 3 bytes to Destination.');assert.equal(calls.filter(x=>x==='directory_list').length,before+1);assert.equal(await page.$$eval('.fm-entry',e=>e.length),0);assert.equal(calls.filter(x=>x==='move').length,5);
 // Mount with only list/read scopes: neither toolbar nor context picker may offer a move.
 entries=['a.txt'];await page.evaluate(v=>{window.dispose();window.dispose=ArcumFiles.mount(document.querySelector('main'),v,'visibility',()=>{},[{id:'dest',name:'Destination'}]);},{...source,tools:source.tools.filter(t=>!['FileStat','FileRemove'].includes(t.operation))});
 await select();assert.equal(await page.$eval('.fm-toolbar button:nth-last-of-type(1)',e=>e.disabled),true);
 await page.click('.fm-entry',{button:'right'});await page.waitForSelector('dialog[open]');assert.deepEqual(await page.$$eval('dialog select:not([required]) option',els=>els.map(e=>e.value)),['copy']);await click('dialog button','Cancel');await closed();
 // Exercise copy from the context menu, including lookup and POST failures.
 const copies=()=>calls.filter(x=>x==='copy').length;
 mode='copy';
 await page.click('.fm-entry',{button:'right'});await page.waitForSelector('dialog[open]');
 await page.select('dialog select[required]','dest');deny=true;
 await send();await status('no transfer submitted');assert.equal(copies(),1);
 deny=false;await send();await closed();await status('Copied 3 bytes to Destination.');assert.equal(copies(),2);
 for(const scenario of ['expired','oversized','timeout']){
  mode=scenario;const count=copies();await open(false);
  await page.evaluate(()=>{window.oldTransfer=document.querySelector('dialog[open] form');});
  if(mode==='timeout')await shortenDeadline();
  await send();await closed();
  await status(mode==='timeout'?'timed out':mode==='oversized'?'Transfer outcome could not be confirmed':'refresh before a new transfer');
  if(mode==='timeout'){await page.evaluate(()=>window.restoreDeadline());await new Promise(resolve=>setTimeout(resolve,750));}
  assert.equal(copies(),count+1);assert.equal(await page.$$eval('.fm-entry',e=>e.length),0);
  await click('.fm-toolbar button','Refresh');await select();
  const requests=calls.length;
  await page.evaluate(()=>window.oldTransfer.dispatchEvent(new Event('submit',{cancelable:true})));
  await page.waitForNetworkIdle();assert.equal(calls.length,requests);
 }
 // Hold the destination lookup until its panel has been disposed.
 let started,release;
 const waiting=new Promise(resolve=>{started=resolve;});
 lookup={started,release:new Promise(resolve=>{release=resolve;})};
 mode='copy';const count=copies();await open(false);await send();
 let timer;
 try{
  await Promise.race([waiting,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('Missing destination lookup')),5000);})]);
  await page.evaluate(()=>window.dispose());
 }finally{clearTimeout(timer);release();}
 await page.waitForNetworkIdle();
 assert.equal(copies(),count);assert.equal(await page.$eval('main',e=>e.childElementCount),0);
 assert.deepEqual(errors,[]);
 console.log('PASS transfer browser: copy, context cancellation, destination denial, exact grants, partial move, uncertain POST, malformed receipt, timeout without replay, confirmed move, one listing refresh, missing move grants, expired copy, byte count, stale panel and copy timeout.');
}finally{if(browser)await browser.close();server.closeAllConnections();await new Promise(r=>server.close(r));}
