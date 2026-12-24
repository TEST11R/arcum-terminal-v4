/** Disposable browser test of the actual Bridge assets. No live endpoint. */
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {once} from 'node:events';
import chromium from '@sparticuz/chromium';
import puppeteer from 'puppeteer-core';

const assets=new URL('../../crates/arcum-control/src/native_bridge_assets/',import.meta.url);
const ship='11111111-1111-4111-8111-111111111111';
const grant='22222222-2222-4222-8222-222222222222';
const makeResource=(id,name,type,version)=>({id,name,ship_id:ship,revision:1,resource_type:{id:type,version}});
const resources=[makeResource('33333333-3333-4333-8333-333333333333','Lab Server','server',1),makeResource('44444444-4444-4444-8444-444444444444','Future Server','server',2),makeResource('55555555-5555-4555-8555-555555555555','Lab Storage','storage',1)];
const expires=Math.floor(Date.now()/1000)+300;
const requests=[];
let provideObservation=false,denyBootstrap=false,history='ok';
const job={id:'66666666-6666-4666-8666-666666666666',resource:resources[0].id,capability:'FilesRead',phase:'Admitted',admitted_at:expires-300};
const server=createServer(async(req,res)=>{
 try{
  const u=new URL(req.url,'http://127.0.0.1');
  requests.push([req.method,u.pathname]);
  assert.equal(req.method,'GET');
  const asset={'/':'bridge.html','/v4/bridge.css':'bridge.css','/v4/bridge.js':'bridge.js','/v4/server-files.js':'server-files.js'}[u.pathname];
  if(asset){
   const mime=asset.endsWith('.html')?'text/html':asset.endsWith('.css')?'text/css':'text/javascript';
   res.writeHead(200,{'Content-Type':mime,'Cache-Control':'no-store'});
   res.end(await readFile(new URL(asset,assets)));return;
  }
  let value;
  if(denyBootstrap&&u.pathname==='/v4/ship/bootstrap'){res.writeHead(401).end();return;}
  if(u.pathname==='/v4/ship/bootstrap')value={ship,role:'Pilot',mode:'ready',membership_revision:1,policy_revision:1,fence:1,grants:[{id:grant,capability:'InventoryRead',target:'Ship',expires}]};
  else if(u.pathname==='/v4/ship/inventory'){assert.equal(u.searchParams.get('grant'),grant);value={ship,fence:1,resources,relations:[]};}
  else if(u.pathname==='/v4/ship/workspace'){
   assert.equal(u.searchParams.get('grant'),grant);
   const resource=resources.find(r=>r.id===u.searchParams.get('resource'));
   assert.ok(resource);
   value={resource,origin:'fixture',mode:'ready',visibility_expires:expires,tools:[],file_manager:false};
   if(provideObservation&&resource.id===resources[0].id){
    value.server={enrollment:'enrolled',binding:'not_bound',generation:1,expires_at:expires,capabilities:[]};
    value.observation={observed_at:Math.floor(Date.now()/1000),cpu_percent:12.5,kernel:'fixture',architecture:'x86_64',metrics:{logical_cpu_count:2,memory_total_bytes:2147483648,memory_available_bytes:1073741824,load_milli:[100,200,300],uptime_seconds:3600}};
   }
  }
  else if(u.pathname==='/v4/ship/jobs'){
   if(history==='denied'){res.writeHead(403).end();return;}
   value={ship:history==='wrong'?grant:ship,jobs:history==='invalid'?[job,null]:history==='empty'?[]:[job]};
  }
  else if(u.pathname==='/v4/terminal/orders')value={ship,orders:[]};
  else{res.writeHead(404).end();return;}
  res.writeHead(200,{'Content-Type':'application/json','Cache-Control':'no-store'}).end(JSON.stringify(value));
 }catch(e){console.error(e);res.writeHead(500).end();}
});
let browser;
try{
 server.listen(0,'127.0.0.1');await once(server,'listening');
 browser=await puppeteer.launch({executablePath:await chromium.executablePath(),args:chromium.args,headless:true,defaultViewport:{width:1200,height:900}});
 const page=await browser.newPage();
 const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto('http://127.0.0.1:'+server.address().port+'/',{waitUntil:'networkidle0'});
 await page.waitForFunction(()=>document.querySelectorAll('#resources .resource').length===3);
 const quick=name=>page.click('[aria-label="Quick options for '+name+'"]');
 const moduleIds=()=>page.$$eval('.quick-menu [data-inventory-module]',els=>els.map(el=>el.dataset.inventoryModule));
 const tabsHidden=()=>page.$eval('#server-tabs',e=>e.hidden);
 const filesHidden=()=>page.$eval('#file-manager',e=>e.hidden);
 const activeModule=()=>page.$eval('#workspace-tab-note',e=>e.dataset.inventoryModule??null);
 const resolved=()=>page.waitForFunction(()=>document.getElementById('workspace-state').textContent==='No active device observation or operation adapter.');
 await quick('Lab Server');
 assert.deepEqual(await moduleIds(),['server.monitoring','server.file-manager','server.xterm','server.services','server.connection']);
 await page.click('.quick-menu [data-inventory-module="server.file-manager"]');await resolved();
 assert.equal(await tabsHidden(),false);assert.equal(await filesHidden(),true);
 assert.equal(await activeModule(),'server.file-manager');
 assert.match(await page.$eval('#workspace-tab-note',e=>e.textContent),/File Manager is unavailable/);
 const textOf=id=>page.$eval('#'+id,e=>e.textContent);
 async function refreshHistory(mode){
  history=mode;
  await page.evaluate(()=>document.getElementById('resource-jobs-refresh').click());
  await page.waitForFunction(()=>!document.getElementById('resource-jobs-refresh').disabled);
 }
 for(const [mode,message] of [['denied',/Access denied/],['wrong',/Ship changed/],['invalid',/Invalid operation history/]]){
  assert.match(await textOf('jobs'),/FilesRead/);
  assert.match(await textOf('resource-jobs'),/FilesRead/);
  assert.equal(await textOf('server-jobs'),'1');
  await refreshHistory(mode);
  assert.match(await textOf('jobs-state'),message);
  assert.equal(await textOf('jobs'),'');
  assert.equal(await textOf('resource-jobs'),'Operation history unavailable.');
  assert.equal(await textOf('server-jobs'),'—');
  await refreshHistory('ok');
 }
 await refreshHistory('empty');
 assert.equal(await textOf('server-jobs'),'0');
 assert.match(await textOf('resource-jobs'),/No recorded/);
 await refreshHistory('ok');
 await quick('Future Server');assert.deepEqual(await moduleIds(),[]);
 await page.click('.quick-menu button');await resolved();
 assert.equal(await tabsHidden(),true);assert.equal(await filesHidden(),true);assert.equal(await activeModule(),null);
 await quick('Lab Storage');assert.deepEqual(await moduleIds(),[]);
 await page.click('.quick-menu button');await resolved();
 assert.equal(await tabsHidden(),true);assert.equal(await activeModule(),null);
 await page.click('#pages [data-page="servers"]');
 assert.equal(await page.$$eval('#resources .resource',es=>es.length),2);
 assert.equal(await tabsHidden(),true);
 // The observation display must expire locally without an extra authority read.
 provideObservation=true;
 await quick('Lab Server');
 await page.click('.quick-menu [data-inventory-module="server.monitoring"]');
 await page.waitForFunction(()=>document.getElementById('workspace-state').textContent==='Signed device observation received');
 assert.match(await page.$eval('#observation',e=>e.textContent),/12.5%/);
 const beforeExpiry=requests.length;
 await page.evaluate(()=>{
  const actualNow=Date.now.bind(Date);
  Date.now=()=>actualNow()+121000;
  document.dispatchEvent(new Event('visibilitychange'));
 });
 await page.waitForFunction(()=>document.getElementById('workspace-state').textContent==='Signed device sample expired or unavailable');
 assert.match(await page.$eval('#observation',e=>e.textContent),/No fresh signed sample/);
 assert.equal(requests.length,beforeExpiry,'expiry must not poll native authority');
 denyBootstrap=true;
 await page.evaluate(()=>document.getElementById('reload').click());
 await page.waitForFunction(()=>!document.getElementById('reload').disabled);
 for(const id of ['ship-name','hero-name','ship-role','ship-mode','jobs','resource-jobs']){
  assert.doesNotMatch(await textOf(id),/11111111|Pilot|ready|FilesRead/);
 }
 assert.equal(await textOf('server-jobs'),'—');
 console.log('PASS history denial, mismatched Ship, malformed history, recovery, empty history and expired bootstrap.');
 assert.deepEqual(errors,[]);
 assert.ok(requests.every(([method])=>method==='GET'));
 console.log('PASS real Bridge DOM: versioned quick options, unsupported type/version isolation, unavailable File Manager, Server filter, signed observation expires locally, no execution requests.');
}finally{
 if(browser)await browser.close();
 server.closeAllConnections();await new Promise(r=>server.close(r));
}
