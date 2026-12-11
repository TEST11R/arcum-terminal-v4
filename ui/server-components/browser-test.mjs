
/** Disposable headless UI test. Never run against the live Bridge. */
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {mkdtemp, mkdir, readdir, stat, chmod, readFile, writeFile, rename, rmdir, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join, resolve, dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import chromium from '@sparticuz/chromium';
import puppeteer from 'puppeteer-core';

const here=dirname(fileURLToPath(import.meta.url));
const repo=resolve(here,'../..');
const lab=await mkdtemp(join(tmpdir(),'arcum-browser-test-'));
const root=join(lab,'files'),assets=join(lab,'assets');
await mkdir(root);
await mkdir(join(root,'docs'));
await writeFile(join(root,'docs','report.txt'),'actual disposable file\n',{mode:0o600});
const rangeFixture=Buffer.concat([Buffer.alloc(32768,17),Buffer.from('final chunk')]);
await writeFile(join(root,'docs','range.bin'),rangeFixture);
const identity=data=>bytes(createHash('sha256').update(data).digest());

const staged=spawnSync(process.execPath,[join(here,'stage-assets.mjs'),assets],{stdio:'inherit'});
assert.equal(staged.status,0);
const allowed=new Set(['DirectoryList','FileStat','FileRead','FileUpload','FileCreate','DirectoryCreate','DirectoryRemove','FileMove','FileReplace','FileRemove','FileSetMode']);
const view={resource:{id:'test-resource'},tools:Array.from(allowed,operation=>({id:operation,operation,availability:'candidate',grants:['test-grant']}))};
const bytes=value=>Array.from(Buffer.isBuffer(value)?value:Buffer.from(JSON.stringify(value)));
const mime={'mjs':'text/javascript','js':'text/javascript','css':'text/css','html':'text/html'};
const pathFor=(p)=>{assert.equal(typeof p,'string');assert.ok(p.split('/').every(x=>x&&x!=='.'&&x!=='..'&&!x.includes('\\')));return join(root,p);};
const fixtureJs=`
import {mountTerminal} from '/terminal.mjs';
const view=${JSON.stringify(view)};
window.disposeFile=ArcumFiles.mount(document.getElementById('files'),view,'test-visibility');
window.sent=[];window.sizes=[];window.channelClosed=false;
window.startTerminal=async(mode='normal')=>{
 window.channelClosed=false;window.sent=[];window.sizes=[];
 window.stopTerminal=await mountTerminal(document.getElementById('terminal'),async o=>{
   window.sizes.push([o.cols,o.rows]);window.output=o.onBytes;
   o.onBytes(new TextEncoder().encode('ARCUM PTY TEST\\r\\n'));
   const channel={async send(b){if(mode==='reject')throw Error('fixture rejected');await Promise.resolve();window.sent.push(...b);},async resize(c,r){window.sizes.push([c,r]);},async close(){window.channelClosed=true;}};
   if(mode==='late')await new Promise(resolve=>window.resolveTerminal=resolve);
   return channel;
 },{label:'Test fixture'});
};
`;
const html='<!doctype html><html><head><meta charset="utf-8"><link rel="stylesheet" href="/bridge.css"><link rel="stylesheet" href="/xterm.css"><script src="/server-files.js" defer></script><script type="module" src="/fixture.mjs"></script></head><body><main style="width:900px"><section id="files"></section><section id="terminal"></section></main></body></html>';
let failNextList=false,uncertainWrites=0,failRange=false,holdRange=false;
let loseUploadReply=true,uploadStatusCalls=0;
const uploadStages=new Map();
const uploadDigest=b=>bytes(createHash('sha256').update('arcum-v4/operation/v1\0').update(b).digest());
const server=createServer(async(req,res)=>{
 try{
  const url=new URL(req.url,'http://localhost');
  if(req.method==='POST'&&url.pathname==='/v4/ship/files'){
   const chunks=[];let total=0;for await(const c of req){total+=c.length;assert.ok(total<=16384);chunks.push(c);}
   const q=JSON.parse(Buffer.concat(chunks));assert.equal(q.resource,'test-resource');assert.equal(q.visibility,'test-visibility');assert.equal(q.grant,'test-grant');assert.ok(allowed.has(q.tool));
   const o=q.operation;let result;
   if(o.operation==='directory_page'){assert.equal(q.tool,'DirectoryList');if(failNextList){failNextList=false;res.writeHead(503).end();return;}const dir=o.path===null?root:pathFor(o.path);const entries=(await readdir(dir,{withFileTypes:true})).map(e=>({name:e.name,kind:e.isDirectory()?'directory':'file'})).sort((a,b)=>Buffer.compare(Buffer.from(a.name),Buffer.from(b.name)));
     const remaining=entries.filter(e=>(!o.contains||e.name.includes(o.contains))&&(!o.cursor||Buffer.compare(Buffer.from(e.name),Buffer.from(o.cursor.after))>0));
     const page=remaining.slice(0,o.max_entries);
     const next=remaining.length>page.length?{after:page.at(-1).name,identity:Array(32).fill(1)}:null;
     result=bytes({entries:page,next,identity:identity(Buffer.from(dir)),omitted_names:false});}
   else if(o.operation==='file_stat'){
     assert.equal(q.tool,'FileStat');const data=await readFile(pathFor(o.path));
     result=bytes({size_bytes:data.length,identity:identity(data),mode:(await stat(pathFor(o.path))).mode&0o7777});
   }
   else if(o.operation==='file_set_mode'){
     assert.equal(q.tool,'FileSetMode');assert.equal(o.path,'docs/report.txt');
     assert.deepEqual(o.expected_identity,identity(await readFile(pathFor(o.path))));
     assert.equal(o.mode,0o700);
     await chmod(pathFor(o.path),o.mode);
     result=bytes({mode:o.mode});
   }
   else if(o.operation==='file_read'){
     assert.equal(q.tool,'FileRead');const data=await readFile(pathFor(o.path));
     assert.ok(o.length<=32768);
     if(o.path==='docs/range.bin'&&o.offset>0)assert.ok(Array.isArray(o.expected_identity));
     if(o.expected_identity){assert.deepEqual(o.expected_identity,identity(data));}
     if(failRange&&o.path==='docs/range.bin'&&o.offset>0){res.writeHead(409).end();return;}
     if(holdRange&&o.path==='docs/range.bin'&&o.offset>0){res.setTimeout(5000,()=>res.destroy());return;}
     result=bytes(data.subarray(o.offset,o.offset+o.length));
   }
   else if(o.operation==='file_upload'){
     assert.equal(q.tool,'FileUpload');
     const stage=uploadStages.get(o.upload)||Buffer.alloc(0), action=o.action;
     if(action.step==='status'){
       uploadStatusCalls++;result=bytes({staged:uploadStages.has(o.upload),received:stage.length});
     }else if(action.step==='append'){
       const payload=Buffer.from(q.payload);
       assert.equal(action.offset,stage.length);assert.equal(action.length,payload.length);
       assert.ok(payload.length<=2048);assert.deepEqual(action.content_digest,uploadDigest(payload));
       const next=Buffer.concat([stage,payload]);uploadStages.set(o.upload,next);
       if(loseUploadReply){loseUploadReply=false;res.writeHead(503).end();return;}
       result=bytes({staged:true,received:next.length});
     }else if(action.step==='publish'){
       assert.equal(action.size,stage.length);assert.deepEqual(action.content_digest,uploadDigest(stage));
       await writeFile(pathFor(o.path),stage,{flag:'wx'});uploadStages.delete(o.upload);
       result=bytes({published:true,size_bytes:stage.length});
     }else if(action.step==='abort'){
       result=bytes({discarded:uploadStages.delete(o.upload)});
     }else throw Error('Unexpected upload action');
   }
   else if(o.operation==='directory_remove'){
     assert.equal(q.tool,'DirectoryRemove');assert.equal(o.path,'docs/empty-folder');
     assert.deepEqual(o.expected_identity,identity(Buffer.from(pathFor(o.path))));
     await rmdir(pathFor(o.path));result=bytes({removed:true});
   }
   else if(o.operation==='directory_create'){assert.equal(q.tool,'DirectoryCreate');await mkdir(pathFor(o.path));result=bytes({created:true});}
   else if(o.operation==='file_create'){assert.equal(q.tool,'FileCreate');const b=Buffer.from(q.payload);assert.equal(b.length,o.length);assert.deepEqual(Array.from(createHash('sha256').update('arcum-v4/operation/v1\0').update(b).digest()),o.content_digest);await writeFile(pathFor(o.path),b,{flag:'wx'});result=bytes({created:true});if(o.path.endsWith('/refresh-failed.txt'))failNextList=true;if(o.path.endsWith('/uncertain.txt')){uncertainWrites++;res.writeHead(503).end();return;}}
   else if(o.operation==='file_move'){assert.equal(q.tool,'FileMove');await rename(pathFor(o.from),pathFor(o.to));result=bytes({moved:true});}
   else if(o.operation==='file_replace'||o.operation==='file_remove'){
     const replacing=o.operation==='file_replace';assert.equal(q.tool,replacing?'FileReplace':'FileRemove');
     const old=await readFile(pathFor(o.path));const digest=b=>Array.from(createHash('sha256').update('arcum-v4/operation/v1\0').update(b).digest());
     if(JSON.stringify(digest(old))!==JSON.stringify(o.expected_digest)){res.writeHead(409).end();return;}
     assert.ok(old.length<=2048);
     if(replacing){const b=Buffer.from(q.payload);assert.equal(b.length,o.length);assert.ok(b.length<=2048);assert.deepEqual(digest(b),o.content_digest);await writeFile(pathFor(o.path),b);result=bytes({replaced:true});}
     else{assert.equal(q.payload.length,0);await rm(pathFor(o.path));result=bytes({removed:true});}
   }
   else throw Error('Unexpected fixture operation');
   res.writeHead(200,{'Content-Type':'application/json'});res.end(JSON.stringify({bytes:result}));return;
  }
  if(req.method!=='GET'){res.writeHead(405).end();return;}
  if(url.pathname==='/'){res.writeHead(200,{'Content-Type':'text/html','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; font-src 'self'; img-src 'self' data:;"}).end(html);return;}
  if(url.pathname==='/fixture.mjs'){res.writeHead(200,{'Content-Type':'text/javascript'}).end(fixtureJs);return;}
  let file;
  if(url.pathname==='/v4/file-sha256.mjs'){res.writeHead(200,{'Content-Type':'text/javascript'}).end(await readFile(join(assets,'sha256.mjs')));return;}
  if(['xterm.mjs','addon-fit.mjs','terminal.mjs','xterm.css'].includes(url.pathname.slice(1)))file=join(assets,url.pathname.slice(1));
  else if(['bridge.css','server-files.js'].includes(url.pathname.slice(1)))file=join(repo,'crates/arcum-control/src/native_bridge_assets',url.pathname.slice(1));
  else{res.writeHead(404).end();return;}
  res.writeHead(200,{'Content-Type':mime[file.split('.').pop()]});res.end(await readFile(file));
 }catch(e){console.error('Test fixture rejected:',e.message);res.writeHead(500).end();}
});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
let browser;
try{
 browser=await puppeteer.launch({executablePath:await chromium.executablePath(),args:chromium.args,headless:true,defaultViewport:{width:1200,height:900}});
 const page=await browser.newPage();const errors=[];page.on('pageerror',e=>{errors.push(e.message);console.error('Browser error:',e.message);});page.on('console',m=>{if(m.type()==='error')console.error('Browser console:',m.text());});
 const clickText=async(selector,text)=>{await page.waitForFunction((s,t)=>Array.from(document.querySelectorAll(s)).some(b=>b.textContent.includes(t)&&!b.disabled),{},selector,text);await page.evaluate((s,t)=>Array.from(document.querySelectorAll(s)).find(b=>b.textContent.includes(t)&&!b.disabled).click(),selector,text);};
 await page.goto('http://127.0.0.1:'+server.address().port+'/',{waitUntil:'networkidle0'});
 const paginationDir=join(root,'pagination');
 await mkdir(paginationDir);
 for(let i=0;i<35;i++)await writeFile(join(paginationDir,'item-'+String(i).padStart(2,'0')),'');
 await clickText('.fm-toolbar button','Refresh');
 await clickText('.fm-entry','pagination');
 await page.waitForFunction(()=>document.querySelectorAll('.fm-entry').length===32);
 await clickText('.fm-toolbar button','Next page');
 await page.waitForFunction(()=>document.querySelectorAll('.fm-entry').length===3);
 assert.match(await page.$eval('.fm-entry',e=>e.textContent),/item-32/);
 await clickText('.fm-toolbar button','Previous page');
 await page.waitForFunction(()=>document.querySelectorAll('.fm-entry').length===32);
 assert.match(await page.$eval('.fm-entry',e=>e.textContent),/item-00/);
 await page.type('input[aria-label="Filename search"]','item-34');
 await page.$eval('input[aria-label="Filename search"]',e=>e.form.requestSubmit());
 await page.waitForFunction(()=>document.querySelectorAll('.fm-entry').length===1);
 assert.match(await page.$eval('.fm-entry',e=>e.textContent),/item-34/);
 await clickText('.fm-toolbar button','↑ Parent');
 await clickText('.fm-entry','docs');await clickText('.fm-entry','report.txt');
 await page.waitForFunction(()=>document.querySelector('.fm-preview pre')?.textContent.includes('actual disposable file'));
 await clickText('.fm-toolbar button','Permissions');
 await page.waitForFunction(()=>document.querySelector('.fm-preview')?.textContent.includes('Permissions 0600'));
 await page.click('.fm-preview input[type=checkbox]');
 await clickText('.fm-preview button','Save permissions');
 await page.waitForFunction(()=>document.querySelector('.fm-status')?.textContent==='File permissions saved.');
 assert.equal((await stat(join(root,'docs','report.txt'))).mode&0o7777,0o700);
 await page.evaluate(()=>{
   window.showSaveFilePicker=async()=>({async createWritable(){
     window.download={chunks:[],closed:false,aborted:false};
     return {
       async write(bytes){window.download.chunks.push(Array.from(bytes));},
       async close(){window.download.closed=true;},
       async abort(){window.download.aborted=true;}
     };
   }});
 });
 await clickText('.fm-entry','range.bin');
 await page.waitForFunction(()=>document.querySelector('.fm-status')?.textContent==='File preview');
 await clickText('.fm-toolbar button','Download');
 await page.waitForFunction(()=>window.download?.closed);
 let saved=await page.evaluate(()=>window.download);
 assert.deepEqual(saved.chunks.map(chunk=>chunk.length),[32768,11]);
 assert.deepEqual(Buffer.from(saved.chunks.flat()),rangeFixture);
 failRange=true;
 await clickText('.fm-toolbar button','Download');
 await page.waitForFunction(()=>window.download?.aborted);
 saved=await page.evaluate(()=>window.download);
 assert.equal(saved.closed,false);
 assert.deepEqual(saved.chunks.map(chunk=>chunk.length),[32768]);
 failRange=false;
 holdRange=true;
 await clickText('.fm-toolbar button','Download');
 await page.waitForFunction(()=>window.download?.chunks.length===1&&!window.download.aborted);
 await clickText('.fm-toolbar button','Cancel download');
 await page.waitForFunction(()=>window.download?.aborted&&document.querySelector('.fm-status')?.textContent==='Download canceled');
 assert.equal(await page.evaluate(()=>window.download.closed),false);
 holdRange=false;

 const uploadSource=join(lab,'browser-upload.bin');
 const uploadBytes=Buffer.alloc(2059,51);
 await writeFile(uploadSource,uploadBytes);
 await (await page.$('.fm-toolbar input[type=file]')).uploadFile(uploadSource);
 await page.waitForFunction(()=>document.querySelector('.fm-status')?.textContent.includes('unconfirmed'));
 assert.equal(uploadStages.size,1);
 assert.equal(Array.from(uploadStages.values())[0].length,2048);
 await page.reload({waitUntil:'networkidle0'});
 await page.waitForFunction(()=>Array.from(document.querySelectorAll('.fm-toolbar button')).some(b=>
   b.textContent==='Reselect file to resume'&&!b.hidden&&!b.disabled));
 const wrongSource=join(lab,'wrong-source');
 await mkdir(wrongSource);
 await writeFile(join(wrongSource,'browser-upload.bin'),Buffer.alloc(2059,52));
 await (await page.$('.fm-toolbar input[type=file]')).uploadFile(join(wrongSource,'browser-upload.bin'));
 await page.waitForFunction(()=>document.querySelector('.fm-status')?.textContent.includes('differs from the original'));
 assert.equal(uploadStatusCalls,1);
 await (await page.$('.fm-toolbar input[type=file]')).uploadFile(uploadSource);
 await page.waitForFunction(()=>document.querySelector('.fm-status')?.textContent==='File uploaded.');
 assert.equal(uploadStatusCalls,2);
 assert.equal(uploadStages.size,0);
 assert.deepEqual(await readFile(join(root,'docs','browser-upload.bin')),uploadBytes);
 await clickText('.fm-entry','docs');

 await clickText('.fm-toolbar button','+ Folder');await page.type('.fm-create input','empty-folder');await clickText('.fm-create button','Create');
 await clickText('.fm-entry','empty-folder');
 await clickText('.fm-toolbar button','Delete empty folder');
 await clickText('.fm-create button','Confirm folder deletion');
 await page.waitForFunction(()=>document.querySelector('.fm-status')?.textContent==='Empty folder deleted.');
 assert.equal(await page.$eval('.fm-path',e=>e.textContent),'/docs');
 await assert.rejects(stat(join(root,'docs','empty-folder')));
 await clickText('.fm-toolbar button','+ Folder');await page.type('.fm-create input','nested');await clickText('.fm-create button','Create');
 await page.waitForFunction(()=>Array.from(document.querySelectorAll('.fm-entry')).some(x=>x.textContent.includes('nested')));
 assert.ok((await stat(join(root,'docs','nested'))).isDirectory());
 await clickText('.fm-toolbar button','+ File');await page.type('.fm-create input','new.txt');await page.type('.fm-create textarea','from browser');
 await clickText('.fm-create button','Create');await page.waitForFunction(()=>Array.from(document.querySelectorAll('.fm-entry')).some(x=>x.textContent.includes('new.txt')));
 assert.equal(await readFile(join(root,'docs','new.txt'),'utf8'),'from browser');
 await clickText('.fm-entry','new.txt');
 await clickText('.fm-toolbar button','Rename / move');
 await page.waitForSelector('.fm-create input');
 await page.$eval('.fm-create input',e=>e.value='docs/nested/moved.txt');
 await clickText('.fm-create button','Move file');
 await page.waitForFunction(()=>!Array.from(document.querySelectorAll('.fm-entry')).some(x=>x.textContent.includes('new.txt')));
 assert.equal(await readFile(join(root,'docs','nested','moved.txt'),'utf8'),'from browser');
 await clickText('.fm-entry','nested');await clickText('.fm-entry','moved.txt');
 await clickText('.fm-toolbar button','Edit text');
 await page.$eval('.fm-create textarea',e=>e.value='edited through UI');
 await clickText('.fm-create button','Save changes');
 await page.waitForFunction(()=>document.querySelector('.fm-status')?.textContent==='File saved.');
 assert.equal(await readFile(join(root,'docs','nested','moved.txt'),'utf8'),'edited through UI');
 await clickText('.fm-entry','moved.txt');await clickText('.fm-toolbar button','Delete file');
 await clickText('.fm-create button','Cancel');
 await clickText('.fm-toolbar button','Delete file');
 await writeFile(join(root,'docs','nested','moved.txt'),'externally changed');
 await clickText('.fm-create button','Confirm delete');
 await page.waitForFunction(()=>document.querySelector('.fm-status')?.textContent.includes('Authority changed'));
 assert.equal(await readFile(join(root,'docs','nested','moved.txt'),'utf8'),'externally changed');
 await clickText('.fm-toolbar button','Refresh');
 await clickText('.fm-entry','moved.txt');await clickText('.fm-toolbar button','Delete file');
 await clickText('.fm-create button','Confirm delete');
 await page.waitForFunction(()=>document.querySelector('.fm-status')?.textContent==='File deleted.');
 await assert.rejects(stat(join(root,'docs','nested','moved.txt')));
 await clickText('.fm-toolbar button','+ File');await page.type('.fm-create input','refresh-failed.txt');await page.type('.fm-create textarea','confirmed creation');
 await clickText('.fm-create button','Create');
 await page.waitForFunction(()=>document.querySelector('.fm-status')?.textContent==='File created. Directory refresh failed; refresh manually.');
 assert.equal(await readFile(join(root,'docs','nested','refresh-failed.txt'),'utf8'),'confirmed creation');
 assert.equal(await page.$$eval('.fm-entry',e=>e.length),0);
 await clickText('.fm-toolbar button','Refresh');
 await page.waitForFunction(()=>Array.from(document.querySelectorAll('.fm-entry')).some(x=>x.textContent.includes('refresh-failed.txt')));

 await clickText('.fm-toolbar button','+ File');await page.type('.fm-create input','uncertain.txt');await page.type('.fm-create textarea','committed before response failure');
 await clickText('.fm-create button','Create');
 await page.waitForFunction(()=>document.querySelector('.fm-status')?.textContent.includes('Refresh directory before modifying files.'));
 assert.equal(await readFile(join(root,'docs','nested','uncertain.txt'),'utf8'),'committed before response failure');
 assert.equal(uncertainWrites,1);
 assert.equal(await page.$$eval('.fm-create',e=>e.length),0);
 assert.equal(await page.$$eval('.fm-entry',e=>e.length),0);
 assert.equal(await page.$$eval('.fm-toolbar button',buttons=>buttons.find(b=>b.textContent==='+ File').disabled),true);
 await clickText('.fm-toolbar button','Refresh');
 await page.waitForFunction(()=>Array.from(document.querySelectorAll('.fm-entry')).some(x=>x.textContent.includes('uncertain.txt')));
 assert.equal(uncertainWrites,1);

 console.log('Terminal fixture readiness:',await page.evaluate(()=>({url:location.href,fn:typeof window.startTerminal,dispose:typeof window.disposeFile,keys:Object.keys(window).filter(k=>k.includes('Terminal'))})));
 await page.waitForFunction(()=>typeof window.startTerminal==='function');
 await page.evaluate(()=>window.startTerminal());
 await page.waitForFunction(()=>document.querySelector('.arcum-pty-toolbar')?.textContent.includes('Connected'));
 await page.waitForFunction(()=>Array.from(document.querySelectorAll('.xterm-rows')).some(x=>x.textContent.includes('ARCUM PTY TEST')));
 await page.focus('.xterm-helper-textarea');await page.keyboard.type('arcum');
 await page.waitForFunction(()=>new TextDecoder().decode(Uint8Array.from(window.sent)).includes('arcum'));
 await page.evaluate(()=>document.querySelector('#terminal').style.width='550px');
 await page.waitForFunction(()=>window.sizes.length>=2);
 await clickText('.arcum-pty-toolbar button','Disconnect');
 await page.waitForFunction(()=>window.channelClosed===true);
 await page.evaluate(()=>window.startTerminal('reject'));
 await page.focus('.xterm-helper-textarea');await page.keyboard.type('x');
 await page.waitForFunction(()=>window.channelClosed&&document.querySelector('.arcum-pty-toolbar')?.textContent.includes('transport closed'));
 await page.evaluate(()=>window.startTerminal());
 await page.evaluate(()=>window.output(new Uint8Array(32769)));
 await page.waitForFunction(()=>window.channelClosed&&document.querySelector('.arcum-pty-toolbar')?.textContent.includes('excessive'));
 await page.evaluate(()=>{window.lateTerminal=window.startTerminal('late');});
 await page.waitForFunction(()=>typeof window.resolveTerminal==='function');
 await clickText('.arcum-pty-toolbar button','Disconnect');
 await page.evaluate(()=>window.resolveTerminal());
 await page.waitForFunction(()=>window.channelClosed);
 assert.deepEqual(errors,[]);
 console.log('Browser UI: actual directory navigation, preview, file/folder creation in disposable fixture; real xterm rendering, input forwarding, resize and disconnect passed.');
}finally{await browser?.close();await new Promise(r=>server.close(r));await rm(lab,{recursive:true,force:true});}
