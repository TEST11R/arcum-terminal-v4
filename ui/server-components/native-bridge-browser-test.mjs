
/** Native Bridge browser fixture: isolated loopback HTTPS and one RACK. */
import assert from 'node:assert/strict';
import {readFile, mkdtemp, rm, writeFile, mkdir} from 'node:fs/promises';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {createServer, get as getHttps} from 'node:https';
import {request} from 'node:http';
import {join} from 'node:path';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {createHash, X509Certificate} from 'node:crypto';
import {once} from 'node:events';
import {assessCycle,assessRun,TARGET_CYCLES,watchCycleEcho,watchFixedOperation,operationRendered} from './console-acceptance.mjs';

const [backendRaw, originRaw, dir, packages, chromiumPath, mode='files'] = process.argv.slice(2);
assert.ok(['files','console','console-repeated'].includes(mode));
const backend = new URL('http://' + backendRaw);
const origin = new URL(originRaw);
assert.equal(backend.hostname, '127.0.0.1');
assert.equal(origin.hostname, '127.0.0.1');
assert.equal(origin.protocol, 'https:');
assert.ok(backend.port && origin.port && backend.port !== origin.port);
const token = readFileSync(0, 'utf8').trim();
assert.match(token, /^[0-9a-f]{64}$/);
const require = createRequire(join(packages, 'package.json'));
const {default: puppeteer} = await import(pathToFileURL(require.resolve('puppeteer-core')));
const {default: chromium} = await import(pathToFileURL(require.resolve('@sparticuz/chromium')));
const tmp = await mkdtemp(join(dir, 'native-browser-'));
const tlsKey = join(tmp, 'key.pem'), tlsCert = join(tmp, 'cert.pem');
// The packaged font configuration names /tmp/fonts, not this isolated lab's
// storage. Give the test browser a private cache and the host's real fonts.
const fontFile=join(tmp,'fonts.conf');
const fontCache=join(tmp,'font-cache');
await mkdir(fontCache);
const escapeXml=s=>s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
await writeFile(fontFile,'<?xml version="1.0"?><!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd"><fontconfig><dir>/usr/share/fonts</dir><cachedir>'+escapeXml(fontCache)+'</cachedir></fontconfig>');

const version = spawnSync('openssl', ['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
  '-nodes','-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1',
  '-keyout', tlsKey,'-out',tlsCert],{stdio:'ignore'});
assert.equal(version.status, 0, 'fixture TLS key/certificate generation failed');
const key = await readFile(tlsKey), cert = await readFile(tlsCert);
const spki = new X509Certificate(cert).publicKey.export({type:'spki',format:'der'});
const pin = createHash('sha256').update(spki).digest('base64');
const proxy = createServer({key,cert}, (incoming,reply)=>{
  if(!incoming.url?.startsWith('/') || incoming.url.startsWith('//') || incoming.headers.host !== origin.host){
    reply.writeHead(400).end(); return;
  }
  const req = request({hostname:backend.hostname,port:backend.port, method:incoming.method,
    path:incoming.url,headers:incoming.headers}, upstream=>{
      reply.writeHead(upstream.statusCode, upstream.headers); upstream.pipe(reply);
    });
  req.on('error',()=>{if(!reply.headersSent)reply.writeHead(502);reply.end();});
  incoming.pipe(req);
});
let browser, failure, page;
const replies = [];
const transportFailures=[];
try {
  proxy.listen(Number(origin.port), origin.hostname);
  await once(proxy,'listening');
  const tlsCode = await new Promise((resolve,reject)=>{
    const r=getHttps(origin.origin+'/',{ca:cert}, response=>{
      response.resume(); response.once('end',()=>resolve(response.statusCode));
    });
    r.setTimeout(10000,()=>r.destroy(Error('Pinned lab TLS preflight timed out')));
    r.on('error',reject);
  });
  assert.equal(tlsCode,200,'pinned HTTPS reverse-proxy did not reach the Bridge');
  console.log('Pinned HTTPS loopback preflight: 200');
  browser = await puppeteer.launch({executablePath:chromiumPath,
    args:[...chromium.args.filter(x=>!/^--(?:ignore-certificate-errors|allow-insecure|allow-running-insecure|allow-file-access|disable-web-security|disable-site-isolation|disable-features=AudioServiceOutOfProcess,IsolateOrigins)/.test(x)),
      '--ignore-certificate-errors-spki-list='+pin, '--no-proxy-server',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', '--disable-background-networking'],
    userDataDir:join(tmp,'profile'), pipe:true, dumpio:true, headless:true, defaultViewport:{width:1280,height:900},
    env:{...process.env, HOME:tmp, XDG_CONFIG_HOME:tmp, TMPDIR:tmp,
      LD_LIBRARY_PATH:join(chromiumPath,'..'), FONTCONFIG_PATH:tmp, FONTCONFIG_FILE:fontFile}});
  page = await browser.newPage();
  await page.evaluateOnNewDocument(()=>{
    window.fixtureViolations=[];
    document.addEventListener('securitypolicyviolation',e=>window.fixtureViolations.push(e.effectiveDirective));
  });
  await page.goto('about:blank', {timeout:15000});
  page.on('requestfailed', r=>{const u=new URL(r.url()); if(u.origin===origin.origin) transportFailures.push([u.pathname,r.failure()?.errorText]);});
  page.on('response', r=>{
    const u = new URL(r.url());
    if (u.origin === origin.origin && (u.pathname==='/' || u.pathname.startsWith('/v4/')))
      replies.push([u.pathname, r.status()]);
  });
  const prompt=await page.goto(origin.origin+'/v4/session', {waitUntil:'domcontentloaded',timeout:45000});
  assert.equal(prompt?.status(),200,'Browser did not receive the canonical sign-in form');
  const expectedForm=await prompt.text();
  assert.ok(expectedForm.includes('name="token"'),'Canonical sign-in response lacks a token input');
  console.log('Chromium canonical sign-in response: 200');
  await page.waitForSelector('input[name="token"]',{timeout:20000});
  const loginResponse = page.waitForResponse(r=>
    new URL(r.url()).origin===origin.origin && new URL(r.url()).pathname==='/v4/session',
    {timeout:45000});
  const [, login] = await Promise.all([
    page.$eval('input[name="token"]', (input, fixtureToken)=>{
      input.value=fixtureToken;
      if(!input.validity.valid || input.value.length!==64 || !input.form) throw Error('Fixture login form did not validate');
      input.form.requestSubmit();
    },token),
    loginResponse,
  ]);
  assert.equal(login.status(),303,'Native Bridge did not accept the fixture browser session');
  await page.waitForFunction(()=>location.pathname==='/v4/bridge',{timeout:35000});
  assert.equal(new URL(page.url()).pathname, '/v4/bridge');
  const cookie = (await page.cookies()).find(c=>c.name==='__Host-arcum-v4');
  assert.ok(cookie?.secure && cookie.httpOnly && cookie.sameSite==='Strict','secure session cookie was not established');
  await page.click('#pages button[data-page="servers"]');
  await page.waitForSelector('#resources .resource',{timeout:30000});
  await page.click('#resources .resource');
  if (mode === 'console-repeated') {
    const tab='#server-tabs:not([hidden]) button[data-tab="terminal"]';
    const prefix='/v4/ship/console/';
    const rows=[];
    const {storage_baseline:baseline}=JSON.parse(await readFile(join(dir,'console-acceptance','identity.json'),'utf8'));
    const started=performance.now();
    // The whole original provider fixture, database, session and resource
    // stay fixed. No fresh engine and no forced native slot release.
    try {
      for(let cycle=1;cycle<=TARGET_CYCLES;cycle++) {
        assert.ok(performance.now()-started<230000,'repeated cycle time budget exceeded');
        const row={cycle,visible_echo:false,local_worker_exit:false,storage_within_budget:false};
        const replyStart=replies.length, failureStart=transportFailures.length;
        try {
          await page.waitForSelector(tab,{visible:true,timeout:10000});
          await page.click(tab);
          await page.waitForSelector('#native-console:not([hidden]) button',{visible:true,timeout:10000});
          const openStart=performance.now();
          const opened=page.waitForResponse(r=>r.url()===origin.origin+prefix+'open',{timeout:30000});
          await page.click('#native-console button');
          const openedResponse=await opened;
          assert.equal(openedResponse.status(),200);
          const session=(await openedResponse.json()).session;
          const rendered=text=>document.querySelector('#native-console .xterm-rows')?.textContent.includes(text);
          await page.waitForFunction(rendered,{timeout:30000},'Arcum fixture ready');
          row.open_ms=performance.now()-openStart;
          await page.focus('#native-console textarea');
          const echoStart=performance.now();
          // PTY echo remains a separate smoke check.
          // Match bounded ordered native chunks from this opened session,
          // and still require the complete marker in the actual xterm DOM.
          const echo=watchCycleEcho(page,origin.origin+prefix+'exchange',cycle,session);
          try {
            await page.keyboard.sendCharacter(echo.marker);
            await page.keyboard.press('Enter');
            await echo.promise;
            await page.waitForFunction(rendered,{timeout:30000},echo.marker);
            row.echo_ms=performance.now()-echoStart;
            row.visible_echo=true;
          } finally {echo.dispose();}
          const operation=watchFixedOperation(page,origin.origin+prefix+'exchange',cycle,session);
          try {
            const start=performance.now();
            await page.keyboard.sendCharacter(operation.challenge);
            await page.keyboard.press('Enter');
            await operation.promise;
            await page.waitForFunction(operationRendered,{timeout:1000},echo.marker,operation.marker);
            row.operation_ms=performance.now()-start;
            row.visible_operation=true;
          } finally {operation.dispose();}
          const closeStart=performance.now();
          const closed=page.waitForResponse(r=>r.url()===origin.origin+prefix+'close',{timeout:15000});
          await page.click('#native-console .arcum-pty-toolbar button');
          assert.equal((await closed).status(),200);
          row.close_ms=performance.now()-closeStart;
          assert.equal(await page.$('#native-console .xterm'),null);
          const deadline=performance.now()+20000;
          // Completion is published by the supervising process only after
          // the actual worker and proof subprocesses have been observed.
          let observation;
          while(performance.now()<deadline) {
            try {observation=JSON.parse(await readFile(join(dir,'console-acceptance',cycle+'.json'),'utf8')); break;}
            catch(e){if(e.code!=='ENOENT')throw e;}
            await new Promise(resolve=>setTimeout(resolve,25));
          }
          assert.equal(observation?.cycle,cycle,'missing supervisor observation');
          row.local_worker_exit=observation.local_worker_exit;
          row.storage=observation.storage;
          row.storage_within_budget=observation.storage_within_budget;
          assert.equal(observation.independent_closure,false);
          assert.ok(row.local_worker_exit&&row.storage_within_budget,'local shutdown or storage budget failed');
        } finally {
          row.statuses=replies.slice(replyStart).filter(([p])=>p.startsWith(prefix));
          row.transport_failures=transportFailures.length-failureStart;
          row.csp_violations=(await page.evaluate(()=>window.fixtureViolations).catch(()=>['unavailable'])).length;
          rows.push(row);
          console.log('CONSOLE_ACCEPTANCE_CYCLE '+JSON.stringify({...row,meets_cycle_target:assessCycle(row,baseline)}));
        }
      }
    } finally {
      console.log('CONSOLE_ACCEPTANCE_BROWSER '+JSON.stringify(assessRun(rows,baseline)));
    }
    assert.ok(assessRun(rows,baseline).browser_target_met,'repeated browser target unmet');
  } else if (mode === 'console') {
    const tab = '#server-tabs:not([hidden]) button[data-tab="terminal"]';
    await page.waitForSelector(tab, {visible:true, timeout:30000});
    await page.click(tab);
    await page.waitForSelector('#native-console:not([hidden]) button', {visible:true});
    await page.click('#native-console button');
    const rendered = text => document.querySelector('#native-console .xterm-rows')
      ?.textContent.includes(text);
    await page.waitForFunction(rendered, {timeout:60000}, 'Arcum fixture ready');
    assert.ok(await page.evaluate(()=>{
      const styles=[...document.querySelectorAll('#native-console style')];
      return styles.length>=3 && styles.every(s=>s.nonce && s.sheet);
    }), 'xterm styles must be authorized and applied');
    assert.equal(replies.filter(([url])=>url==='/v4/ship/console/open').length, 1);
    await page.focus('#native-console textarea');
    await page.keyboard.sendCharacter('arcum-pty-check');
    await page.keyboard.press('Enter');
    await page.waitForFunction(rendered, {timeout:45000}, 'arcum-pty-check');
    const closed = page.waitForResponse(r=>r.url()===origin.origin+'/v4/ship/console/close', {timeout:15000});
    await page.click('#native-console .arcum-pty-toolbar button');
    assert.equal((await closed).status(), 200);
    assert.equal(await page.$('#native-console .xterm'), null);
    assert.deepEqual(await page.evaluate(()=>window.fixtureViolations),[]);
    console.log('PASS Chromium native Console sign-in, PTY greeting, input echo and close.');
  } else {
    await page.waitForSelector('#server-tabs:not([hidden]) button[data-tab="files"]',{visible:true,timeout:30000});
    await page.click('#server-tabs button[data-tab="files"]');
    await page.waitForFunction(
      ()=>Array.from(document.querySelectorAll('#file-manager .fm-entry')).some(row=>row.textContent.includes('owner-fixture.txt')),
      {timeout:45000}
    );
    const fileOps=()=>replies.filter(([path,status])=>path==='/v4/ship/files'&&status===200).length;
    assert.equal(fileOps(),1,'directory listing did not execute exactly once');
    const name='owner-fixture.txt';
    const contents='private native HTTP fixture';
    await page.click('#file-manager .fm-entry');
    await page.waitForFunction(expected=>document.querySelector('#file-manager .fm-preview pre')?.textContent===expected,
      {timeout:55000},contents);
    assert.equal(fileOps(),2,'preview did not complete in one native read');
    const denyMutations=await page.$eval('#file-manager .fm-toolbar', b =>{
      const writes=Array.from(b.querySelectorAll('button')).filter(x=>['+ Folder','+ File','Upload','Rename / move'].includes(x.textContent));
      return writes.length===4 && writes.every(x=>x.disabled);
    });
    assert.ok(denyMutations,'write controls did not stay disabled without a write grant');
    const dirDownloads=join(tmp,'downloads');
    await mkdir(dirDownloads);
    const session=await page.createCDPSession();
    await session.send('Browser.setDownloadBehavior',{behavior:'allow',downloadPath:dirDownloads});
    await page.$eval('#file-manager .fm-toolbar',b=>{
      const button=Array.from(b.querySelectorAll('button')).find(x=>x.textContent==='Download');
      if(!button || button.disabled) throw Error('Authorized Download was unavailable');
      button.click();
    });
    const downloadDeadline=Date.now()+80000;
    let downloaded;
    while(Date.now()<downloadDeadline){
      try { downloaded=await readFile(join(dirDownloads,name)); break; }
      catch(e){ if(e.code!=='ENOENT')throw e; }
      await new Promise(resolve=>setTimeout(resolve,100));
    }
    assert.deepEqual(downloaded,Buffer.from(contents),'download bytes did not match original fixture');
    assert.equal(fileOps(),4,'download did not complete native stat and read');
    console.log('PASS Chromium signed in via exact lab TLS pin, listed, previewed and downloaded exact bytes, with writes disabled.');
  }
} catch (e) {
  failure = e;
  if(page) {
    const diagnostic = await page.evaluate(()=>Object.fromEntries(['inventory-state','workspace-state','workspace-tab-note','file-manager'].map(id=>[
      id,document.getElementById(id)?.textContent.slice(0,140)
    ]))).catch(()=>({}));
    console.error('Fixture dashboard states:',JSON.stringify(diagnostic),'pathname:',new URL(page.url()).pathname,'HTTP:',JSON.stringify(replies),'transport:',JSON.stringify(transportFailures));
  }
} finally {
  if(browser) await browser.close();
  proxy.closeAllConnections();
  proxy.close();
  await rm(tmp,{recursive:true,force:true});
}
if(failure) throw failure;
