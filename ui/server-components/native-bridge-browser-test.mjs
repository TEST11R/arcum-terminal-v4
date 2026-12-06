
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

const [backendRaw, originRaw, dir, packages, chromiumPath] = process.argv.slice(2);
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
  await page.goto('about:blank', {timeout:15000});
  page.on('requestfailed', r=>{const u=new URL(r.url()); if(u.origin===origin.origin) transportFailures.push([u.pathname,r.failure()?.errorText]);});
  page.on('response', r=>{
    const u = new URL(r.url());
    if (u.origin === origin.origin && (u.pathname.startsWith('/v4/ship') || u.pathname==='/v4/session'))
      replies.push([u.pathname, r.status()]);
  });
  await page.goto(origin.origin+'/', {waitUntil:'domcontentloaded',timeout:40000});
  await page.waitForSelector('input[name="token"]',{timeout:5000});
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
  await page.waitForSelector('#server-tabs:not([hidden]) button[data-tab="files"]',{visible:true,timeout:30000});
  await page.click('#server-tabs button[data-tab="files"]');
  await page.waitForFunction(
    ()=>Array.from(document.querySelectorAll('#file-manager .fm-entry')).some(row=>row.textContent.includes('owner-fixture.txt')),
    {timeout:45000}
  );
  assert.ok(replies.some(([path, status])=>path==='/v4/ship/files' && status===200));
  assert.ok(await page.$eval('#file-manager .fm-toolbar', b =>
    Array.from(b.querySelectorAll('button')).filter(x=>['+ Folder','+ File','Upload','Rename / move','Download'].includes(x.textContent))
      .every(x=>x.disabled)));
  console.log('PASS Chromium signed in via exact lab TLS pin, opened Inventory → Server → Files, and listed the real scoped file; write controls stayed disabled.');
} catch (e) {
  failure = e;
  if(page) {
    const diagnostic = await page.evaluate(()=>Object.fromEntries(['inventory-state','workspace-state','workspace-tab-note','file-manager'].map(id=>[
      id,document.getElementById(id)?.textContent.slice(0,140)
    ]))).catch(()=>({}));
    console.error('Fixture dashboard states:',JSON.stringify(diagnostic),'HTTP:',JSON.stringify(replies),'transport:',JSON.stringify(transportFailures));
  }
} finally {
  if(browser) await browser.close();
  proxy.closeAllConnections();
  proxy.close();
  await rm(tmp,{recursive:true,force:true});
}
if(failure) throw failure;
