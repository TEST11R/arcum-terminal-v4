/** Disposable preflight fixtures only. Never start a browser or native service. */
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {mkdtemp, mkdir, readFile, writeFile, copyFile, chmod, rm} from 'node:fs/promises';
import {tmpdir, machine} from 'node:os';
import {join, dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {supportsNativeBrowserNode, checkNativeBrowserEnvironment, inspectChromium} from './native-browser-preflight.mjs';

const source = dirname(fileURLToPath(import.meta.url));
const required = {
  'puppeteer-core': {version:'26.0.0', engines:{node:'>=22.12.0'}, code:'export default {launch:()=>{throw new Error("must not launch")}}'},
  '@sparticuz/chromium': {version:'158.0.0', engines:{node:'^22.17.0 || ^24.0.0 || >=26.0.0'}, code:'export default {args:[]}'},
};
async function fixture(t) {
  const root=await mkdtemp(join(tmpdir(),'v4-preflight-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const packages=join(root,'ui','server-components');
  await mkdir(packages,{recursive:true});
  for(const name of ['package.json','package-lock.json','native-browser-preflight.mjs']) await copyFile(join(source,name),join(packages,name));
  for(const [name,value] of Object.entries(required)) {
    const dir=join(packages,'node_modules',name);
    await mkdir(dir,{recursive:true});
    await writeFile(join(dir,'package.json'),JSON.stringify({name,version:value.version,engines:value.engines,type:'module',exports:'./index.mjs'}));
    await writeFile(join(dir,'index.mjs'),value.code);
  }
  const marker=join(root,'browser-called');
  const wrapper=join(root,'chromium-wrapper');
  await writeFile(wrapper,'#!/bin/sh\ntouch "'+marker+'"\nexit 91\n');
  await chmod(wrapper,0o700);
  const elf=join(root,'chromium-elf');
  // Inert ordinary ELF fixture, not Chromium.
  await copyFile('/usr/bin/true',elf);
  await chmod(elf,0o700);
  const scripts=join(root,'scripts'); await mkdir(scripts);
  await copyFile(join(source,'..','..','scripts','verify-native-bridge.sh'),join(scripts,'verify-native-bridge.sh'));
  return {root,packages,wrapper,elf,marker,scripts};
}

test('exact locked Node engine intersection, no prereleases or unsupported odd releases',()=>{
  for(const v of ['18.20.4','22.12.0','22.16.99','23.99.0','25.0.0','26.0.0-rc.1','022.17.0','bogus']) assert.equal(supportsNativeBrowserNode(v),false,v);
  for(const v of ['22.17.0','22.99.9','24.0.0','24.24.0','26.0.0','27.2.3']) assert.equal(supportsNativeBrowserNode(v),true,v);
});

test('actual resolution and inert imports, direct ELF or unlaunched wrapper',async t=>{
  const f=await fixture(t);
  const report=await checkNativeBrowserEnvironment(f.packages,f.elf);
  assert.equal(report.node,process.versions.node);
  assert.equal(report.modules['puppeteer-core'],'26.0.0');
  assert.equal(report.modules['@sparticuz/chromium'],'158.0.0');
  assert.equal(report.chromium.architecture,'matched');
  assert.equal(report.chromium.version,'not-probed');
  assert.equal(report.browser_launched,false);
  const wrapper=await checkNativeBrowserEnvironment(f.packages,f.wrapper);
  assert.equal(wrapper.chromium.architecture,'unverified-wrapper');
  await assert.rejects(readFile(f.marker));
});

test('missing or mismatched local package refused before imports',async t=>{
  const f=await fixture(t);
  const pkg=join(f.packages,'node_modules','puppeteer-core','package.json');
  const m=JSON.parse(await readFile(pkg,'utf8'));
  await writeFile(pkg,JSON.stringify({...m,version:'25.0.0'}));
  await assert.rejects(checkNativeBrowserEnvironment(f.packages,f.elf),/locked package mismatch/);
  await rm(join(f.packages,'node_modules','puppeteer-core'),{recursive:true});
  await assert.rejects(checkNativeBrowserEnvironment(f.packages,f.elf),/missing local locked package/);
});

test('unsupported actual import shape or import error refused',async t=>{
  const f=await fixture(t);
  const p=join(f.packages,'node_modules','puppeteer-core','index.mjs');
  await writeFile(p,'export default {}');
  await assert.rejects(checkNativeBrowserEnvironment(f.packages,f.elf),/unsupported browser module exports/);
});

test('failed import and unsupported changed lock fail clearly',async t=>{
  const f=await fixture(t);
  const lockPath=join(f.packages,'package-lock.json');
  const lock=JSON.parse(await readFile(lockPath,'utf8'));
  lock.packages['node_modules/puppeteer-core'].engines.node='>=18';
  await writeFile(lockPath,JSON.stringify(lock));
  await assert.rejects(checkNativeBrowserEnvironment(f.packages,f.elf),/lock requirements changed/);
  await copyFile(join(source,'package-lock.json'),lockPath);
  await writeFile(join(f.packages,'node_modules','puppeteer-core','index.mjs'),"import 'not-a-real-fixture-package'; export default {}");
  await assert.rejects(checkNativeBrowserEnvironment(f.packages,f.elf),/locked browser module import failed/);
});

test('parent module fallback cannot stand in for expected local install',async t=>{
  const f=await fixture(t);
  const parent=join(f.root,'node_modules');
  await mkdir(parent);
  const {rename}=await import('node:fs/promises');
  await rename(join(f.packages,'node_modules','puppeteer-core'),join(parent,'puppeteer-core'));
  await assert.rejects(checkNativeBrowserEnvironment(f.packages,f.elf),/missing local locked package/);
});

test('actual ELF machine mismatch/refusal without executing bytes',async t=>{
  const f=await fixture(t);
  const header=await readFile(f.elf);
  const other=machine()==='x86_64'?183:62;
  header.writeUInt16LE(other,18);
  await writeFile(f.elf,header);
  await chmod(f.elf,0o700);
  await assert.rejects(inspectChromium(f.elf),/ELF machine or class mismatch/);
  await writeFile(f.elf,'not an executable header');
  await assert.rejects(inspectChromium(f.elf),/unsupported Chromium executable/);
});

test('real shell preflight-only requires no native lab, engine or Cargo; wrapper stays unexecuted',async t=>{
  const f=await fixture(t);
  const result=spawnSync('sh',[join(f.scripts,'verify-native-bridge.sh'),'--preflight-only'],{
    env:{...process.env,ARCUM_FILE_BROWSER_CHROMIUM:f.wrapper,ARCUM_MAP_LAB:'',ARCUM_SSDB_BIN:''},
    encoding:'utf8',timeout:10000,
  });
  assert.equal(result.status,0,result.stderr);
  assert.match(result.stdout,/native tests not run/);
  await assert.rejects(readFile(f.marker));
});

test('symlinked CLI entry still runs the actual preflight',async t=>{
  const f=await fixture(t);
  const {symlink}=await import('node:fs/promises');
  const entry=join(f.root,'preflight-link.mjs');
  await symlink(join(f.packages,'native-browser-preflight.mjs'),entry);
  const result=spawnSync(process.execPath,[entry,f.packages,f.wrapper],{encoding:'utf8',timeout:10000});
  assert.equal(result.status,0,result.stderr);
  assert.equal(JSON.parse(result.stdout).chromium.architecture,'unverified-wrapper');
  await assert.rejects(readFile(f.marker));
});

test('normal shell lane accepts supported wrapper as unverified and proceeds to inert Cargo',async t=>{
  const f=await fixture(t);
  const bin=join(f.root,'bin'); await mkdir(bin);
  const cargoMarker=join(f.root,'cargo-called');
  const lab=join(f.root,'lab'); await mkdir(lab);
  await writeFile(join(bin,'cargo'),'#!/bin/sh\ntouch "'+cargoMarker+'"\nexit 97\n');
  await chmod(join(bin,'cargo'),0o700);
  const result=spawnSync('sh',[join(f.scripts,'verify-native-bridge.sh')],{
    env:{...process.env,PATH:bin+':'+process.env.PATH,ARCUM_FILE_BROWSER_CHROMIUM:f.wrapper,ARCUM_MAP_LAB:lab,ARCUM_SSDB_BIN:f.elf},
    encoding:'utf8',timeout:10000,
  });
  assert.equal(result.status,97,result.stderr);
  assert.match(result.stdout,/unverified-wrapper/);
  await readFile(cargoMarker);
  await assert.rejects(readFile(f.marker));
});

test('normal shell lane refuses failed preflight before Cargo or native scratch',async t=>{
  const f=await fixture(t);
  const bin=join(f.root,'bin'); await mkdir(bin);
  const cargoMarker=join(f.root,'cargo-called');
  const lab=join(f.root,'lab'); await mkdir(lab);
  await writeFile(join(bin,'node'),'#!/bin/sh\nprintf "fixture unsupported Node 18\\n" >&2\nexit 2\n');
  await writeFile(join(bin,'cargo'),'#!/bin/sh\ntouch "'+cargoMarker+'"\nexit 97\n');
  for(const n of ['node','cargo']) await chmod(join(bin,n),0o700);
  const bad=spawnSync('sh',[join(f.scripts,'verify-native-bridge.sh')],{
    env:{...process.env,PATH:bin+':'+process.env.PATH,ARCUM_FILE_BROWSER_CHROMIUM:f.wrapper,ARCUM_MAP_LAB:lab,ARCUM_SSDB_BIN:f.elf},
    encoding:'utf8',timeout:10000,
  });
  assert.equal(bad.status,2,bad.stderr);
  await assert.rejects(readFile(cargoMarker));
  await assert.rejects(readFile(f.marker));
});
