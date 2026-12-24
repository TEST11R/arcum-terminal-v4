/** Prerequisite check for the native browser lane only. Never launch Chromium. */
import {access, open, readFile, realpath, stat} from 'node:fs/promises';
import {constants} from 'node:fs';
import {createRequire} from 'node:module';
import {machine} from 'node:os';
import {isAbsolute, join, relative} from 'node:path';
import {pathToFileURL} from 'node:url';

const qualifiedEngines = {
  'puppeteer-core': '>=22.12.0',
  '@sparticuz/chromium': '^22.17.0 || ^24.0.0 || >=26.0.0',
};

export function supportsNativeBrowserNode(version) {
  // Semver intersection of these two exact locked package engine ranges.
  // Prereleases are not in either range.
  const m = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.exec(version);
  if (!m) return false;
  const [major, minor, patch] = m.slice(1).map(Number);
  return [major, minor, patch].every(Number.isSafeInteger) &&
    ((major === 22 && minor >= 17) || major === 24 || major >= 26);
}

function contained(root, child) {
  const path=relative(root,child);
  return path!=='' && path!=='..' && !path.startsWith('../') && !isAbsolute(path);
}
async function json(path) {
  return JSON.parse(await readFile(path,'utf8'));
}

export async function inspectChromium(path) {
  if (process.platform !== 'linux') throw Error('native browser preflight requires Linux');
  const target=await realpath(path);
  await access(target,constants.X_OK);
  const handle=await open(target,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {
    const info=await handle.stat();
    if(!info.isFile()) throw Error('Chromium must resolve to a regular executable');
    const header=Buffer.alloc(64);
    const {bytesRead}=await handle.read(header,0,header.length,0);
    if(bytesRead>=2 && header.subarray(0,2).toString('ascii')==='#!')
      return {kind:'wrapper',architecture:'unverified-wrapper',version:'not-probed'};
    if(bytesRead<20 || !header.subarray(0,4).equals(Buffer.from([0x7f,0x45,0x4c,0x46])) ||
      ![1,2].includes(header[4]) || ![1,2].includes(header[5]))
      throw Error('unsupported Chromium executable header');
    const elfMachine=header[5]===1?header.readUInt16LE(18):header.readUInt16BE(18);
    const elfClass=header[4]===1?32:64;
    // Compare the actual kernel machine, not just Node's process bitness.
    // Unknown architectures stay explicitly unverified; do not infer launch.
    const expected={
      x86_64:[62,64,1], amd64:[62,64,1], aarch64:[183,64,1], arm64:[183,64,1],
      i686:[3,32,1], i386:[3,32,1], armv7l:[40,32,1],
      ppc64le:[21,64,1], s390x:[22,64,2], riscv64:[243,64,1],
    }[machine()];
    if(expected && (elfMachine!==expected[0] || elfClass!==expected[1] || header[5]!==expected[2]))
      throw Error('Chromium ELF machine or class mismatch with native host');
    return {kind:'elf',architecture:expected?'matched':'unverified-host',elf_machine:elfMachine,
      elf_class:elfClass,version:'not-probed'};
  } finally {
    await handle.close();
  }
}

export async function checkNativeBrowserEnvironment(packages, chromium) {
  const node=process.versions.node;
  if(!supportsNativeBrowserNode(node))
    throw Error('unsupported Node '+node+'; native browser lane requires ^22.17.0 || ^24.0.0 || >=26.0.0');
  const root=await realpath(packages);
  const manifest=await json(join(root,'package.json'));
  const lock=await json(join(root,'package-lock.json'));
  const require=createRequire(join(root,'package.json'));
  const resolved=[];
  for(const [name,engine] of Object.entries(qualifiedEngines)) {
    const entry=lock.packages?.['node_modules/'+name];
    const version=manifest.devDependencies?.[name];
    if(typeof version!=='string' || entry?.version!==version ||
      lock.packages?.['']?.devDependencies?.[name]!==version || entry.engines?.node!==engine)
      throw Error('native browser lock requirements changed; verify the supported Node range and module pins');
    let moduleRoot, entryPath, installed;
    try {
      const modules=await realpath(join(root,'node_modules'));
      moduleRoot=await realpath(join(modules,name));
      installed=await json(join(moduleRoot,'package.json'));
      entryPath=await realpath(require.resolve(name));
      if(!contained(modules,moduleRoot) || !contained(moduleRoot,entryPath))
        throw Error('not the expected local module');
    } catch {
      throw Error('missing local locked package: '+name);
    }
    if(installed.name!==name || installed.version!==version || installed.engines?.node!==engine)
      throw Error('locked package mismatch: '+name);
    resolved.push({name,version,entryPath});
  }
  const chromiumInfo=await inspectChromium(chromium);
  const modules={};
  for(const entry of resolved) {
    let imported;
    try {
      imported=await import(pathToFileURL(entry.entryPath).href);
    } catch(err) {
      throw Error('locked browser module import failed: '+entry.name+
        (typeof err?.code==='string' && /^[A-Z0-9_]+$/.test(err.code)?' ('+err.code+')':''));
    }
    if((entry.name==='puppeteer-core' && typeof imported.default?.launch!=='function') ||
       (entry.name==='@sparticuz/chromium' && !Array.isArray(imported.default?.args)))
      throw Error('unsupported browser module exports: '+entry.name);
    modules[entry.name]=entry.version;
  }
  return {node,modules,module_source:'resolved expected local node_modules; imports passed',
    chromium:chromiumInfo,browser_launched:false,native_qualified:false};
}

const invoked=process.argv[1] && await realpath(process.argv[1]).catch(()=>null);
if(invoked && import.meta.url===pathToFileURL(invoked).href) {
  try {
    if(process.argv.length!==4) throw Error('usage: native-browser-preflight.mjs PACKAGES CHROMIUM_EXECUTABLE');
    console.log(JSON.stringify(await checkNativeBrowserEnvironment(process.argv[2],process.argv[3])));
  } catch(err) {
    console.error('native browser preflight refused: '+err.message);
    process.exitCode=2;
  }
}
