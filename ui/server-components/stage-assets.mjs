// Reproducible browser-only asset staging from the locked npm packages.
// No CDN, runtime dependency installation, or executable asset fetched by a browser.
import {mkdir, readFile, writeFile, copyFile, readdir} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
const base=dirname(fileURLToPath(import.meta.url));
const target=process.argv[2];
if(!target)throw Error('Usage: node stage-assets.mjs NEW_OUTPUT_DIRECTORY');
const out=resolve(target);
await mkdir(out,{recursive:false,mode:0o755});
const packages=JSON.parse(await readFile(join(base,'package.json'),'utf8')).dependencies;
const lock=JSON.parse(await readFile(join(base,'package-lock.json'),'utf8')).packages;
const expected={'@xterm/xterm':'6.0.0','@xterm/addon-fit':'0.11.0'};
for(const [name,version] of Object.entries(expected)){
 const installed=JSON.parse(await readFile(join(base,'node_modules',name,'package.json'),'utf8'));
 if(installed.version!==version||packages[name]!==version||lock['node_modules/'+name].version!==version||!lock['node_modules/'+name].integrity.startsWith('sha512-'))throw Error('Dependency mismatch: '+name);
}
for(const [src,dest] of [
 ['@xterm/xterm/lib/xterm.mjs','xterm.mjs'],
 ['@xterm/xterm/css/xterm.css','xterm.css'],
 ['@xterm/addon-fit/lib/addon-fit.mjs','addon-fit.mjs'],
 ['@xterm/xterm/LICENSE','xterm.LICENSE'],
 ['@xterm/addon-fit/LICENSE','addon-fit.LICENSE']
])await copyFile(join(base,'node_modules',src),join(out,dest));
// Scope the page nonce to the three stylesheet constructors in pinned xterm.
// Fail on upstream changes instead of patching arbitrary DOM creation.
const xtermFile=join(out,'xterm.mjs');
const xterm=await readFile(xtermFile,'utf8');
const styleSites=/(?:n\.mainDocument|this\._document)\.createElement\("style"\)/g;
if(xterm.match(styleSites)?.length!==3)throw Error('Unexpected xterm style constructors');
const scoped=xterm.replace(styleSites,site=>
  `Object.assign(${site},{nonce:document.querySelector('link[href="/v4/console-assets/xterm.css"]')?.nonce||''})`);
await writeFile(xtermFile,scoped);
const source=await readFile(join(base,'terminal.mjs'),'utf8');
const browser=source.replace("from '@xterm/xterm'","from './xterm.mjs'").replace("from '@xterm/addon-fit'","from './addon-fit.mjs'").replace("import '@xterm/xterm/css/xterm.css';","");
if(browser===source||browser.includes("from '@xterm/")||browser.includes("import '@xterm/"))throw Error('Unexpected terminal import');
await writeFile(join(out,'terminal.mjs'),browser);
await copyFile(join(base,'terminal-wire.mjs'),join(out,'terminal-wire.mjs'));
await copyFile(join(base,'../../crates/arcum-control/src/native_bridge_assets/console/terminal-client.mjs'),join(out,'terminal-client.mjs'));
const assets={};
for(const name of (await readdir(out)).sort()){
 const bytes=await readFile(join(out,name));assets[name]={bytes:bytes.length,sha256:createHash('sha256').update(bytes).digest('hex')};
}
await writeFile(join(out,'manifest.json'),JSON.stringify({versions:expected,assets},null,2)+'\n');
console.log('Staged pinned xterm assets in '+out);
