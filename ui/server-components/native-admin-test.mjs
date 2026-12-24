// AI work, NOT RELEASE, not independently reviewed by a human specialist.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';
const source=await readFile(new URL('../../crates/arcum-control/src/native_admin_assets/admin.js',import.meta.url),'utf8');
const ids=['modules','title','status','grant','record','note','refresh'];
let document;
class Element{
 constructor(tag){this.tag=tag;this.children=[];this.attrs={};this.handlers={};this.disabled=false;this.textContent='';this._value='';}
 addEventListener(type,fn){this.handlers[type]=fn;}
 setAttribute(k,v){this.attrs[k]=v;}
 append(...children){for(const e of children)e.parent=this;this.children.push(...children);}
 remove(){if(this.parent)this.parent.children=this.parent.children.filter(e=>e!==this);}
 replaceChildren(...children){if(this.children.includes(document.activeElement))document.activeElement=null;this.children=children;this._value='';}
 focus(){document.activeElement=this;}
 click(){if(!this.disabled)this.handlers.click?.();}
 get value(){return this._value||this.children[0]?.value||'';}
 set value(v){this._value=v;}
}
const nodes=Object.fromEntries(ids.map(id=>[id,new Element(id)]));
document={activeElement:null,getElementById:id=>nodes[id],createElement:tag=>new Element(tag)};
let now=1700000000000,next=0;
const timers=new Map(),requests=[];
const ctx=vm.createContext({document,Date:{now:()=>now},setTimeout(fn,ms){const id=++next;timers.set(id,{fn,ms});return id;},clearTimeout(id){timers.delete(id);},fetch:async (path,options)=>new Promise(resolve=>requests.push({path,options,resolve}))});
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const grant=(i,module,expires=1700000100)=>({id:String(i),module,subject:'synthetic-ship-'+i,object:'synthetic-object-'+i,expires});
const ship=grant(1,'ship_manager'),audit=grant(2,'audit');
const response=(body,status=200)=>({ok:status===200,status,json:async()=>body});
function reply(path,body,status=200){const r=requests.shift();assert.equal(r.path,path);assert.equal(r.options.credentials,'same-origin');assert.equal(r.options.cache,'no-store');r.resolve(response(body,status));}
const record=(g,value,expires=g.expires)=>({grant:g.id,module:g.module,subject:g.subject,object:g.object,expires,record:{marker:value}});
vm.runInContext(source,ctx);await tick();
reply('/v4/admin/modules',[ship,audit]);await tick();
reply('/v4/admin/record?grant=1',record(ship,'ship'));await tick();
const auditButton=nodes.modules.children.find(b=>b.textContent.startsWith('Audit'));
auditButton.focus();auditButton.click();await tick();
assert.equal(document.activeElement,auditButton,'keyboard focus must survive module selection');
assert.equal(nodes.modules.children.find(b=>b.textContent.startsWith('Audit')),auditButton);
assert.equal(auditButton.attrs['aria-pressed'],'true');
assert.equal(nodes.record.children.length,0);
reply('/v4/admin/record?grant=2',record(audit,'late',1700000000));await tick();
assert.equal(nodes.record.children.length,0,'an already-expired response must never render');
assert.ok(/expired/i.test(nodes.status.textContent));
// Select a different authorized module while a reply is pending. The old
// response, a wrong-object reply and a denied native read must not render.
nodes.modules.children.find(b=>b.textContent.startsWith('Ship Manager')).click();await tick();
nodes.modules.children.find(b=>b.textContent.startsWith('Audit')).click();await tick();
reply('/v4/admin/record?grant=1',record(ship,'stale'));await tick();
assert.equal(nodes.record.children.length,0);
reply('/v4/admin/record?grant=2',{...record(audit,'wrong'),object:ship.object});await tick();
assert.equal(nodes.record.children.length,0);
nodes.modules.children.find(b=>b.textContent.startsWith('Ship Manager')).click();await tick();
reply('/v4/admin/record?grant=1',{},403);await tick();
assert.equal(nodes.record.children.length,0);
nodes.refresh.click();await tick();
reply('/v4/admin/modules',[audit,grant(3,'billing',1700000000)]);await tick();
assert.equal(nodes.modules.children.find(b=>b.textContent.startsWith('Ship Manager')).disabled,true);
assert.equal(nodes.modules.children.find(b=>b.textContent.startsWith('Billing')).disabled,true);
reply('/v4/admin/record?grant=2',record(audit,'current'));await tick();
assert.deepEqual(nodes.record.children.map(e=>e.textContent),['marker','current']);
nodes.refresh.click();await tick();
reply('/v4/admin/modules',{},401);await tick();
assert.equal(nodes.record.children.length,0);
assert.ok(nodes.modules.children.every(b=>b.disabled));
assert.equal(nodes.grant.disabled,true);
assert.equal(requests.length,0);
console.log('Administration: keyboard focus, exact scope, expired and stale reply refusal, denial and refresh recovery passed.');

// A selected grant expiring while its scoped read is pending must disable
// its navigation and selector without another network read. An unexpired
// module remains available; late responses cannot resurrect the old record.
nodes.refresh.click();await tick();
const short=grant(4,'ship_manager',1700000001);
reply('/v4/admin/modules',[short,audit]);await tick();
const shortButton=nodes.modules.children.find(b=>b.textContent.startsWith('Ship Manager'));
shortButton.focus();
now=1700000001000;
for(const [id,t] of [...timers])if(t.ms<=1000){timers.delete(id);t.fn();}
assert.equal(shortButton.disabled,true,'expired module cannot remain enabled');
assert.equal(document.activeElement,nodes.refresh);
assert.equal(nodes.grant.disabled,true);
assert.equal(nodes.record.children.length,0);
assert.equal(auditButton.disabled,false);
reply('/v4/admin/record?grant=4',record(short,'late'));await tick();
assert.equal(nodes.record.children.length,0);
assert.equal(requests.length,0,'expiry must never initiate an extra native read');
console.log('Administration: automatic exact grant expiration passed.');

// An expired sibling does not clear or reload the still-current selected record.
nodes.refresh.click();await tick();
const later=grant(5,'audit',1700000010),sibling=grant(6,'audit',1700000002);
reply('/v4/admin/modules',[later,sibling]);await tick();
reply('/v4/admin/record?grant=5',record(later,'retained'));await tick();
assert.equal(nodes.grant.children.length,2);
now=1700000002000;
for(const [id,t] of [...timers])if(t.ms<=1000){timers.delete(id);t.fn();}
assert.equal(nodes.grant.children.length,1);
assert.equal(nodes.grant.value,later.id);
assert.equal(nodes.grant.disabled,false);
assert.deepEqual(nodes.record.children.map(e=>e.textContent),['marker','retained']);
assert.equal(requests.length,0);
console.log('Administration: expired sibling removed without losing current exact record.');
