'use strict';
// The workspace supplies the exact resource, visibility grant and qualified
// tool choices. Nothing in this module grants access or invents directory data.
(function(global){
  const make=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=String(text);if(cls)e.className=cls;return e;};
  function join(parent,name){
    if(typeof name!=='string'||!name||name==='.'||name==='..'||/[\/\\\x00-\x1f\x7f]/.test(name)||new TextEncoder().encode(name).length>255)throw Error('Invalid entry name');
    const value=parent?parent+'/'+name:name;
    if(new TextEncoder().encode(value).length>1024)throw Error('Path too long');
    return value;
  }
  const parent=p=>p.split('/').slice(0,-1).join('/');
  const toolFor=(v,kind)=>v.tools.find(t=>t.operation===kind&&t.availability==='candidate'&&t.grants.length>0);
  function decode(bytes){if(!Array.isArray(bytes)||bytes.some(b=>!Number.isInteger(b)||b<0||b>255))throw Error('Invalid file response');return Uint8Array.from(bytes);}
  const json=bytes=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
  const IDLE_MS=5*60*1000;
  const REQUEST_TIMEOUT_MS=90*1000;
  const MAX_FILE_DOWNLOAD=32768;
  const validIdentity=id=>Array.isArray(id)&&id.length===32&&id.every(b=>Number.isInteger(b)&&b>=0&&b<=255)&&id.some(b=>b!==0);
  const sameIdentity=(a,b)=>validIdentity(a)&&validIdentity(b)&&a.every((value,i)=>value===b[i]);
  const activityEvents=['click','keydown','input'];
  function mount(host,view,visibility,reopen,destinations=[],checkCurrent=()=>true){
    host.replaceChildren();
    let path='',active=true,busy=false,listingReady=false,serial=0,selected=null,selectedBytes=null,selectedText=null;
    const abort=new AbortController(), buttons=[];
    let idleTimer;
    function armIdle(){
      if(!ensureCurrent())return;
      clearTimeout(idleTimer);
      if(active&&!busy)idleTimer=setTimeout(pause,IDLE_MS);
    }
    function dispose(){
      if(!active)return;
      active=false;serial++;clearTimeout(idleTimer);abort.abort();
      selected=null;selectedBytes=null;selectedText=null;
      list.replaceChildren();preview.replaceChildren();
      for(const event of activityEvents)host.removeEventListener(event,armIdle,true);
    }
    // Production Bridge supplies the exact enclosing view check. A timer
    // may be suspended while a fetch/body completes; never render that
    // response or start another request after the view is no longer current.
    function ensureCurrent(){
      if(!active)return false;
      if(checkCurrent())return true;
      panel.abort();dispose();host.replaceChildren();return false;
    }
    function pause(){
      if(!ensureCurrent())return;
      dispose();
      const status=make('p','File Manager paused after inactivity.');
      status.setAttribute('role','status');
      const resume=make('button','Reopen File Manager');resume.type='button';
      resume.addEventListener('click',reopen,{once:true,signal:panel.signal});
      host.replaceChildren(status,resume);
    }
    const panel=new AbortController();
    for(const event of activityEvents)host.addEventListener(event,armIdle,true);
    const title=make('h2','File Manager'),crumb=make('div','/','fm-path'),message=make('p','','fm-status');
    message.setAttribute('role','status');
    const bar=make('div',undefined,'fm-toolbar'),list=make('div',undefined,'fm-list'),preview=make('div',undefined,'fm-preview');
    const button=(label,fn)=>{const b=make('button',label);b.type='button';b.addEventListener('click',e=>{if(ensureCurrent())fn(e);});buttons.push(b);return b;};
    const up=button('↑ Parent',()=>load(parent(path))),reload=button('Refresh',()=>load(path));
    const newDir=button('+ Folder',()=>create('directory')),newFile=button('+ File',()=>create('file'));
    const upload=make('input');upload.type='file';upload.hidden=true;
    const pick=button('Upload',()=>upload.click());upload.addEventListener('change',()=>{const f=upload.files[0];upload.value='';if(!f||!ensureCurrent()||busy||!listingReady)return;if(f.size>2048){message.textContent='This adapter accepts new files up to 2 KiB.';return;}try{const p=join(path,f.name);run(async seq=>{const bytes=new Uint8Array(await f.arrayBuffer());if(!active||seq!==serial)return;await submitCreate(p,bytes);await mutationDone(seq,'File uploaded.');});}catch(e){message.textContent=e.message;}});
    const move=button('Rename / move',()=>moveSelected());
    const edit=button('Edit text',()=>changeSelected(false)),remove=button('Delete file',()=>changeSelected(true));
    const download=button('Download',()=>{if(!selected)return;readFile(selected,true);});
    const copy=button('Copy to resource',()=>openTransfer(selected,'copy'));
    const moveResource=button('Move to resource',()=>openTransfer(selected,'move'));
    const canMove=()=>toolFor(view,'FileRead')&&toolFor(view,'FileStat')&&toolFor(view,'FileRemove');
    copy.hidden=moveResource.hidden=destinations.length===0;
    bar.append(up,reload,newDir,newFile,pick,move,edit,remove,download,copy,moveResource,upload);
    host.append(title,bar,crumb,message,list,preview);
    function update(){
      up.disabled=busy||!path||!toolFor(view,'DirectoryList');reload.disabled=busy||!toolFor(view,'DirectoryList');
      newDir.disabled=busy||!listingReady||!toolFor(view,'DirectoryCreate')||!toolFor(view,'DirectoryList');newFile.disabled=pick.disabled=busy||!listingReady||!toolFor(view,'FileCreate')||!toolFor(view,'DirectoryList');
      move.disabled=busy||!selected||!toolFor(view,'FileMove')||!toolFor(view,'DirectoryList');
      edit.disabled=busy||!selected||selectedText===null||!toolFor(view,'FileReplace')||!toolFor(view,'DirectoryList');
      remove.disabled=busy||!selected||selectedBytes===null||!toolFor(view,'FileRemove')||!toolFor(view,'DirectoryList');
      download.disabled=busy||!selected||!toolFor(view,'FileRead')||!toolFor(view,'FileStat');
      copy.disabled=busy||!listingReady||!selected||!toolFor(view,'FileRead');
      moveResource.disabled=busy||!listingReady||!selected||!canMove();
    }
    function invalidateListing(){
      listingReady=false;selected=null;selectedBytes=null;selectedText=null;
      list.replaceChildren();preview.replaceChildren();update();
    }
    async function fileFetch(url, options){
      if(!ensureCurrent())throw Error('File workspace closed.');
      const deadline=new AbortController();
      const timer=setTimeout(()=>deadline.abort(),REQUEST_TIMEOUT_MS);
      try{
        const signal=AbortSignal.any([abort.signal,deadline.signal]);
        const res=await fetch(url,{credentials:'same-origin',cache:'no-store',redirect:'error',signal,...options});
        if(!ensureCurrent())throw Error('File workspace closed.');
        if(!res.ok)throw Object.assign(Error(res.status===401?'Session expired':res.status===403?'Access denied':res.status===409?'Authority changed; reselect server. Check operation history before retrying a write.':res.status===413?'Transfer is limited to 2 KiB.':'Server operation unavailable or unconfirmed. No automatic retry.'),{status:res.status});
        const data=await res.json();
        if(!ensureCurrent())throw Error('File workspace closed.');
        return data;
      }catch(error){
        if(deadline.signal.aborted)throw Error('Server operation timed out. Check operation history before trying again.');
        throw error;
      }finally{clearTimeout(timer);}
    }
    const post=(url,body)=>fileFetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    async function request(kind,operation,payload=[]){
      if(!active)throw Error('File workspace closed.');
      const t=toolFor(view,kind);if(!t)throw Error('Operation is not currently authorized.');
      const mutating=['DirectoryCreate','FileCreate','FileMove','FileReplace','FileRemove'].includes(kind);
      if(mutating&&!listingReady)throw Error('Refresh directory before modifying files.');
      try{
        const result=await post('/v4/ship/files',{resource:view.resource.id,visibility,tool:t.id,grant:t.grants[0],operation,payload:Array.from(payload)});
        return decode(result.bytes);
      }catch(e){
        if(mutating&&active){invalidateListing();throw Error(e.message+' Refresh directory before modifying files.');}
        // A current source operation denial invalidates cached previews and
        // object choices. Only the user may explicitly refresh the listing.
        if(active&&[401,403,409].includes(e.status))invalidateListing();
        throw e;
      }
    }
    async function run(fn){if(busy||!ensureCurrent())return;busy=true;clearTimeout(idleTimer);update();message.textContent='Working…';const seq=++serial;try{await fn(seq);}catch(e){if(active&&seq===serial)message.textContent=e.message;}finally{if(active){busy=false;update();armIdle();}}}
    function render(data){
      list.replaceChildren();preview.replaceChildren();selected=null;selectedBytes=null;selectedText=null;
      if(!Array.isArray(data.entries))throw Error('Server returned no typed directory entries');
      for(const e of data.entries){if(!e||!['directory','file','symlink','other'].includes(e.kind))throw Error('Invalid directory entry');const p=join(path,e.name);const row=make('button',undefined,'fm-entry');row.type='button';
        row.append(make('span',e.kind==='directory'?'▣':e.kind==='file'?'▤':'↗','fm-icon'),make('span',e.name),make('span',e.kind,'meta'));
        if(e.kind==='file'&&destinations.length&&toolFor(view,'FileRead')){
          row.addEventListener('contextmenu',event=>{event.preventDefault();if(ensureCurrent())openTransfer(p);});
        }
        row.disabled=!['directory','file'].includes(e.kind);row.addEventListener('click',()=>{if(busy||!ensureCurrent())return;if(e.kind==='directory')load(p);else{selected=p;selectedBytes=null;selectedText=null;preview.replaceChildren();for(const r of list.children)r.removeAttribute('aria-current');row.setAttribute('aria-current','true');update();readFile(p,false);}});list.append(row);}
      if(!data.entries.length)list.append(make('p','This directory is empty.','meta'));
      listingReady=true;
      message.textContent=data.truncated?'Directory preview limited to 32 entries.':data.omitted_names?'Some unsupported names were omitted.':data.entries.length+' entries';
    }
    async function load(p){return run(async seq=>{try{const data=json(await request('DirectoryList',{operation:'directory_list',path:p||null,max_entries:32}));if(!active||seq!==serial)return;path=p;crumb.textContent='/'+path;render(data);}catch(e){if(active&&seq===serial)invalidateListing();throw e;}});}
    async function readFile(p,save){return run(async seq=>{
      const read=length=>request('FileRead',{operation:'file_read',path:p,offset:0,length});
      if(save){
        const statFile=async()=>json(await request('FileStat',{operation:'file_stat',path:p}));
        const stat=await statFile();
        if(!active||seq!==serial)return;
        if(!Number.isSafeInteger(stat.size_bytes)||stat.size_bytes<0)throw Error('Invalid file size');
        if(stat.size_bytes>MAX_FILE_DOWNLOAD)throw Error('This adapter downloads files up to 32 KiB.');
        const changed=()=>{invalidateListing();throw Error('File changed or could not be confirmed during download. Refresh directory before trying again.');};
        // FileRead must be freshly admitted even for an empty file. For
        // smaller files one byte beyond the stat size distinguishes EOF
        // from content growth; the pinned worker limits reads to 32 KiB.
        if(stat.size_bytes===MAX_FILE_DOWNLOAD&&!validIdentity(stat.identity))changed();
        const bytes=await read(Math.min(MAX_FILE_DOWNLOAD,stat.size_bytes+1));
        if(!active||seq!==serial)return;
        if(bytes.length!==stat.size_bytes)changed();
        // At the exact cap there is no room for lookahead. Independently
        // recheck the signed stat metadata without claiming atomicity between
        // stat/read/stat operations; never request more than the native cap.
        if(stat.size_bytes===MAX_FILE_DOWNLOAD){
          const after=await statFile();
          if(!active||seq!==serial)return;
          if(after.size_bytes!==stat.size_bytes||!sameIdentity(stat.identity,after.identity))changed();
        }
        const url=URL.createObjectURL(new Blob([bytes],{type:'application/octet-stream'}));const a=make('a');a.href=url;a.download=p.split('/').pop();a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);message.textContent='Download prepared';return;
      }
      // Preview needs one fresh, capability-checked read. Only a complete
      // download needs an exact stat before reading.
      const bytes=await read(32768);
      if(!active||seq!==serial)return;
      preview.replaceChildren(make('h3',p),make('p',bytes.length===32768?'32 KiB preview · larger files are truncated':bytes.length+' preview bytes','meta'));
      selectedBytes=bytes.length<=2048?bytes:null;selectedText=null;
      try{const s=new TextDecoder('utf-8',{fatal:true}).decode(bytes);if(s.includes('\0'))throw Error();if(selectedBytes!==null)selectedText=s;preview.append(make('pre',s));}catch{preview.append(make('p','Binary file. Use Download for supported file sizes.'));}
      message.textContent='File preview';
    });}
    // After an acknowledged mutation, discard all stale selection and entries.
    // A failed listing is not a failed mutation and never triggers a retry.
    async function mutationDone(seq,notice){
      if(!active||seq!==serial)return;
      invalidateListing();
      try{const data=json(await request('DirectoryList',{operation:'directory_list',path:path||null,max_entries:32}));if(active&&seq===serial){render(data);message.textContent=notice;}}
      catch{if(active&&seq===serial){invalidateListing();message.textContent=notice+' Directory refresh failed; refresh manually.';}}
    }
    async function submitCreate(p,bytes){if(bytes.length>2048)throw Error('New files are limited to 2 KiB.');const hash=await digest(bytes);if(!active)return;await request('FileCreate',{operation:'file_create',path:p,length:bytes.length,content_digest:hash},bytes);}
    async function createBytes(p,bytes){return run(async seq=>{await submitCreate(p,bytes);await mutationDone(seq,'File created.');});}
    function openTransfer(sourcePath,initialMode){
      const read=toolFor(view,'FileRead');
      if(!active||busy||!listingReady||!sourcePath||!read||!destinations.length)return;
      const dialog=make('dialog',undefined,'fm-copy-dialog');
      const heading=make('h3',initialMode==='move'?'Move file':initialMode==='copy'?'Copy file':'Transfer file');
      dialog.setAttribute('aria-label',heading.textContent);
      const form=make('form',undefined,'fm-create');
      const actionLabel=make('label','Action');
      const action=make('select');
      for(const [value,label] of [['copy','Copy file'],['move','Move file']]){
        if(value==='move'&&!canMove())continue;
        const option=make('option',label);option.value=value;action.append(option);
      }
      action.value=initialMode??'copy';
      actionLabel.hidden=Boolean(initialMode);
      actionLabel.append(action);
      const targetLabel=make('label','Destination resource');
      const target=make('select');target.required=true;
      const placeholder=make('option','Choose a resource');placeholder.value='';target.append(placeholder);
      for(const resource of destinations){
        const option=make('option',resource.name);option.value=resource.id;target.append(option);
      }
      targetLabel.append(target);
      const pathLabel=make('label','Destination path');
      const destinationPath=make('input');destinationPath.required=true;destinationPath.maxLength=1024;
      destinationPath.value=sourcePath;pathLabel.append(destinationPath);
      const submit=make('button',action.value==='move'?'Move file':'Copy file');submit.type='submit';
      const impact=make('p','');
      const updateAction=()=>{const moving=action.value==='move';submit.textContent=moving?'Move file':'Copy file';impact.textContent=moving?'The source file will be removed after the destination copy is confirmed.':'';};
      action.addEventListener('change',updateAction);updateAction();
      const cancel=make('button','Cancel');cancel.type='button';
      const copyStatus=make('p','', 'fm-status');copyStatus.setAttribute('role','status');
      cancel.addEventListener('click',()=>dialog.close());
      dialog.addEventListener('close',()=>dialog.remove(),{once:true});
      dialog.addEventListener('cancel',event=>{if(busy)event.preventDefault();});
      form.append(make('p',sourcePath+' · up to 2 KiB'),actionLabel,targetLabel,pathLabel,impact,submit,cancel,copyStatus);
      dialog.append(heading,form);preview.append(dialog);
      form.addEventListener('submit',event=>{
        event.preventDefault();
        if(busy||!active||!listingReady||!preview.contains(dialog))return;
        let destination;
        try{destination=destinationPath.value.split('/').reduce(join,'');}
        catch(error){copyStatus.textContent=error.message;return;}
        const resource=destinations.find(item=>item.id===target.value);
        if(!resource)return;
        const moving=action.value==='move';
        const stat=moving&&toolFor(view,'FileStat'),removeTool=moving&&toolFor(view,'FileRemove');
        if(moving&&(!stat||!removeTool))return;
        run(async seq=>{
          submit.disabled=cancel.disabled=action.disabled=target.disabled=destinationPath.disabled=true;
          copyStatus.textContent='Checking destination access…';
          let posted=false;
          try{
            const destinationView=await fileFetch('/v4/ship/workspace?'+new URLSearchParams({grant:visibility,resource:resource.id}));
            if(!active||seq!==serial)return;
            const write=destinationView.resource?.id===resource.id&&destinationView.file_manager&&toolFor(destinationView,'FileCreate');
            if(!write)throw Error('File creation is unavailable on the selected resource.');
            copyStatus.textContent=moving?'Moving…':'Copying…';
            const request={
              source:{resource:view.resource.id,visibility,tool:read.id,grant:read.grants[0],path:sourcePath},
              destination:{resource:resource.id,visibility,tool:write.id,grant:write.grants[0],path:destination},
            };
            if(moving){
              request.stat={tool:stat.id,grant:stat.grants[0]};
              request.remove={tool:removeTool.id,grant:removeTool.grants[0]};
            }
            posted=true;
            const result=await post(moving?'/v4/ship/files/move':'/v4/ship/files/copy',request);
            if(!active||seq!==serial)return;
            if(!Number.isInteger(result?.copied_bytes)||result.copied_bytes<0||result.copied_bytes>2048||
              (moving&&!['confirmed','unconfirmed'].includes(result.source_removal)))throw Error('Transfer outcome could not be confirmed.');
            const size=result.copied_bytes+(result.copied_bytes===1?' byte':' bytes');
            dialog.close();
            if(moving){
              const notice=result.source_removal==='confirmed'
                ?'Moved '+size+' to '+resource.name+'.'
                :'Copied '+size+' to '+resource.name+'. Source removal is unconfirmed. Check both resources before trying again.';
              await mutationDone(seq,notice);
            }else{
              message.textContent='Copied '+size+' to '+resource.name+'.';
            }
          }catch(error){if(active&&seq===serial){
            if(posted){
              // A failed response can follow a committed destination write or
              // source removal. Discard stale entries and require a fresh list
              // and selection rather than letting this dialog replay the POST.
              dialog.close();invalidateListing();
              message.textContent=error.message+' Check both resources and operation history; refresh before a new transfer.';
            }else{
              copyStatus.textContent=error.message;message.textContent='Destination access was not confirmed; no transfer submitted.';
            }
          }}
          finally{submit.disabled=cancel.disabled=action.disabled=target.disabled=destinationPath.disabled=false;}
        });
      });
      dialog.showModal();
    }
    async function digest(bytes){
      const prefix=new TextEncoder().encode('arcum-v4/operation/v1\0');
      const canonical=new Uint8Array(prefix.length+bytes.length);canonical.set(prefix);canonical.set(bytes,prefix.length);
      return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',canonical)));
    }
    function changeSelected(deleting){
      if(busy||!selected||selectedBytes===null||(!deleting&&selectedText===null))return;
      const p=selected,original=selectedBytes.slice(),form=make('form',undefined,'fm-create');
      const input=make('textarea'),submit=make('button',deleting?'Confirm delete':'Save changes'),cancel=make('button','Cancel');
      input.value=selectedText??'';input.setAttribute('aria-label','Edit file content');submit.type='submit';cancel.type='button';
      preview.replaceChildren();
      form.append(make('p',deleting?'Permanently delete '+p+'? Only this exact file will be removed.':'Edit '+p+' · 2 KiB limit. Changes to the original will cause this request to be refused.'));
      if(!deleting)form.append(input);form.append(submit,cancel);preview.append(form);
      cancel.addEventListener('click',()=>{preview.replaceChildren();readFile(p,false);});
      form.addEventListener('submit',e=>{e.preventDefault();if(!active||!listingReady||!preview.contains(form))return;run(async seq=>{
        const expected_digest=await digest(original);
        if(deleting){await request('FileRemove',{operation:'file_remove',path:p,expected_digest});}
        else{
          const bytes=new TextEncoder().encode(input.value);
          if(bytes.length>2048)throw Error('Edited files are limited to 2 KiB.');
          await request('FileReplace',{operation:'file_replace',path:p,expected_digest,length:bytes.length,content_digest:await digest(bytes)},bytes);
        }
        await mutationDone(seq,deleting?'File deleted.':'File saved.');
      });});
      if(deleting)cancel.focus();else input.focus();
    }
    function moveSelected(){
      if(busy||!selected)return;
      const from=selected;preview.replaceChildren();
      const form=make('form',undefined,'fm-create'),dest=make('input'),submit=make('button','Move file'),cancel=make('button','Cancel');
      dest.value=from;dest.required=true;dest.maxLength=1024;dest.setAttribute('aria-label','Destination path relative to file root');submit.type='submit';cancel.type='button';cancel.addEventListener('click',()=>preview.replaceChildren());
      form.append(make('p','Destination path relative to the file root. Existing files will not be replaced.'),dest,submit,cancel);preview.append(form);dest.focus();
      form.addEventListener('submit',e=>{e.preventDefault();if(!active||!listingReady||!preview.contains(form))return;try{
        const to=dest.value.split('/').reduce((p,n)=>join(p,n),'');if(to===from)throw Error('Choose a different destination.');
        run(async seq=>{await request('FileMove',{operation:'file_move',from,to});await mutationDone(seq,'File moved.');});
      }catch(err){message.textContent=err.message;}});
    }
    function create(kind){
      if(busy||!listingReady)return;preview.replaceChildren();const form=make('form',undefined,'fm-create'),name=make('input'),text=make('textarea'),submit=make('button','Create'),cancel=button('Cancel',()=>preview.replaceChildren());name.required=true;name.maxLength=255;name.placeholder=kind==='directory'?'Folder name':'File name';name.setAttribute('aria-label',name.placeholder);text.placeholder='Initial file content';text.setAttribute('aria-label','Initial file content');submit.type='submit';form.append(name);if(kind==='file')form.append(text);form.append(submit,cancel);preview.append(form);name.focus();
      form.addEventListener('submit',async e=>{e.preventDefault();if(!active||!listingReady||!preview.contains(form))return;try{const p=join(path,name.value);if(kind==='file')await createBytes(p,new TextEncoder().encode(text.value));else await run(async seq=>{await request('DirectoryCreate',{operation:'directory_create',path:p});await mutationDone(seq,'Directory created.');});}catch(err){message.textContent=err.message;}});
    }
    update();armIdle();if(toolFor(view,'DirectoryList'))load('');else message.textContent='Directory browsing is not authorized.';
    return ()=>{panel.abort();dispose();host.replaceChildren();};
  }
  global.ArcumFiles={mount,join,parent,toolFor,decode};
})(globalThis);
