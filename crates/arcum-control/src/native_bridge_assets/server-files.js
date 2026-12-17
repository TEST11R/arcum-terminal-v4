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
  const MAX_SMALL_COPY_BYTES=2048;
  function confirmedCopy(result,upload=null){
    return Number.isSafeInteger(result?.copied_bytes)&&result.copied_bytes>=0&&
      (upload===null?result.copied_bytes<=MAX_SMALL_COPY_BYTES:result.upload===upload)&&
      !Object.hasOwn(result,'source_removal')&&!Object.hasOwn(result,'removal_job');
  }
function folderMoveActions(record, validPath) {
  const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
  const identity=v=>Array.isArray(v)&&v.length===32&&v.some(n=>n!==0)&&v.every(n=>Number.isInteger(n)&&n>=0&&n<=255);
  if(!record||record.version!==1||!uuid.test(record.target)||!validPath(record.source)||!validPath(record.destination)||
    !Array.isArray(record.plan)||record.plan.length<1||record.plan.length>4096||typeof record.pending!=='boolean')throw Error('Invalid folder move recovery record.');
  const directories=new Set(),names=new Set(),ids=new Set(),actions=[];
  for(const [index,e] of record.plan.entries()){
    if(!e||!validPath(e.from)||!validPath(e.to)||!['directory','file'].includes(e.kind)||
      (index===0?(e.kind!=='directory'||e.from!==record.source):(!e.from.startsWith(record.source+'/')||!directories.has(e.from.split('/').slice(0,-1).join('/'))))||
      e.to!==record.destination+e.from.slice(record.source.length)||names.has(e.from))throw Error('Invalid folder move plan.');
    names.add(e.from);
    if(e.kind==='directory'){directories.add(e.from);actions.push({...e,kind:'mkdir'});}
    else{
      if(!uuid.test(e.upload)||ids.has(e.upload)||!identity(e.identity))throw Error('Invalid folder move file custody.');
      ids.add(e.upload);actions.push(e);
    }
  }
  for(const e of [...record.plan].reverse())if(e.kind==='directory')actions.push({...e,kind:'rmdir'});
  if(!Number.isSafeInteger(record.cursor)||record.cursor<0||record.cursor>actions.length||
    (record.pending&&record.cursor===actions.length))throw Error('Invalid folder move progress.');
  return actions;
}
async function executeFolderMove(record, actions, save, perform, keepGoing, progress) {
  while(record.cursor<actions.length){
    if(!keepGoing())return false;
    const step=actions[record.cursor],resume=record.pending;
    // Only an existing file stage can resume. Never replay an uncertain
    // directory creation or deletion.
    if(resume&&step.kind!=='file')throw Error('Directory operation outcome is uncertain. Inspect both resources before discarding this recovery record.');
    if(!resume){const pending={...record,pending:true};save(pending);record=pending;}
    await perform(step,resume);
    const confirmed={...record,cursor:record.cursor+1,pending:false};
    save(confirmed);record=confirmed;
    progress(record.cursor,actions.length);
  }
  return true;
}
  const FILE_READ_BYTES=32768;
  const IDLE_MS=5*60*1000;
  const REQUEST_TIMEOUT_MS=90*1000;
  const activityEvents=['click','keydown','input'];
  function mount(host,view,visibility,reopen,destinations=[]){
    host.replaceChildren();
    let emptyFolderIdentity=null;
    let path='',active=true,busy=false,listingReady=false,serial=0,selected=null,selectedBytes=null,selectedText=null;
    const abort=new AbortController(), buttons=[];
    let idleTimer,downloadAbort=null;
    const uploadTool=toolFor(view,'FileUpload');
    const recoveryKey=uploadTool&&'arcum-upload-v1:'+JSON.stringify(
      [view.resource.id,visibility,uploadTool.id,uploadTool.grants[0]]
    );
    function recoverUpload(){
      if(!recoveryKey)return null;
      try{
        const record=JSON.parse(sessionStorage.getItem(recoveryKey));
        if(!record||!(/^[a-f0-9-]{36}$/.test(record.id))||typeof record.path!=='string'
          ||!Number.isSafeInteger(record.size)||record.size<0||record.size>128*1024**3
          ||typeof record.publishing!=='boolean'||decode(record.digest).length!==32)return null;
        return {...record,file:null,persistent:true};
      }catch{return null;}
    }
    let stagedUpload=recoverUpload();
    const moveRecoveryKey='arcum-folder-move-v1:'+JSON.stringify([view.resource.id,visibility]);
    const validMovePath=p=>{try{return typeof p==='string'&&!!p&&p.split('/').reduce(join,'')===p;}catch{return false;}};
    let moveRecovery=null,moveRecoveryInvalid=false;
    try{
      const raw=sessionStorage.getItem(moveRecoveryKey);
      if(raw!==null){
        const record=JSON.parse(raw);folderMoveActions(record,validMovePath);
        if(record.target===view.resource.id)throw Error('Same-resource move refused.');
        moveRecovery=record;
      }
    }catch{moveRecoveryInvalid=true;}
    function saveMove(record){sessionStorage.setItem(moveRecoveryKey,JSON.stringify(record));moveRecovery=record;}
    function clearMove(){sessionStorage.removeItem(moveRecoveryKey);moveRecovery=null;moveRecoveryInvalid=false;}
    function saveUpload(state){
      try{
        sessionStorage.setItem(recoveryKey,JSON.stringify({
          id:state.id,path:state.path,size:state.size,digest:state.digest,publishing:state.publishing
        }));
        return true;
      }catch{return false;}
    }
    function clearUpload(){
      try{if(recoveryKey)sessionStorage.removeItem(recoveryKey);}catch{}
      stagedUpload=null;
    }
    function armIdle(){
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
    function pause(){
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
    const button=(label,fn)=>{const b=make('button',label);b.type='button';b.addEventListener('click',fn);buttons.push(b);return b;};
    const up=button('↑ Parent',()=>load(parent(path))),reload=button('Refresh',()=>load(path));
    const newDir=button('+ Folder',()=>create('directory')),newFile=button('+ File',()=>create('file'));
    const deleteFolder=button('Delete empty folder',()=>confirmEmptyFolder());
    const upload=make('input');upload.type='file';upload.hidden=true;
    const pick=button('Upload',()=>upload.click());
    const pauseUpload=button('Pause upload',()=>{if(stagedUpload){stagedUpload.paused=true;update();}});
    const resumeUpload=button('Resume upload',()=>{if(stagedUpload?.publishing)reconcilePublication();else if(stagedUpload?.file)sendUpload();else upload.click();});
    const cancelUpload=button('Discard upload',()=>discardUpload());
    upload.addEventListener('change',()=>{
      const f=upload.files[0];upload.value='';
      if(!f||!active||busy||!listingReady)return;
      if(stagedUpload){
        if(stagedUpload.publishing)return;
        if(f.name!==stagedUpload.path.split('/').pop()||f.size!==stagedUpload.size){
          message.textContent='Select the original file to resume this upload.';
          return;
        }
        stagedUpload.file=f;stagedUpload.verified=false;
        sendUpload();
        return;
      }
      try{
        const p=join(path,f.name);
        if(toolFor(view,'FileUpload')){
          if(f.size>128*1024**3)throw Error('Uploads are limited to 128 GiB.');
          stagedUpload={file:f,path:p,id:crypto.randomUUID(),size:f.size,paused:false,publishing:false};
          sendUpload();
        }else{
          if(f.size>2048)throw Error('This adapter accepts new files up to 2 KiB.');
          run(async seq=>{const bytes=new Uint8Array(await f.arrayBuffer());if(!active||seq!==serial)return;await submitCreate(p,bytes);await mutationDone(seq,'File uploaded.');});
        }
      }catch(e){message.textContent=e.message;}
    });
    const move=button('Rename / move',()=>moveSelected());
    let pageCursors=[null],pageIndex=0,nextCursor=null,query='';
    const search=make('form'),searchInput=make('input'),searchButton=make('button','Search');
    searchInput.type='search';searchInput.placeholder='Find a name in this folder';
    searchInput.setAttribute('aria-label','Filename search');
    searchInput.maxLength=255;
    search.append(searchInput,searchButton);
    search.addEventListener('submit',event=>{
      event.preventDefault();
      const filter=searchInput.value;
      if(new TextEncoder().encode(filter).length>255||/\p{Cc}/u.test(filter)){
        message.textContent='Enter a search of up to 255 UTF-8 bytes without control characters.';
        return;
      }
      load(path,0,filter);
    });
    const previous=button('Previous page',()=>load(path,pageIndex-1));
    const next=button('Next page',()=>load(path,pageIndex+1));
    const permissions=button('Permissions',()=>showPermissions(selected));
    const edit=button('Edit text',()=>changeSelected(false)),remove=button('Delete file',()=>changeSelected(true));
    const download=button('Download',()=>{if(!selected)return;downloadFile(selected);});
    const cancelDownload=button('Cancel download',()=>{downloadAbort?.abort();cancelDownload.disabled=true;});
    const copyFolder=button('Copy folder',()=>openTransfer(path,'folder'));
    const moveFolder=button('Move folder',()=>openTransfer(path,'folder-move'));
    const resumeFolder=button('Resume folder move',()=>{if(moveRecovery)openTransfer(moveRecovery.source,'folder-resume');});
    const discardFolder=button('Discard folder move record',()=>{
      if(busy||!global.confirm('Discard local recovery information? This does not undo remote changes. Inspect both resources first.'))return;
      try{clearMove();update();message.textContent='Folder move recovery record discarded; remote files unchanged.';}
      catch{message.textContent='Could not clear the local recovery record.';}
    });
    const copy=button('Copy to resource',()=>openTransfer(selected,'copy'));
    const moveResource=button('Move to resource',()=>openTransfer(selected,'move'));
    const canMove=()=>toolFor(view,'FileRead')&&toolFor(view,'FileStat')&&toolFor(view,'FileRemove');
    const canMoveFolder=()=>canMove()&&toolFor(view,'DirectoryList')&&toolFor(view,'DirectoryRemove');
    copyFolder.hidden=copy.hidden=moveResource.hidden=destinations.length===0;
    bar.append(up,reload,previous,next,newDir,deleteFolder,newFile,pick,move,permissions,edit,remove,download,cancelDownload,pauseUpload,resumeUpload,cancelUpload,copyFolder,moveFolder,resumeFolder,discardFolder,copy,moveResource,upload);
    host.append(title,bar,crumb,search,message,list,preview);
    function update(){
      up.disabled=busy||!path||!toolFor(view,'DirectoryList');reload.disabled=busy||!toolFor(view,'DirectoryList');
      searchInput.disabled=searchButton.disabled=busy||!toolFor(view,'DirectoryList');
      previous.disabled=busy||!listingReady||pageIndex===0;
      next.disabled=busy||!listingReady||nextCursor===null;
      deleteFolder.hidden=!toolFor(view,'DirectoryRemove');
      deleteFolder.disabled=busy||!listingReady||!emptyFolderIdentity;
      newDir.disabled=busy||!listingReady||!toolFor(view,'DirectoryCreate')||!toolFor(view,'DirectoryList');newFile.disabled=busy||!listingReady||!toolFor(view,'FileCreate')||!toolFor(view,'DirectoryList');
      pick.disabled=busy||!listingReady||stagedUpload!==null||!(toolFor(view,'FileCreate')||toolFor(view,'FileUpload'));
      pauseUpload.hidden=!stagedUpload?.sending||stagedUpload.publishing;
      pauseUpload.disabled=!stagedUpload||stagedUpload.paused;
      cancelUpload.hidden=!stagedUpload||busy;
      resumeUpload.hidden=!stagedUpload||busy;
      resumeUpload.disabled=!listingReady;
      resumeUpload.textContent=stagedUpload?.publishing?'Reconcile publication':stagedUpload?.file?'Resume upload':'Reselect file to resume';
      move.disabled=busy||!selected||!toolFor(view,'FileMove')||!toolFor(view,'DirectoryList');
      permissions.disabled=busy||!listingReady||!selected||!toolFor(view,'FileStat');
      edit.disabled=busy||!selected||selectedText===null||!toolFor(view,'FileReplace')||!toolFor(view,'DirectoryList');
      remove.disabled=busy||!selected||selectedBytes===null||!toolFor(view,'FileRemove')||!toolFor(view,'DirectoryList');
      download.disabled=busy||!selected||!toolFor(view,'FileRead')||!toolFor(view,'FileStat');
      cancelDownload.hidden=downloadAbort===null;
      cancelDownload.disabled=downloadAbort===null||downloadAbort.signal.aborted;
      copyFolder.disabled=busy||!listingReady||!path||!toolFor(view,'DirectoryList')||!toolFor(view,'FileRead')||!toolFor(view,'FileStat');
      moveFolder.hidden=!canMoveFolder()||destinations.length===0;
      moveFolder.disabled=busy||!listingReady||!path||!!moveRecovery||moveRecoveryInvalid;
      resumeFolder.hidden=!moveRecovery;resumeFolder.disabled=busy||!listingReady||!canMoveFolder();
      discardFolder.hidden=!moveRecovery&&!moveRecoveryInvalid;discardFolder.disabled=busy;
      copy.disabled=busy||!listingReady||!selected||!toolFor(view,'FileRead');
      moveResource.disabled=busy||!listingReady||!selected||!canMove();
    }
    function invalidateListing(){
      listingReady=false;emptyFolderIdentity=null;pageCursors=[null];pageIndex=0;nextCursor=null;selected=null;selectedBytes=null;selectedText=null;
      list.replaceChildren();preview.replaceChildren();update();
    }
    async function fileFetch(url, options){
      const deadline=new AbortController();
      const timer=setTimeout(()=>deadline.abort(),REQUEST_TIMEOUT_MS);
      try{
        const signals=[abort.signal,deadline.signal];
        if(downloadAbort)signals.push(downloadAbort.signal);
        const signal=AbortSignal.any(signals);
        const res=await fetch(url,{credentials:'same-origin',cache:'no-store',redirect:'error',signal,...options});
        if(!res.ok)throw Error(res.status===401?'Session expired':res.status===403?'Access denied':res.status===409?'Authority changed; reselect server. Check operation history before retrying a write.':res.status===413?'Transfer is limited to 2 KiB.':'Server operation unavailable or unconfirmed. No automatic retry.');
        return await res.json();
      }catch(error){
        if(deadline.signal.aborted)throw Error('Server operation timed out. Check operation history before trying again.');
        throw error;
      }finally{clearTimeout(timer);}
    }
    const post=(url,body)=>fileFetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    async function request(kind,operation,payload=[]){
      if(!active)throw Error('File workspace closed.');
      const t=toolFor(view,kind);if(!t)throw Error('Operation is not currently authorized.');
      const mutating=['DirectoryCreate','DirectoryRemove','FileCreate','FileMove','FileReplace','FileRemove','FileSetMode'].includes(kind);
      if(mutating&&!listingReady)throw Error('Refresh directory before modifying files.');
      try{
        const result=await post('/v4/ship/files',{resource:view.resource.id,visibility,tool:t.id,grant:t.grants[0],operation,payload:Array.from(payload)});
        return decode(result.bytes);
      }catch(e){
        if(mutating&&active){invalidateListing();throw Error(e.message+' Refresh directory before modifying files.');}
        throw e;
      }
    }
    async function run(fn){if(busy||!active)return;busy=true;clearTimeout(idleTimer);update();message.textContent='Working…';const seq=++serial;try{await fn(seq);}catch(e){if(active&&seq===serial)message.textContent=e.message;}finally{if(active){busy=false;update();armIdle();}}}
    function render(data){
      list.replaceChildren();preview.replaceChildren();selected=null;selectedBytes=null;selectedText=null;
      if(!Array.isArray(data.entries))throw Error('Server returned no typed directory entries');
      for(const e of data.entries){if(!e||!['directory','file','symlink','other'].includes(e.kind))throw Error('Invalid directory entry');const p=join(path,e.name);const row=make('button',undefined,'fm-entry');row.type='button';
        row.append(make('span',e.kind==='directory'?'▣':e.kind==='file'?'▤':'↗','fm-icon'),make('span',e.name),make('span',e.kind,'meta'));
        if(e.kind==='file'&&destinations.length&&toolFor(view,'FileRead')){
          row.addEventListener('contextmenu',event=>{event.preventDefault();openTransfer(p);});
        }
        row.disabled=!['directory','file'].includes(e.kind);row.addEventListener('click',()=>{if(busy)return;if(e.kind==='directory')load(p);else{selected=p;selectedBytes=null;selectedText=null;preview.replaceChildren();for(const r of list.children)r.removeAttribute('aria-current');row.setAttribute('aria-current','true');update();readFile(p);}});list.append(row);}
      if(!data.entries.length)list.append(make('p',query?'No matching names.':'This directory is empty.','meta'));
      listingReady=true;nextCursor=data.next??null;
      const identity=data.identity;
      emptyFolderIdentity=path&&!query&&pageIndex===0&&nextCursor===null&&data.omitted_names===false&&
        data.entries.length===0&&Array.isArray(identity)&&identity.length===32&&
        identity.every(n=>Number.isInteger(n)&&n>=0&&n<=255)?identity:null;
      if(stagedUpload?.publishing){message.textContent='Upload publication may have occurred. Select Reconcile publication to verify the exact prior transfer.';return;}
      message.textContent=data.truncated?'Directory preview limited to 32 entries.':data.omitted_names?'Some unsupported names were omitted.':data.entries.length+' entries';
    }
    const listPage=async(p,cursor,filter=query)=>json(await request('DirectoryList',{
      operation:'directory_page',path:p||null,max_entries:32,cursor,...(filter?{contains:filter}:{})
    }));
    async function load(p,target=0,filter=p===path?query:''){
      return run(async seq=>{
        const cursor=target===0?null:target>pageIndex?nextCursor:pageCursors[target];
        try{
          const data=await listPage(p,cursor,filter);
          if(!active||seq!==serial)return;
          path=p;query=filter;searchInput.value=query;crumb.textContent='/'+path;
          pageCursors=pageCursors.slice(0,target);pageCursors.push(cursor);pageIndex=target;
          render(data);
        }catch(e){
          if(active&&seq===serial)invalidateListing();
          if(target>0)throw Error(e.message+' Refresh to restart directory browsing.');
          throw e;
        }
      });
    }
    const readRange=(path,offset,length,identity)=>request('FileRead',{
      operation:'file_read',path,offset,length,...(identity?{expected_identity:identity}:{})
    });
    async function downloadFile(p){return run(async seq=>{
      const name=p.split('/').pop();
      let destination;
      if(typeof global.showSaveFilePicker==='function'){
        try{destination=await global.showSaveFilePicker({suggestedName:name});}
        catch(error){if(error.name==='AbortError'){message.textContent='Download canceled';return;}throw error;}
      }
      if(!active||seq!==serial)return;
      downloadAbort=new AbortController();
      update();
      try{
        const stat=json(await request('FileStat',{operation:'file_stat',path:p}));
        const size=stat.size_bytes;
        if(!Number.isSafeInteger(size)||size<0)throw Error('Invalid file size');
        const identity=decode(stat.identity);
        if(identity.length!==32||identity.every(b=>b===0))throw Error('Invalid file identity');
        const read=async(offset,length)=>{
          const bytes=await readRange(p,offset,length,Array.from(identity));
          if(!active||seq!==serial||downloadAbort.signal.aborted)throw Error('Download canceled');
          if(bytes.length!==length)throw Error('File changed during download');
          return bytes;
        };
        if(!destination){
          if(size>FILE_READ_BYTES)throw Error('Large downloads require a browser with a file save picker.');
          const bytes=size===0?new Uint8Array():await read(0,size);
          if(!active||seq!==serial||downloadAbort.signal.aborted)return;
          const url=URL.createObjectURL(new Blob([bytes],{type:'application/octet-stream'}));
          const a=make('a');a.href=url;a.download=name;a.click();
          setTimeout(()=>URL.revokeObjectURL(url),1000);
          message.textContent='Download prepared';
          return;
        }
        if(!active||seq!==serial||downloadAbort.signal.aborted)return;
        const writer=await destination.createWritable();
        try{
          for(let offset=0;offset<size;){
            if(!active||seq!==serial||downloadAbort.signal.aborted)throw Error('Download canceled');
            const bytes=await read(offset,Math.min(FILE_READ_BYTES,size-offset));
            await writer.write(bytes);
            offset+=bytes.length;
            if(active)message.textContent=offset+' of '+size+' bytes downloaded';
          }
          if(!active||seq!==serial||downloadAbort.signal.aborted)throw Error('Download canceled');
          cancelDownload.disabled=true;
          await writer.close();
          message.textContent='Download saved';
        }catch(error){
          await writer.abort().catch(()=>{});
          throw error;
        }
      }catch(error){
        if(!downloadAbort.signal.aborted)throw error;
        if(active)message.textContent='Download canceled';
      }finally{
        downloadAbort=null;
        update();
      }
    });}
    async function readFile(p){return run(async seq=>{
      const bytes=await readRange(p,0,FILE_READ_BYTES);
      if(!active||seq!==serial)return;
      preview.replaceChildren(make('h3',p),make('p',bytes.length===32768?'32 KiB preview · larger files are truncated':bytes.length+' preview bytes','meta'));
      selectedBytes=bytes.length<=2048?bytes:null;selectedText=null;
      try{const s=new TextDecoder('utf-8',{fatal:true}).decode(bytes);if(s.includes('\0'))throw Error();if(selectedBytes!==null)selectedText=s;preview.append(make('pre',s));}catch{preview.append(make('p','Binary file. Use Download to save it.'));}
      message.textContent='File preview';
    });}
    // After an acknowledged mutation, discard all stale selection and entries.
    // A failed listing is not a failed mutation and never triggers a retry.
    async function mutationDone(seq,notice){
      if(!active||seq!==serial)return;
      invalidateListing();
      try{const data=await listPage(path,null);if(active&&seq===serial){pageCursors=[null];pageIndex=0;render(data);message.textContent=notice;}}
      catch{if(active&&seq===serial){invalidateListing();message.textContent=notice+' Directory refresh failed; refresh manually.';}}
    }
    const uploadStep=async(state,action,payload)=>json(await request('FileUpload',{
      operation:'file_upload',path:state.path,upload:state.id,action
    },payload));
    async function sendUpload(){return run(async seq=>{
      const state=stagedUpload;
      if(!state)return;
      state.paused=false;state.sending=true;update();
      try{
        const {sha256}=await import('/v4/file-sha256.mjs');
        const size=state.size;
        if(!state.verified){
          message.textContent='Verifying source file…';
          const hash=sha256.create().update(new TextEncoder().encode('arcum-v4/operation/v1\0'));
          for(let offset=0;offset<size;offset+=32768){
            if(!active||seq!==serial)return;
            if(state.paused){message.textContent='Upload paused';return;}
            hash.update(new Uint8Array(await state.file.slice(offset,offset+32768).arrayBuffer()));
          }
          if(!active||seq!==serial)return;
          if(state.paused){message.textContent='Upload paused';return;}
          const digest=Array.from(hash.digest());
          if(state.digest&&digest.some((byte,i)=>byte!==state.digest[i])){
            state.file=null;
            throw Error('Source file differs from the original upload.');
          }
          state.digest=digest;state.verified=true;
        }
        // Even a verified file must retain its transfer ID before the first
        // remote write; a storage error must not strand an invisible upload.
        if(!saveUpload(state))throw Error('Cannot save upload recovery. Enable browser session storage and resume. No new upload write submitted.');
        state.persistent=true;
        const status=await uploadStep(state,{step:'status'});
        let received=status.received;
        if(!Number.isSafeInteger(received)||received<0||received>size)throw Error('Invalid upload offset');
        if(status.published_size!=null){
          if(status.staged!==false||received!==0||status.published_size!==size)throw Error('Publication record mismatch');
          received=size;
        }
        for(let offset=received;offset<size;){
          if(!active||seq!==serial)return;
          if(state.paused){message.textContent='Upload paused';return;}
          const end=Math.min(offset+2048,size);
          const bytes=new Uint8Array(await state.file.slice(offset,end).arrayBuffer());
          if(!active||seq!==serial)return;
          if(state.paused){message.textContent='Upload paused';return;}
          if(end>received){
            const start=Math.max(offset,received), chunk=bytes.subarray(start-offset);
            const content_digest=await digest(chunk);
            if(!active||seq!==serial)return;
            const ack=await uploadStep(state,{step:'append',offset:start,length:chunk.length,content_digest},chunk);
            if(ack.received!==end)throw Error('Upload offset changed. Resume to check staging.');
            if(active)message.textContent=end+' of '+size+' bytes uploaded';
          }
          offset=end;
        }
        if(!active||seq!==serial)return;
        if(state.paused){message.textContent='Upload paused';return;}
        state.publishing=true;
        if(!saveUpload(state)){
          state.publishing=false;
          throw Error('Cannot record publication safely. Retry after browser storage is available.');
        }
        update();
        try{
          const reply=await uploadStep(state,{step:'publish',size,content_digest:state.digest});
          if(reply.published!==true||reply.size_bytes!==size)throw Error('Upload publication unconfirmed');
        }catch(error){
          if(active)invalidateListing();
          throw Error(error.message+' Check destination and operation history before restarting.');
        }
        clearUpload();
        await mutationDone(seq,'File uploaded.');
      }finally{
        state.sending=false;
      }
    });}
    async function reconcilePublication(){return run(async seq=>{
      const state=stagedUpload;
      if(!state?.publishing||decode(state.digest).length!==32)return;
      // Never retransmit or infer success from a destination pathname alone.
      const status=await uploadStep(state,{step:'status'});
      const completed=status.published_size===state.size&&status.staged===false&&status.received===0;
      const fullyStaged=status.published_size==null&&status.staged===true&&status.received===state.size;
      if(!completed&&!fullyStaged)throw Error('Publication remains uncertain. Inspect the destination and operation history.');
      try{
        const reply=await uploadStep(state,{step:'publish',size:state.size,content_digest:state.digest});
        if(reply.published!==true||reply.size_bytes!==state.size)throw Error('Publication unconfirmed');
      }catch(error){
        if(active)invalidateListing();
        throw error;
      }
      clearUpload();
      await mutationDone(seq,'File publication confirmed.');
    });}
    async function discardUpload(){return run(async()=>{
      if(!stagedUpload)return;
      const reply=await uploadStep(stagedUpload,{step:'abort'});
      if(typeof reply.discarded!=='boolean')throw Error('Discard unconfirmed');
      const publishing=stagedUpload.publishing;
      if(publishing&&!reply.discarded){
        message.textContent='No staging was discarded. Publication may already exist. Reconcile publication before clearing recovery.';
        return;
      }
      clearUpload();
      message.textContent=reply.discarded?(publishing?'Staging discarded. Check the destination for an earlier publication.':'Upload discarded'):'No staged upload found.';
    });}
    async function submitCreate(p,bytes){if(bytes.length>2048)throw Error('New files are limited to 2 KiB.');const hash=await digest(bytes);if(!active)return;await request('FileCreate',{operation:'file_create',path:p,length:bytes.length,content_digest:hash},bytes);}
    async function createBytes(p,bytes){return run(async seq=>{await submitCreate(p,bytes);await mutationDone(seq,'File created.');});}
    async function planFolder(source,destination,check,forMove=false){
      const {endpoint}=destination;
      // Resolve bounded directory metadata before the first write. A malformed,
      // cyclic or unsupported listing must not leave a partially created tree.
      const plan=[];
      const append=entry=>{
        if(plan.length>=4096)throw Error('Folder copy exceeds the 4096-entry plan limit.');
        plan.push(entry);
      };
      async function scan(from,to,depth){
        check();
        if(depth>64)throw Error('Folder copy exceeds the nesting limit.');
        append({kind:'directory',from,to});
        let cursor=null;
        const names=new Set(), continuations=new Set();
        do{
          const page=await listPage(from,cursor,'');
          check();
          if(!Array.isArray(page.entries)||page.entries.length>32||page.omitted_names!==false||
            page.entries.some(entry=>!entry||!['file','directory'].includes(entry.kind))){
            throw Error('Folder contains entries that cannot be copied.');
          }
          const next=page.next??null;
          if(next&&(!page.entries.length||typeof next.after!=='string'||
            next.after!==page.entries.at(-1).name||continuations.has(next.after))){
            throw Error('Directory continuation could not be confirmed.');
          }
          if(next)continuations.add(next.after);
          for(const entry of page.entries){
            if(names.has(entry.name))throw Error('Directory listing contains duplicate entries.');
            names.add(entry.name);
            const child={kind:entry.kind,from:join(from,entry.name),to:join(to,entry.name)};
            if(child.kind==='directory')await scan(child.from,child.to,depth+1);
            else{
              if(forMove){
                check();
                const stat=json(await request('FileStat',{operation:'file_stat',path:child.from}));
                check();
                if(!Array.isArray(stat.identity)||stat.identity.length!==32||!stat.identity.some(n=>n!==0)||
                  !stat.identity.every(n=>Number.isInteger(n)&&n>=0&&n<=255))throw Error('Source file identity could not be confirmed.');
                child.identity=stat.identity;child.upload=crypto.randomUUID();
              }
              append(child);
            }
          }
          cursor=next;
        }while(cursor);
      }
      if(endpoint.resource===view.resource.id&&
        (destination.path===source||destination.path.startsWith(source+'/'))){
        throw Error('Cannot copy a folder into itself.');
      }
      await scan(source,destination.path,0);
      return plan;
    }
    async function copyFolderTree(source,destination,onProgress,stopped,onMutation){
      const {endpoint,create,upload,sourceRead,sourceStat}=destination;
      let files=0,folders=0;
      const check=()=>{if(stopped()||!active)throw Error('Folder copy stopped.');};
      const plan=await planFolder(source,destination,check);
      for(const entry of plan){
        check();
        onMutation();
        if(entry.kind==='directory'){
          const result=json(decode((await post('/v4/ship/files',{
            ...endpoint,tool:create.id,grant:create.grants[0],
            operation:{operation:'directory_create',path:entry.to},payload:[]
          })).bytes));
          if(result.created!==true)throw Error('Destination folder creation could not be confirmed.');
          folders++;
        }else{
          const id=crypto.randomUUID();
          const result=await post('/v4/ship/files/copy-stream',{
            source:{resource:view.resource.id,visibility,tool:sourceRead.id,grant:sourceRead.grants[0],path:entry.from},
            destination:{...endpoint,tool:upload.id,grant:upload.grants[0],path:entry.to},
            stat:{tool:sourceStat.id,grant:sourceStat.grants[0]},upload:id
          });
          if(!confirmedCopy(result,id)){
            throw Error('File copy outcome could not be confirmed.');
          }
          files++;
        }
        onProgress(files,folders);
      }
      return {files,folders};
    }
    async function moveFolderTree(source,destination,onProgress,stopped,onMutation,resuming){
      const {endpoint,create,upload,sourceRead,sourceStat,sourceRemove}=destination;
      if(endpoint.resource===view.resource.id)throw Error('Folder streaming move requires a different resource.');
      let record=moveRecovery;
      if(resuming){
        if(!record||record.source!==source||record.target!==endpoint.resource||record.destination!==destination.path)throw Error('Folder move recovery scope changed.');
      }else{
        if(record||moveRecoveryInvalid)throw Error('Resolve the existing folder move recovery record first.');
        const check=()=>{if(stopped()||!active)throw Error('Folder move stopped before mutation.');};
        const plan=await planFolder(source,destination,check,true);check();
        record={version:1,source,destination:destination.path,target:endpoint.resource,plan,cursor:0,pending:false};
        folderMoveActions(record,validMovePath);saveMove(record);
      }
      const actions=folderMoveActions(record,validMovePath);
      const finished=await executeFolderMove(record,actions,saveMove,async(step,resume)=>{
        if(!active)throw Error('File workspace closed.');
        onMutation();
        if(step.kind==='mkdir'){
          const result=json(decode((await post('/v4/ship/files',{
            ...endpoint,tool:create.id,grant:create.grants[0],operation:{operation:'directory_create',path:step.to},payload:[]
          })).bytes));
          if(result.created!==true)throw Error('Destination folder creation unconfirmed.');
        }else if(step.kind==='file'){
          const result=await post('/v4/ship/files/move-stream',{
            source:{resource:view.resource.id,visibility,tool:sourceRead.id,grant:sourceRead.grants[0],path:step.from},
            destination:{...endpoint,tool:upload.id,grant:upload.grants[0],path:step.to},
            stat:{tool:sourceStat.id,grant:sourceStat.grants[0]},remove:{tool:sourceRemove.id,grant:sourceRemove.grants[0]},
            upload:step.upload,resume,expected_source_identity:step.identity
          });
          if(result.upload!==step.upload||!Number.isSafeInteger(result.copied_bytes)||result.copied_bytes<0||
            result.source_removal!=='confirmed')throw Error('File move outcome is unconfirmed. The original transfer ID is retained.');
        }else{
          // All planned files were confirmed moved. Never remove a nonempty
          // directory or one whose fresh signed identity changed.
          const page=await listPage(step.from,null,'');
          if(!Array.isArray(page.entries)||page.entries.length!==0||page.next!=null||page.omitted_names!==false||
            !Array.isArray(page.identity)||page.identity.length!==32||
            !page.identity.every(n=>Number.isInteger(n)&&n>=0&&n<=255))throw Error('Source directory is not confirmed empty. No deletion was attempted.');
          if(!active||stopped())throw Error('Folder move stopped before cleanup.');
          const result=json(await request('DirectoryRemove',{operation:'directory_remove',path:step.from,expected_identity:page.identity}));
          if(result.removed!==true)throw Error('Source directory removal unconfirmed.');
        }
      },()=>active&&!stopped(),onProgress);
      if(finished)clearMove();
      return finished;
    }
    function openTransfer(sourcePath,initialMode){
      const read=toolFor(view,'FileRead'),folderMoving=['folder-move','folder-resume'].includes(initialMode);
      const folder=initialMode==='folder'||folderMoving,resuming=initialMode==='folder-resume';
      if(folderMoving&&!canMoveFolder())return;
      if(!active||busy||!listingReady||!sourcePath||!read||!destinations.length)return;
      const dialog=make('dialog',undefined,'fm-copy-dialog');
      const heading=make('h3',resuming?'Resume folder move':folderMoving?'Move folder':folder?'Copy folder':initialMode==='move'?'Move file':initialMode==='copy'?'Copy file':'Transfer file');
      dialog.setAttribute('aria-label',heading.textContent);
      const form=make('form',undefined,'fm-create');
      const actionLabel=make('label','Action');
      const action=make('select');
      const fixedAction=folderMoving?'move':folder?'copy':initialMode;
      const chosenAction=()=>fixedAction??action.value;
      for(const [value,label] of [['copy',folder?'Copy folder':'Copy file'],['move',folder?'Move folder':'Move file']]){
        if((fixedAction&&value!==fixedAction)||(value==='move'&&!canMove()))continue;
        const option=make('option',label);option.value=value;action.append(option);
      }
      action.value=fixedAction??'copy';
      actionLabel.hidden=Boolean(fixedAction);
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
      destinationPath.value=resuming?moveRecovery.destination:sourcePath;pathLabel.append(destinationPath);
      if(resuming){target.value=moveRecovery.target;target.disabled=destinationPath.disabled=true;}
      const resumeLabel=make('label','Previous transfer ID (optional)');
      const resumeId=make('input');resumeId.maxLength=36;
      resumeId.pattern='[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}';
      resumeId.spellcheck=false;resumeId.autocomplete='off';
      resumeLabel.append(resumeId);resumeLabel.hidden=folder;resumeId.disabled=folder;
      const submit=make('button');submit.type='submit';
      const impact=make('p','');
      const updateAction=()=>{const moving=chosenAction()==='move';submit.textContent=resuming?'Resume move':folderMoving?'Move folder':folder?'Copy folder':moving?'Move file':'Copy file';impact.textContent=folderMoving?'Files move individually, then confirmed-empty source folders are removed. Recovery is retained in this browser tab. Uncertain directory mutations require manual inspection.':moving?'The source file will be removed after the destination copy is confirmed.':folder?'Copies to new paths without removing the source.':'Copies to a new path without removing the source. A destination that only supports basic file creation is limited to 2 KiB.';};
      action.addEventListener('change',updateAction);updateAction();
      const cancel=make('button','Cancel');cancel.type='button';
      const copyStatus=make('p','', 'fm-status');copyStatus.setAttribute('role','status');
      let stopped=false;
      cancel.addEventListener('click',()=>{
        if(folder&&busy){stopped=true;cancel.disabled=true;copyStatus.textContent='Stopping after the current operation…';}
        else dialog.close();
      });
      dialog.addEventListener('close',()=>dialog.remove(),{once:true});
      dialog.addEventListener('cancel',event=>{if(busy)event.preventDefault();});
      form.append(make('p',sourcePath),actionLabel,targetLabel,pathLabel,resumeLabel,impact,submit,cancel,copyStatus);
      dialog.append(heading,form);preview.append(dialog);
      form.addEventListener('submit',event=>{
        event.preventDefault();
        if(busy||!active||!listingReady||!preview.contains(dialog))return;
        let destination;
        try{destination=destinationPath.value.split('/').reduce(join,'');}
        catch(error){copyStatus.textContent=error.message;return;}
        const resource=destinations.find(item=>item.id===target.value);
        if(!resource)return;
        const moving=chosenAction()==='move',previous=folder?'':resumeId.value.toLowerCase();
        const stat=toolFor(view,'FileStat'),removeTool=moving&&toolFor(view,'FileRemove');
        if(moving&&(!stat||!removeTool))return;
        run(async seq=>{
          stopped=false;
          submit.disabled=action.disabled=target.disabled=destinationPath.disabled=resumeId.disabled=true;cancel.disabled=!folder;
          copyStatus.textContent='Checking destination access…';
          let posted=false,uploadId=null;
          try{
            const destinationView=await fileFetch('/v4/ship/workspace?'+new URLSearchParams({grant:visibility,resource:resource.id}));
            if(!active||seq!==serial)return;
            const eligible=destinationView.resource?.id===resource.id&&destinationView.file_manager;
            if(folder){
              if(stopped){dialog.close();message.textContent=folderMoving?'Folder move paused.':'Folder copy stopped.';return;}
              const create=eligible&&toolFor(destinationView,'DirectoryCreate');
              const upload=eligible&&toolFor(destinationView,'FileUpload');
              if(!create||!upload||!stat)throw Error('Folder creation or file transfer is unavailable on the selected resource.');
              copyStatus.textContent='Checking source folder…';
              if(folderMoving){
                if(!canMoveFolder()||!removeTool)throw Error('Source folder move is not authorized.');
                const finished=await moveFolderTree(sourcePath,{
                  path:destination,endpoint:{resource:resource.id,visibility},create,upload,
                  sourceRead:read,sourceStat:stat,sourceRemove:removeTool
                },(done,total)=>{if(active&&seq===serial)copyStatus.textContent=done+' of '+total+' folder move operations confirmed';},()=>stopped,()=>{posted=true;},resuming);
                if(!active||seq!==serial)return;
                dialog.close();
                if(finished&&(path===sourcePath||path.startsWith(sourcePath+'/'))){path=parent(sourcePath);query='';searchInput.value='';crumb.textContent='/'+path;}
                await mutationDone(seq,finished?'Folder moved to '+resource.name+'.':'Folder move paused. Resume from the saved recovery record.');
                return;
              }
              const progress=(files,folders)=>{
                if(!stopped&&active&&seq===serial)copyStatus.textContent=files+' files, '+folders+' folders copied';
              };
              const result=await copyFolderTree(sourcePath,{
                path:destination,endpoint:{resource:resource.id,visibility},create,upload,sourceRead:read,sourceStat:stat
              },progress,()=>stopped,()=>{posted=true;});
              if(!active||seq!==serial)return;
              dialog.close();
              message.textContent=result.files+' files and '+result.folders+' folders copied to '+resource.name+'.';
              return;
            }
            const create=eligible&&toolFor(destinationView,'FileCreate');
            const stream=eligible&&stat&&toolFor(destinationView,'FileUpload');
            const write=stream||create;
            if(!write)throw Error('The selected resource has no eligible file create or upload operation.');
            if(previous&&!stream)throw Error('Resuming requires a streaming transfer on the selected resource.');
            if(stream)uploadId=previous||global.crypto.randomUUID();
            copyStatus.textContent=moving?'Moving…':'Copying…';
            const request={
              source:{resource:view.resource.id,visibility,tool:read.id,grant:read.grants[0],path:sourcePath},
              destination:{resource:resource.id,visibility,tool:write.id,grant:write.grants[0],path:destination},
            };
            if(moving||stream)request.stat={tool:stat.id,grant:stat.grants[0]};
            if(moving)request.remove={tool:removeTool.id,grant:removeTool.grants[0]};
            if(stream)request.upload=uploadId;
            if(previous)request.resume=true;
            posted=true;
            const route='/v4/ship/files/'+(moving?'move':'copy')+(stream?'-stream':'');
            const result=await post(route,request);
            if(!active||seq!==serial)return;
            const confirmed=moving
              ?Number.isSafeInteger(result?.copied_bytes)&&result.copied_bytes>=0&&
                (stream?result.upload===uploadId:result.copied_bytes<=MAX_SMALL_COPY_BYTES)&&
                ['confirmed','unconfirmed'].includes(result.source_removal)
              :confirmedCopy(result,uploadId);
            if(!confirmed)throw Error('Transfer outcome could not be confirmed.');
            dialog.close();
            if(moving){
              const notice=result.source_removal==='confirmed'
                ?'Moved to '+resource.name+'.'
                :'Copied to '+resource.name+'. Source removal is unconfirmed. Check both resources before trying again.';
              await mutationDone(seq,notice);
            }else{
              message.textContent='Copied to '+resource.name+'.';
            }
          }catch(error){if(active&&seq===serial){
            if(posted){
              // A failed response can follow a committed destination write or
              // source removal. Discard stale entries and require a fresh list
              // and selection rather than letting this dialog replay the POST.
              dialog.close();invalidateListing();
              message.textContent=error.message+(folderMoving?' Recovery retained. Check both resources and refresh before resuming.':folder?' Check the destination for a partial folder copy.':' Check both resources and operation history; refresh before a new transfer.')+(uploadId?' Transfer ID '+uploadId+'.':'');
            }else{
              copyStatus.textContent=error.message;message.textContent='Destination access was not confirmed; no transfer submitted.';
            }
          }}
          finally{submit.disabled=cancel.disabled=action.disabled=false;target.disabled=destinationPath.disabled=resuming;resumeId.disabled=folder;}
        });
      });
      dialog.showModal();
    }
    async function digest(bytes){
      const prefix=new TextEncoder().encode('arcum-v4/operation/v1\0');
      const canonical=new Uint8Array(prefix.length+bytes.length);canonical.set(prefix);canonical.set(bytes,prefix.length);
      return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',canonical)));
    }
    function confirmEmptyFolder(){
      if(busy||!listingReady||!emptyFolderIdentity)return;
      const folder=path,identity=emptyFolderIdentity;
      const form=make('form',undefined,'fm-create'),remove=make('button','Confirm folder deletion');
      const cancel=make('button','Cancel');cancel.type='button';remove.type='submit';
      cancel.addEventListener('click',()=>form.remove());
      form.append(make('p','Permanently delete empty folder /'+folder+'?'),remove,cancel);
      preview.replaceChildren(form);cancel.focus();
      form.addEventListener('submit',event=>{
        event.preventDefault();
        if(!active||!listingReady||path!==folder||!preview.contains(form))return;
        run(async seq=>{
          const result=json(await request('DirectoryRemove',{
            operation:'directory_remove',path:folder,expected_identity:identity
          }));
          if(!active||seq!==serial)return;
          if(result.removed!==true){
            invalidateListing();
            throw Error('Folder removal could not be confirmed. Refresh before trying again.');
          }
          path=parent(folder);query='';searchInput.value='';crumb.textContent='/'+path;
          await mutationDone(seq,'Empty folder deleted.');
        });
      });
    }
    function showPermissions(p){
      if(!p||busy||!listingReady)return;
      return run(async seq=>{
        const stat=json(await request('FileStat',{operation:'file_stat',path:p}));
        if(!active||seq!==serial||selected!==p)return;
        if(!Number.isInteger(stat.mode)||stat.mode<0||stat.mode>0o7777)throw Error('File permissions are unavailable.');
        preview.replaceChildren(make('h3',p),make('p','Permissions '+stat.mode.toString(8).padStart(4,'0'),'meta'));
        message.textContent='File permissions';
        if(!toolFor(view,'FileSetMode')||![0o600,0o700].includes(stat.mode)||
          !Array.isArray(stat.identity)||stat.identity.length!==32||
          stat.identity.some(n=>!Number.isInteger(n)||n<0||n>255))return;
        const form=make('form',undefined,'fm-create'),label=make('label','Owner can execute'),execute=make('input');
        execute.type='checkbox';execute.checked=stat.mode===0o700;label.prepend(execute);
        const submit=make('button','Save permissions');submit.type='submit';
        form.append(label,submit);preview.append(form);
        form.addEventListener('submit',event=>{
          event.preventDefault();
          if(!active||!listingReady||!preview.contains(form)||selected!==p)return;
          const mode=execute.checked?0o700:0o600;
          if(mode===stat.mode)return;
          run(async seq=>{
            try{
              const result=json(await request('FileSetMode',{
                operation:'file_set_mode',path:p,expected_identity:stat.identity,mode
              }));
              if(result.mode!==mode)throw Error('Permission change could not be confirmed.');
            }catch(error){
              if(active&&seq===serial)invalidateListing();
              throw error;
            }
            await mutationDone(seq,'File permissions saved.');
          });
        });
      });
    }
    function changeSelected(deleting){
      if(busy||!selected||selectedBytes===null||(!deleting&&selectedText===null))return;
      const p=selected,original=selectedBytes.slice(),form=make('form',undefined,'fm-create');
      const input=make('textarea'),submit=make('button',deleting?'Confirm delete':'Save changes'),cancel=make('button','Cancel');
      input.value=selectedText??'';input.setAttribute('aria-label','Edit file content');submit.type='submit';cancel.type='button';
      preview.replaceChildren();
      form.append(make('p',deleting?'Permanently delete '+p+'? Only this exact file will be removed.':'Edit '+p+' · 2 KiB limit. Changes to the original will cause this request to be refused.'));
      if(!deleting)form.append(input);form.append(submit,cancel);preview.append(form);
      cancel.addEventListener('click',()=>{preview.replaceChildren();readFile(p);});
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

