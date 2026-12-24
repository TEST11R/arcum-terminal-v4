import {randomBytes} from 'node:crypto';
// Pure acceptance evaluation for the repeated synthetic Console lab.
export const TARGET_CYCLES=20;
// Mirror the native supervisor limits. Never promote a positive flag
// without both measurements relative to the original disposable DB.
const ABSOLUTE=256*1024*1024, GROWTH=64*1024*1024;
function validSample(sample) {
  return sample!=null && ['regular_files','apparent_bytes','allocated_bytes'].every(key=>
    Number.isSafeInteger(sample[key]) && sample[key]>=0 &&
    (key==='regular_files'||sample[key]<=ABSOLUTE));
}
function orderedResponses(statuses) {
  if(!Array.isArray(statuses)||statuses.length<3)return false;
  for(const [i,pair] of statuses.entries()) {
    const operation=i===0?'open':i===statuses.length-1?'close':'exchange';
    if(!Array.isArray(pair)||pair.length!==2||pair[0]!=='/v4/ship/console/'+operation||pair[1]!==200)return false;
  }
  return true;
}
export function assessCycle(row,baseline) {
  return validSample(baseline)&&validSample(row?.storage)&&
    ['apparent_bytes','allocated_bytes'].every(key=>row.storage[key]-baseline[key]<=GROWTH)&&
    orderedResponses(row.statuses)&&
    Number.isFinite(row.open_ms)&&row.open_ms>=0 &&
    Number.isFinite(row.echo_ms)&&row.echo_ms>=0&&row.echo_ms<1000&&
    row.visible_operation===true&&Number.isFinite(row.operation_ms)&&
    row.operation_ms>=0&&row.operation_ms<1000&&
    Number.isFinite(row.close_ms)&&row.close_ms>=0&&
    row.local_worker_exit===true&&row.storage_within_budget===true&&
    row.visible_echo===true&&row.csp_violations===0&&row.transport_failures===0;
}
export function assessRun(rows,baseline) {
  const browserTargetMet=Array.isArray(rows)&&rows.length===TARGET_CYCLES&&
    Array.from(rows).every((r,i)=>r?.cycle===i+1&&assessCycle(r,baseline));
  return {browser_target_met:browserTargetMet,qualified:false,independent_closure:'UNQUALIFIED'};
}

// Lab-only ordered native response observer. The real Console transport
// remains unchanged. A marker can span multiple successful exchange bodies,
// but never an unrelated session or a different cycle.
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_PENDING_OBSERVATIONS=128;
const MAX_EXCHANGE_BYTES=32768;

export function createCycleEchoMatcher(cycle,session) {
  return cycleMatcher(cycle,session);
}

function cycleMatcher(cycle,session,answer) {
  if(!Number.isSafeInteger(cycle)||cycle<1||cycle>TARGET_CYCLES||typeof session!=='string'||!UUID.test(session)||session==='00000000-0000-0000-0000-000000000000')
    throw Error('invalid fixture echo scope');
  const marker=answer??'arcum-pty-cycle-'+String(cycle).padStart(2,'0');
  const expected=Buffer.from(marker);
  let carry=Buffer.alloc(0), active=true, found=false, pending=0, tail=Promise.resolve();
  const dispose=()=>{active=false;carry=Buffer.alloc(0);found=false;};
  function observe(read) {
    if(!active)return Promise.resolve(false);
    if(pending>=MAX_PENDING_OBSERVATIONS){dispose();return Promise.reject(Error('fixture response observation limit exceeded'));}
    pending++;
    // Serialize by the response event observation order, *not* by async
    // body decode completion. This is only observer bookkeeping.
    const next=tail.then(async()=>{
      if(!active)return false;
      const r=await read();
      if(!active)return false;
      if(!r||typeof r.session!=='string'||!UUID.test(r.session))throw Error('invalid fixture response scope');
      if(r.session!==session){carry=Buffer.alloc(0);found=false;return false;}
      if(r.closed!==false||!Array.isArray(r.bytes)||r.bytes.length>MAX_EXCHANGE_BYTES||
        r.bytes.some(b=>!Number.isInteger(b)||b<0||b>255))throw Error('invalid fixture exchange response');
      const chunk=Buffer.from(r.bytes);
      const combined=Buffer.concat([carry,chunk]);
      found=found||combined.includes(expected);
      // Copy only the bounded suffix: a retained view into a large Buffer
      // would otherwise pin a whole response allocation.
      carry=found?Buffer.alloc(0):Buffer.from(combined.subarray(Math.max(0,combined.length-(expected.length-1))));
      return found;
    }).catch(error=>{dispose();throw error;}).finally(()=>{pending--;});
    tail=next.catch(()=>{});
    return next;
  }
  return {marker,observe,dispose,carryBytes:()=>carry.length};
}

/**
 * Watch only successful native HTTP exchange responses for the specific
 * cycle's opened session. A response body may not decode in event order,
 * so each reader must be queued synchronously as its event is observed.
 * No request body/session value is printed or retained beyond the cycle.
 */
export function watchCycleEcho(page,exchangeUrl,cycle,session,timeoutMs=30000) {
  return watchMarker(page,exchangeUrl,createCycleEchoMatcher(cycle,session),timeoutMs);
}

export function watchFixedOperation(page,exchangeUrl,cycle,session) {
  const id=String(cycle).padStart(2,'0');
  const nonce=randomBytes(8).toString('hex');
  const challenge='probe-'+id+'-'+nonce;
  const answer='done-'+id+'-'+[...nonce].reverse().join('');
  const matcher=cycleMatcher(cycle,session,answer);
  return {...watchMarker(page,exchangeUrl,matcher,1000),challenge};
}

// Also used in Chromium. Only the current terminal may supply visible evidence.
export function operationRendered(echo,answer) {
  const text=document.querySelector('#native-console .xterm-rows')?.textContent??'';
  const first=text.indexOf(echo);
  return first>=0 && text.indexOf(answer)>first;
}

function watchMarker(page,exchangeUrl,matcher,timeoutMs) {
  let settled=false,timer,resolve,reject;
  const promise=new Promise((ok,fail)=>{resolve=ok;reject=fail;});
  // A typing/click failure may dispose the watch before awaiting it. Keep
  // the original rejecting promise observable without an unhandled rejection.
  promise.catch(()=>{});
  function finish(error) {
    if(settled)return;
    settled=true;clearTimeout(timer);page.off('response',onResponse);matcher.dispose();
    if(error)reject(error);else resolve();
  }
  function onResponse(response) {
    if(settled||response.url()!==exchangeUrl||response.status()!==200)return;
    matcher.observe(async()=>{
      const request=response.request();
      if(request.method()!=='POST')throw Error('fixture exchange method mismatch');
      const raw=request.postData?.()??await request.fetchPostData();
      if(typeof raw!=='string')throw Error('fixture exchange request body unavailable');
      const body=JSON.parse(raw);
      const data=await response.json();
      return {session:body?.session,bytes:data?.bytes,closed:data?.closed};
    }).then(found=>{if(found)finish();},()=>finish(Error('fixture exchange observation rejected')));
  }
  page.on('response',onResponse);
  timer=setTimeout(()=>finish(Error('fixture echo observation timed out')),timeoutMs);
  return {marker:matcher.marker,promise,dispose:()=>finish(Error('fixture echo observation disposed'))};
}
