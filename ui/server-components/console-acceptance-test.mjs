import assert from 'node:assert/strict';
import {assessCycle,assessRun,TARGET_CYCLES} from './console-acceptance.mjs';
const prefix='/v4/ship/console/';
const row={cycle:1,open_ms:400,echo_ms:999,close_ms:300,statuses:[['open',200],['exchange',200],['close',200]].map(([p,s])=>[prefix+p,s]),local_worker_exit:true,storage_within_budget:true,visible_echo:true,csp_violations:0,transport_failures:0};
assert.equal(assessCycle(row),true);
for(const patch of [{echo_ms:1000},{echo_ms:NaN},{local_worker_exit:false},{storage_within_budget:false},{visible_echo:false},{csp_violations:1},{transport_failures:1},{statuses:[...row.statuses,[prefix+'exchange',403]]},{statuses:[...row.statuses,[prefix+'close',409]]},{statuses:[...row.statuses,[prefix+'open',200]]}])
  assert.equal(assessCycle({...row,...patch}),false);
const rows=Array.from({length:TARGET_CYCLES},(_,i)=>({...row,cycle:i+1}));
assert.deepEqual(assessRun(rows),{browser_target_met:true,qualified:false,independent_closure:'UNQUALIFIED'});
assert.equal(assessRun(rows.slice(0,19)).browser_target_met,false);
assert.equal(assessRun([...rows.slice(0,19),rows[0]]).browser_target_met,false);
console.log('Repeated Console acceptance evaluator passed: incomplete/slow/denied/duplicate/unobserved cases refused; no independent closure claim.');
