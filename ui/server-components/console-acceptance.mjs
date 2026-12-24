// Pure acceptance evaluation for the repeated synthetic Console lab.
export const TARGET_CYCLES=20;
export function assessCycle(row) {
  const statuses=row.statuses;
  const count=path=>statuses.filter(([p])=>p===path).length;
  const prefix='/v4/ship/console/';
  return Number.isFinite(row.open_ms)&&row.open_ms>=0 &&
    Number.isFinite(row.echo_ms)&&row.echo_ms>=0&&row.echo_ms<1000&&
    Number.isFinite(row.close_ms)&&row.close_ms>=0&&
    Array.isArray(statuses)&&statuses.every(([path,status])=>path.startsWith(prefix)&&status===200)&&
    count(prefix+'open')===1&&count(prefix+'close')===1&&count(prefix+'exchange')>=1&&
    row.local_worker_exit===true&&row.storage_within_budget===true&&
    row.visible_echo===true&&row.csp_violations===0&&row.transport_failures===0;
}
export function assessRun(rows) {
  const browserTargetMet=rows.length===TARGET_CYCLES&&rows.every((r,i)=>r.cycle===i+1&&assessCycle(r));
  return {browser_target_met:browserTargetMet,qualified:false,independent_closure:'UNQUALIFIED'};
}
