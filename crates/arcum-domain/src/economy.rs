//! V4-001 pure domain candidates. No persistence, authentication, processor or OS authority.
//! All inputs must be loaded by a qualified scoped authority, never trusted from requests.
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EconomyError { Invalid, Capacity, EvidencePending, Overflow, Unbalanced, Limit }

/// One authoritative resource/dimension snapshot, including every pending or active hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hold { pub id: u128, pub start: u64, pub end: u64, pub units: u64 }

/// Half-open intervals; end before start at the same timestamp. Caller must serialize
/// admission durably. This function alone cannot prevent races or cross-host double rentals.
pub fn check_capacity(capacity: u64, holds: &[Hold], candidate: Hold) -> Result<(), EconomyError> {
    if capacity == 0 || holds.len() > 4096 { return Err(EconomyError::Limit); }
    let mut ids = HashSet::new();
    let mut events = Vec::with_capacity((holds.len()+1)*2);
    for h in holds.iter().chain(std::iter::once(&candidate)) {
        if h.id == 0 || h.start >= h.end || h.units == 0 || !ids.insert(h.id) {
            return Err(EconomyError::Invalid);
        }
        events.push((h.start, true, h.units));
        events.push((h.end, false, h.units));
    }
    events.sort_unstable();
    let mut used = 0u128;
    for (_, starts, units) in events {
        used = if starts { used.checked_add(u128::from(units)) } else { used.checked_sub(u128::from(units)) }
            .ok_or(EconomyError::Overflow)?;
        if used > u128::from(capacity) { return Err(EconomyError::Capacity); }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service { Delivered, ProviderDown, ProviderDegraded, CustomerStopped, PlannedMaintenance, Unknown }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interval { pub start: u64, pub end: u64, pub state: Service }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    pub minor_per_period: u64, pub period_seconds: u64,
    pub downtime_credit_bps: u16, pub degraded_credit_bps: u16,
    pub maintenance_credit_bps: u16,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Charge { pub reserved_seconds: u64, pub delivered_seconds: u64,
    pub gross_minor: u64, pub credit_minor: u64, pub net_minor: u64 }

/// Reservation pricing only. Input is a complete independently reconciled interval
/// partition within a verified allocation and a single immutable quote/currency.
/// UNKNOWN or missing evidence prevents final posting. Floors monetary amounts once
/// per complete interval partition; do not sum separately rounded partial invoices.
pub fn reservation_charge(start: u64, end: u64, rate: Rate, intervals: &[Interval]) -> Result<Charge, EconomyError> {
    if start >= end || rate.period_seconds == 0 || [rate.downtime_credit_bps,rate.degraded_credit_bps,rate.maintenance_credit_bps].iter().any(|v| *v > 10000) {
        return Err(EconomyError::Invalid);
    }
    if intervals.len() > 4096 { return Err(EconomyError::Limit); }
    let mut cursor = start;
    let mut delivered = 0u64;
    let mut weighted_credit = 0u128;
    for i in intervals {
        if i.start != cursor || i.end <= i.start || i.end > end { return Err(EconomyError::Invalid); }
        let seconds = i.end - i.start;
        let bps = match i.state {
            Service::Delivered => { delivered += seconds; 0 },
            Service::ProviderDown => rate.downtime_credit_bps,
            Service::ProviderDegraded => rate.degraded_credit_bps,
            Service::CustomerStopped => 0,
            Service::PlannedMaintenance => rate.maintenance_credit_bps,
            Service::Unknown => return Err(EconomyError::EvidencePending),
        };
        weighted_credit += u128::from(seconds) * u128::from(bps);
        cursor = i.end;
    }
    if cursor != end { return Err(EconomyError::EvidencePending); }
    let gross = u128::from(end-start) * u128::from(rate.minor_per_period) / u128::from(rate.period_seconds);
    let denominator = u128::from(rate.period_seconds) * 10000;
    // Reject arithmetic overflow rather than round or wrap a financial value.
    let credit = weighted_credit.checked_mul(u128::from(rate.minor_per_period)).ok_or(EconomyError::Overflow)? / denominator;
    let gross_minor = u64::try_from(gross).map_err(|_| EconomyError::Overflow)?;
    let credit_minor = u64::try_from(credit).map_err(|_| EconomyError::Overflow)?;
    let net_minor = gross_minor.checked_sub(credit_minor).ok_or(EconomyError::Invalid)?;
    Ok(Charge { reserved_seconds:end-start, delivered_seconds:delivered, gross_minor,credit_minor,net_minor })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry { pub account: u128, pub debit_minor: u64, pub credit_minor: u64 }
/// Validate one same-currency transaction's posting shape, not its business authority.
/// Reserve one of the native 16 single-table changes for allocator/marker. Do not
/// invoke a payment processor or claim a persistent posting from this result.
pub fn check_posting(entries: &[Entry]) -> Result<(), EconomyError> {
    if !(2..=15).contains(&entries.len()) { return Err(EconomyError::Limit); }
    let mut debit=0u128; let mut credit=0u128;
    let mut accounts=HashSet::new();
    for e in entries {
        if e.account==0 || !accounts.insert(e.account) || (e.debit_minor==0)==(e.credit_minor==0) { return Err(EconomyError::Invalid); }
        debit+=u128::from(e.debit_minor); credit+=u128::from(e.credit_minor);
    }
    if debit!=credit { return Err(EconomyError::Unbalanced); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hold(id:u128,start:u64,end:u64,units:u64)->Hold { Hold{id,start,end,units} }
    fn rate()->Rate { Rate{minor_per_period:100,period_seconds:3600,downtime_credit_bps:10000,degraded_credit_bps:5000,maintenance_credit_bps:0} }
    fn interval(start:u64,end:u64,state:Service)->Interval { Interval{start,end,state} }
    #[test] fn rejects_double_rent_and_overcapacity() {
        assert_eq!(check_capacity(1,&[hold(1,0,10,1)],hold(2,9,20,1)),Err(EconomyError::Capacity));
        assert!(check_capacity(1,&[hold(1,0,10,1)],hold(2,10,20,1)).is_ok());
        assert_eq!(check_capacity(10,&[hold(1,0,10,6)],hold(2,3,4,5)),Err(EconomyError::Capacity));
        assert_eq!(check_capacity(10,&[hold(1,0,10,6)],hold(1,10,20,1)),Err(EconomyError::Invalid));
    }
    #[test] fn charges_reserved_time_and_credits_provider_failures() {
        let a=reservation_charge(0,10800,rate(),&[interval(0,3600,Service::CustomerStopped),interval(3600,7200,Service::ProviderDown),interval(7200,10800,Service::ProviderDegraded)]).unwrap();
        assert_eq!((a.gross_minor,a.credit_minor,a.net_minor),(300,150,150));
    }
    #[test] fn unknown_missing_overlap_are_not_billable_evidence() {
        assert_eq!(reservation_charge(0,2,rate(),&[interval(0,2,Service::Unknown)]),Err(EconomyError::EvidencePending));
        assert_eq!(reservation_charge(0,2,rate(),&[]),Err(EconomyError::EvidencePending));
        assert_eq!(reservation_charge(0,3,rate(),&[interval(0,2,Service::Delivered),interval(1,3,Service::Delivered)]),Err(EconomyError::Invalid));
    }
    #[test] fn validates_balanced_nonzero_posting() {
        let a=Entry{account:1,debit_minor:10,credit_minor:0};
        let b=Entry{account:2,debit_minor:0,credit_minor:10};
        assert!(check_posting(&[a,b]).is_ok());
        assert_eq!(check_posting(&[a,Entry{credit_minor:9,..b}]),Err(EconomyError::Unbalanced));
        assert_eq!(check_posting(&[a,Entry{account:1,..b}]),Err(EconomyError::Invalid));
    }
}
