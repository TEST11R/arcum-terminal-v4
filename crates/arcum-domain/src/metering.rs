//! Pure reconciliation of already authenticated, independent meter evidence.
//! This module does not authenticate input, persist evidence, post to a ledger,
//! or authorize a payment. Callers must resolve the actors from scoped authority.

use std::collections::HashSet;

use crate::economy::{reservation_charge, Charge, EconomyError, Interval, Rate, Service};

const MAX_INTERVALS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allocation {
    pub allocation_id: u128,
    pub provider_ship: u128,
    pub customer_ship: u128,
    pub resource_id: u128,
    pub quote_id: u128,
    pub quoted_rate: Rate,
    pub start: u64,
    pub end: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeterAuthority {
    pub provider_principal: u128,
    pub customer_principal: u128,
    pub independent_meter: u128,
    pub independent_reviewer: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeterReport {
    pub evidence_id: u128,
    pub allocation: Allocation,
    pub meter: u128,
    pub reviewer: u128,
    pub start: u64,
    pub end: u64,
    pub state: Service,
    pub consumed_seconds: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReconciledReservation {
    pub allocation: Allocation,
    pub charge: Charge,
    /// Separate observation clock. It does not alter reservation pricing.
    pub consumed_seconds: u64,
}

fn independent(a: MeterAuthority) -> bool {
    let mut distinct = HashSet::new();
    [
        a.provider_principal,
        a.customer_principal,
        a.independent_meter,
        a.independent_reviewer,
    ]
    .into_iter()
    .all(|id| id != 0 && distinct.insert(id))
}

/// Accept one ordered, complete partition within the exact quoted allocation.
/// Unknown states and uncovered time block a result. Out-of-scope, overlapping,
/// duplicate, self-reported and self-reviewed evidence is never credited.
pub fn reconcile_reservation(
    allocation: Allocation,
    authority: MeterAuthority,
    reports: &[MeterReport],
) -> Result<ReconciledReservation, EconomyError> {
    if !independent(authority)
        || [
            allocation.allocation_id,
            allocation.resource_id,
            allocation.quote_id,
            allocation.provider_ship,
            allocation.customer_ship,
        ]
        .contains(&0)
        || allocation.start >= allocation.end
        || allocation.provider_ship == allocation.customer_ship
    {
        return Err(EconomyError::Invalid);
    }
    if reports.len() > MAX_INTERVALS {
        return Err(EconomyError::Limit);
    }
    let mut evidence = HashSet::with_capacity(reports.len());
    let mut intervals = Vec::with_capacity(reports.len());
    let mut consumed_seconds = 0u64;
    let mut cursor = allocation.start;
    for report in reports {
        if report.allocation != allocation
            || report.meter != authority.independent_meter
            || report.reviewer != authority.independent_reviewer
            || report.evidence_id == 0
            || !evidence.insert(report.evidence_id)
            || report.start < cursor
            || report.end <= report.start
            || report.end > allocation.end
            || report.consumed_seconds > report.end - report.start
        {
            return Err(EconomyError::Invalid);
        }
        if report.start > cursor || report.state == Service::Unknown {
            return Err(EconomyError::EvidencePending);
        }
        if !matches!(report.state, Service::Delivered | Service::ProviderDegraded)
            && report.consumed_seconds != 0
        {
            return Err(EconomyError::Invalid);
        }
        consumed_seconds = consumed_seconds
            .checked_add(report.consumed_seconds)
            .ok_or(EconomyError::Overflow)?;
        cursor = report.end;
        intervals.push(Interval {
            start: report.start,
            end: report.end,
            state: report.state,
        });
    }
    if cursor != allocation.end {
        return Err(EconomyError::EvidencePending);
    }
    let charge = reservation_charge(
        allocation.start,
        allocation.end,
        allocation.quoted_rate,
        &intervals,
    )?;
    Ok(ReconciledReservation {
        allocation,
        charge,
        consumed_seconds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allocation() -> Allocation {
        Allocation {
            allocation_id: 1,
            provider_ship: 2,
            customer_ship: 3,
            resource_id: 4,
            quote_id: 5,
            quoted_rate: Rate {
                minor_per_period: 60,
                period_seconds: 60,
                downtime_credit_bps: 10_000,
                degraded_credit_bps: 5_000,
                maintenance_credit_bps: 0,
            },
            start: 100,
            end: 160,
        }
    }

    fn authority() -> MeterAuthority {
        MeterAuthority {
            provider_principal: 11,
            customer_principal: 12,
            independent_meter: 13,
            independent_reviewer: 14,
        }
    }

    fn report(id: u128, a: u64, b: u64, state: Service, consumed: u64) -> MeterReport {
        MeterReport {
            evidence_id: id,
            allocation: allocation(),
            meter: authority().independent_meter,
            reviewer: authority().independent_reviewer,
            start: a,
            end: b,
            state,
            consumed_seconds: consumed,
        }
    }

    fn run(reports: &[MeterReport]) -> Result<ReconciledReservation, EconomyError> {
        reconcile_reservation(allocation(), authority(), reports)
    }

    #[test]
    fn independent_reports_keep_reservation_delivery_and_consumption_separate() {
        let result = run(&[
            report(1, 100, 120, Service::Delivered, 4),
            report(2, 120, 140, Service::ProviderDegraded, 6),
            report(3, 140, 160, Service::ProviderDown, 0),
        ])
        .unwrap();
        assert_eq!(result.consumed_seconds, 10);
        assert_eq!(result.charge.reserved_seconds, 60);
        assert_eq!(result.charge.delivered_seconds, 20);
        assert_eq!(result.charge.net_minor, 30);
    }

    #[test]
    fn never_accepts_provider_self_report_or_meter_self_review() {
        let full = report(1, 100, 160, Service::Delivered, 4);
        for rejected in [
            MeterReport { meter: 11, ..full },
            MeterReport {
                reviewer: 13,
                ..full
            },
            MeterReport {
                reviewer: 12,
                ..full
            },
        ] {
            assert_eq!(run(&[rejected]), Err(EconomyError::Invalid));
        }
        let invalid_roles = MeterAuthority {
            independent_meter: authority().provider_principal,
            ..authority()
        };
        assert_eq!(
            reconcile_reservation(allocation(), invalid_roles, &[full],),
            Err(EconomyError::Invalid)
        );
    }

    #[test]
    fn rejects_foreign_quote_reused_evidence_and_impossible_consumption() {
        let a = report(1, 100, 120, Service::Delivered, 1);
        let b = report(2, 120, 160, Service::Delivered, 10);
        let foreign = Allocation {
            quote_id: 6,
            ..allocation()
        };
        let substituted_rate = Allocation {
            quoted_rate: Rate {
                minor_per_period: 500,
                ..allocation().quoted_rate
            },
            ..allocation()
        };
        for rejected in [
            MeterReport {
                allocation: substituted_rate,
                ..b
            },
            MeterReport {
                allocation: foreign,
                ..b
            },
            MeterReport {
                evidence_id: 1,
                ..b
            },
            MeterReport {
                state: Service::ProviderDown,
                ..b
            },
            MeterReport {
                consumed_seconds: 41,
                ..b
            },
        ] {
            assert_eq!(run(&[a, rejected]), Err(EconomyError::Invalid));
        }
    }

    #[test]
    fn gaps_and_unknown_stay_pending_overlap_is_invalid() {
        let initial = report(1, 100, 120, Service::Delivered, 1);
        assert_eq!(run(&[initial]), Err(EconomyError::EvidencePending));
        assert_eq!(
            run(&[initial, report(2, 121, 160, Service::Delivered, 0)]),
            Err(EconomyError::EvidencePending)
        );
        assert_eq!(
            run(&[initial, report(2, 120, 160, Service::Unknown, 0)]),
            Err(EconomyError::EvidencePending)
        );
        assert_eq!(
            run(&[initial, report(2, 119, 160, Service::Delivered, 0)]),
            Err(EconomyError::Invalid)
        );
    }
}
