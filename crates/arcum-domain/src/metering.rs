//! Verify and reconcile independent meter evidence against current pinned keys.
//! Callers must resolve the actors and keys from scoped authority. This module
//! does not enroll keys, persist evidence, post to a ledger, or authorize payment.

use std::collections::HashSet;

use ed25519_dalek::{Signature, VerifyingKey};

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
fn reconcile_reservation(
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

/// Enrollment keys resolved from current trusted authority, not from a report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeterSigningKeys {
    pub meter_key: [u8; 32],
    pub meter_epoch: u64,
    pub reviewer_key: [u8; 32],
    pub reviewer_epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedMeterReport {
    pub report: MeterReport,
    pub meter_signature: [u8; 64],
    pub reviewer_signature: [u8; 64],
}

/// Fixed-width, big-endian V1 signing transcript; no serialization-dependent IDs.
pub fn meter_report_bytes(report: &MeterReport, meter_epoch: u64, reviewer_epoch: u64) -> Vec<u8> {
    let a = report.allocation;
    let rate = a.quoted_rate;
    let mut bytes = b"arcum/meter-report/v1\0".to_vec();
    for v in [
        report.evidence_id,
        a.allocation_id,
        a.provider_ship,
        a.customer_ship,
        a.resource_id,
        a.quote_id,
        report.meter,
        report.reviewer,
    ] {
        bytes.extend(v.to_be_bytes());
    }
    for v in [
        a.start,
        a.end,
        rate.minor_per_period,
        rate.period_seconds,
        report.start,
        report.end,
        report.consumed_seconds,
        meter_epoch,
        reviewer_epoch,
    ] {
        bytes.extend(v.to_be_bytes());
    }
    for v in [
        rate.downtime_credit_bps,
        rate.degraded_credit_bps,
        rate.maintenance_credit_bps,
    ] {
        bytes.extend(v.to_be_bytes());
    }
    bytes.push(match report.state {
        Service::Delivered => 1,
        Service::ProviderDown => 2,
        Service::ProviderDegraded => 3,
        Service::CustomerStopped => 4,
        Service::PlannedMaintenance => 5,
        Service::Unknown => 6,
    });
    bytes
}

/// The reviewer attests the exact report and the meter's exact signature.
pub fn meter_review_bytes(
    report: &MeterReport,
    meter_epoch: u64,
    reviewer_epoch: u64,
    meter_signature: &[u8; 64],
) -> Vec<u8> {
    let mut bytes = b"arcum/meter-review/v1\0".to_vec();
    bytes.extend(meter_report_bytes(report, meter_epoch, reviewer_epoch));
    bytes.extend(meter_signature);
    bytes
}

/// Verify exact roster keys and both signatures before returning a quote result.
/// This does not enroll the keys, persist replay state, post or authorize payment.
pub fn reconcile_signed_reservation(
    allocation: Allocation,
    authority: MeterAuthority,
    keys: MeterSigningKeys,
    reports: &[SignedMeterReport],
) -> Result<ReconciledReservation, EconomyError> {
    if reports.len() > MAX_INTERVALS {
        return Err(EconomyError::Limit);
    }
    if !independent(authority) || keys.meter_epoch == 0 || keys.reviewer_epoch == 0 {
        return Err(EconomyError::Invalid);
    }
    let meter = VerifyingKey::from_bytes(&keys.meter_key).map_err(|_| EconomyError::Invalid)?;
    let reviewer =
        VerifyingKey::from_bytes(&keys.reviewer_key).map_err(|_| EconomyError::Invalid)?;
    if meter.is_weak() || reviewer.is_weak() || meter == reviewer {
        return Err(EconomyError::Invalid);
    }
    let mut verified = Vec::with_capacity(reports.len());
    for signed in reports {
        let report = signed.report;
        if report.allocation != allocation
            || report.meter != authority.independent_meter
            || report.reviewer != authority.independent_reviewer
        {
            return Err(EconomyError::Invalid);
        }
        let frame = meter_report_bytes(&report, keys.meter_epoch, keys.reviewer_epoch);
        meter
            .verify_strict(&frame, &Signature::from_bytes(&signed.meter_signature))
            .map_err(|_| EconomyError::Invalid)?;
        let review = meter_review_bytes(
            &report,
            keys.meter_epoch,
            keys.reviewer_epoch,
            &signed.meter_signature,
        );
        reviewer
            .verify_strict(&review, &Signature::from_bytes(&signed.reviewer_signature))
            .map_err(|_| EconomyError::Invalid)?;
        verified.push(report);
    }
    reconcile_reservation(allocation, authority, &verified)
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

#[cfg(test)]
mod signature_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn case() -> (
        Allocation,
        MeterAuthority,
        MeterSigningKeys,
        SignedMeterReport,
    ) {
        let allocation = Allocation {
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
        };
        let authority = MeterAuthority {
            provider_principal: 11,
            customer_principal: 12,
            independent_meter: 13,
            independent_reviewer: 14,
        };
        let meter = SigningKey::from_bytes(&[19; 32]);
        let reviewer = SigningKey::from_bytes(&[23; 32]);
        let keys = MeterSigningKeys {
            meter_key: meter.verifying_key().to_bytes(),
            meter_epoch: 3,
            reviewer_key: reviewer.verifying_key().to_bytes(),
            reviewer_epoch: 4,
        };
        let report = MeterReport {
            evidence_id: 20,
            allocation,
            meter: 13,
            reviewer: 14,
            start: 100,
            end: 160,
            state: Service::Delivered,
            consumed_seconds: 20,
        };
        let meter_signature = meter.sign(&meter_report_bytes(&report, 3, 4)).to_bytes();
        let reviewer_signature = reviewer
            .sign(&meter_review_bytes(&report, 3, 4, &meter_signature))
            .to_bytes();
        (
            allocation,
            authority,
            keys,
            SignedMeterReport {
                report,
                meter_signature,
                reviewer_signature,
            },
        )
    }

    #[test]
    fn report_transcript_matches_independent_v1_vector() {
        use sha2::{Digest, Sha256};

        let (_, _, _, s) = case();
        let frame = meter_report_bytes(&s.report, 3, 4);
        assert_eq!(frame.len(), 229);
        assert_eq!(
            hex::encode(Sha256::digest(&frame)),
            "3b61b4c234cd741561c4d6680d8fb705bb493358f3384236e12d48a65e01e6d1"
        );
        let review = meter_review_bytes(&s.report, 3, 4, &s.meter_signature);
        assert!(review.starts_with(b"arcum/meter-review/v1\0"));
        assert!(review.ends_with(&s.meter_signature));
    }

    #[test]
    fn two_valid_signatures_reconcile_exact_evidence() {
        let (a, r, k, s) = case();
        let got = reconcile_signed_reservation(a, r, k, &[s]).unwrap();
        assert_eq!(got.charge.net_minor, 60);
        assert_eq!(got.consumed_seconds, 20);
    }

    #[test]
    fn substituted_verdict_interval_or_quoted_price_fails() {
        let (a, r, k, s) = case();
        for edit in [
            MeterReport {
                state: Service::ProviderDegraded,
                ..s.report
            },
            MeterReport {
                consumed_seconds: 21,
                ..s.report
            },
            MeterReport {
                end: 159,
                ..s.report
            },
        ] {
            assert_eq!(
                reconcile_signed_reservation(a, r, k, &[SignedMeterReport { report: edit, ..s }]),
                Err(EconomyError::Invalid)
            );
        }
        let repriced = Allocation {
            quoted_rate: Rate {
                minor_per_period: 600,
                ..a.quoted_rate
            },
            ..a
        };
        let rewritten = SignedMeterReport {
            report: MeterReport {
                allocation: repriced,
                ..s.report
            },
            ..s
        };
        assert_eq!(
            reconcile_signed_reservation(repriced, r, k, &[rewritten]),
            Err(EconomyError::Invalid)
        );
    }

    #[test]
    fn wrong_signer_shared_key_or_rotated_epoch_fails() {
        let (a, r, k, s) = case();
        for keys in [
            MeterSigningKeys {
                reviewer_key: k.meter_key,
                ..k
            },
            MeterSigningKeys {
                meter_key: SigningKey::from_bytes(&[24; 32]).verifying_key().to_bytes(),
                ..k
            },
            MeterSigningKeys {
                reviewer_epoch: 5,
                ..k
            },
            MeterSigningKeys {
                meter_epoch: 4,
                ..k
            },
        ] {
            assert_eq!(
                reconcile_signed_reservation(a, r, keys, &[s]),
                Err(EconomyError::Invalid)
            );
        }
        let swapped = SignedMeterReport {
            reviewer_signature: s.meter_signature,
            ..s
        };
        assert_eq!(
            reconcile_signed_reservation(a, r, k, &[swapped]),
            Err(EconomyError::Invalid)
        );
    }
}
