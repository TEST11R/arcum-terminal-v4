//! Authenticated inventory observation format. Verification is not ingestion.
//!
//! Callers must resolve a currently active inventory-only verifying key from
//! trusted server state and commit the returned cursor transition plus the
//! observation atomically. This module does not mint keys or send requests.

use std::num::NonZeroU64;

use ed25519_dalek::{Signature, VerifyingKey};
use uuid::Uuid;

const DOMAIN: &[u8] = b"arcum-terminal/connector-inventory/v1\0";
pub const INVENTORY_SAMPLE_BYTES: usize = DOMAIN.len() + 16 + 16 + 8 * 5 + 1;
pub const MAX_SAMPLE_LIFETIME_SECS: u64 = 120;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TelemetryScope {
    pub tenant_id: Uuid,
    pub server_id: Uuid,
    pub key_epoch: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum InventoryMetric {
    Heartbeat = 1,
    UptimeSeconds = 2,
    AvailableMemoryKib = 3,
    PackageCount = 4,
    ServiceUnitFileCount = 5,
}

impl InventoryMetric {
    fn from_tag(tag: u8) -> Result<Self, InventoryError> {
        match tag {
            1 => Ok(Self::Heartbeat),
            2 => Ok(Self::UptimeSeconds),
            3 => Ok(Self::AvailableMemoryKib),
            4 => Ok(Self::PackageCount),
            5 => Ok(Self::ServiceUnitFileCount),
            _ => Err(InventoryError::Metric),
        }
    }

    fn validate(self, value: u64) -> Result<(), InventoryError> {
        if value > i64::MAX as u64 || (self == Self::Heartbeat && value != 1) {
            return Err(InventoryError::Value);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InventorySample {
    pub scope: TelemetryScope,
    pub sequence: NonZeroU64,
    /// Observation timestamp in Unix seconds; future timestamps are refused.
    pub observed_unix: u64,
    /// Exclusive upper bound in Unix seconds.
    pub expires_unix: u64,
    pub metric: InventoryMetric,
    pub value: u64,
}

impl InventorySample {
    fn validate_shape(self) -> Result<(), InventoryError> {
        if self.scope.tenant_id.is_nil() || self.scope.server_id.is_nil() {
            return Err(InventoryError::Scope);
        }
        if self.observed_unix == 0
            || self.expires_unix <= self.observed_unix
            || self.expires_unix - self.observed_unix > MAX_SAMPLE_LIFETIME_SECS
        {
            return Err(InventoryError::Time);
        }
        self.metric.validate(self.value)
    }

    /// Domain followed by tenant UUID bytes, server UUID bytes, key epoch,
    /// sequence, observed time, expiry, metric tag and value. All integers are
    /// fixed-width unsigned big-endian, except the one-byte metric tag.
    pub fn canonical_bytes(self) -> Result<[u8; INVENTORY_SAMPLE_BYTES], InventoryError> {
        self.validate_shape()?;
        let mut out = [0; INVENTORY_SAMPLE_BYTES];
        let mut offset = 0;
        for piece in [
            DOMAIN,
            self.scope.tenant_id.as_bytes(),
            self.scope.server_id.as_bytes(),
            &self.scope.key_epoch.get().to_be_bytes(),
            &self.sequence.get().to_be_bytes(),
            &self.observed_unix.to_be_bytes(),
            &self.expires_unix.to_be_bytes(),
            &[self.metric as u8],
            &self.value.to_be_bytes(),
        ] {
            out[offset..offset + piece.len()].copy_from_slice(piece);
            offset += piece.len();
        }
        Ok(out)
    }
}

/// Expected identity and active key resolved from trusted enrollment and
/// current policy, never from a submitted frame. Use a dedicated inventory
/// key: this module makes no assertion that an input key has separate custody.
pub struct InventoryVerificationPin {
    pub scope: TelemetryScope,
    pub public_key: [u8; 32],
    /// Derived from current server capabilities, not from signed input.
    pub policy: InventoryMetricPolicy,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InventoryMetricPolicy {
    pub package_count: bool,
    pub service_unit_file_count: bool,
}

impl InventoryMetricPolicy {
    fn permits(self, metric: InventoryMetric) -> bool {
        match metric {
            InventoryMetric::PackageCount => self.package_count,
            InventoryMetric::ServiceUnitFileCount => self.service_unit_file_count,
            _ => true,
        }
    }
}

#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum InventoryError {
    #[error("inventory sample has invalid canonical encoding")]
    Format,
    #[error("inventory tenant, server, or key epoch does not match")]
    Scope,
    #[error("inventory sample uses an unsupported metric tag")]
    Metric,
    #[error("current inventory policy denies this metric")]
    Capability,
    #[error("inventory metric value is invalid")]
    Value,
    #[error("inventory observation expired, future-dated, or has invalid validity")]
    Time,
    #[error("inventory signature is not valid under the pinned key")]
    Signature,
    #[error("inventory sequence is repeated, skipped, or exhausted")]
    Sequence,
}

/// Evidence of verification under one exact input cursor, not a spent receipt.
/// Only expose this observation after persistent CAS and append both succeed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedInventorySample {
    sample: InventorySample,
    previous: Option<NonZeroU64>,
}

impl VerifiedInventorySample {
    pub fn sample(self) -> InventorySample {
        self.sample
    }

    pub fn cursor_transition(self) -> (Option<NonZeroU64>, NonZeroU64) {
        (self.previous, self.sample.sequence)
    }
}

/// `previous` must be the server-side durable watermark for the pinned
/// tenant/server epoch, not caller data. The first sequence is 1 and gaps
/// fail closed. Callers must recheck scope/policy under the persistence fence.
pub fn verify_inventory_sample(
    pin: &InventoryVerificationPin,
    canonical: &[u8],
    signature: &[u8; 64],
    now_unix: u64,
    previous: Option<NonZeroU64>,
) -> Result<VerifiedInventorySample, InventoryError> {
    let sample = decode(canonical)?;
    if sample.scope != pin.scope {
        return Err(InventoryError::Scope);
    }
    let key = VerifyingKey::from_bytes(&pin.public_key).map_err(|_| InventoryError::Signature)?;
    key.verify_strict(canonical, &Signature::from_bytes(signature))
        .map_err(|_| InventoryError::Signature)?;
    if !pin.policy.permits(sample.metric) {
        return Err(InventoryError::Capability);
    }
    if now_unix < sample.observed_unix || now_unix >= sample.expires_unix {
        return Err(InventoryError::Time);
    }
    let expected = match previous {
        None => 1,
        Some(last) => last.get().checked_add(1).ok_or(InventoryError::Sequence)?,
    };
    if sample.sequence.get() != expected {
        return Err(InventoryError::Sequence);
    }
    Ok(VerifiedInventorySample { sample, previous })
}

fn decode(canonical: &[u8]) -> Result<InventorySample, InventoryError> {
    if canonical.len() != INVENTORY_SAMPLE_BYTES || !canonical.starts_with(DOMAIN) {
        return Err(InventoryError::Format);
    }
    let mut input = &canonical[DOMAIN.len()..];
    let sample = InventorySample {
        scope: TelemetryScope {
            tenant_id: Uuid::from_bytes(take(&mut input)?),
            server_id: Uuid::from_bytes(take(&mut input)?),
            key_epoch: NonZeroU64::new(u64::from_be_bytes(take(&mut input)?))
                .ok_or(InventoryError::Scope)?,
        },
        sequence: NonZeroU64::new(u64::from_be_bytes(take(&mut input)?))
            .ok_or(InventoryError::Sequence)?,
        observed_unix: u64::from_be_bytes(take(&mut input)?),
        expires_unix: u64::from_be_bytes(take(&mut input)?),
        metric: InventoryMetric::from_tag(take::<1>(&mut input)?[0])?,
        value: u64::from_be_bytes(take(&mut input)?),
    };
    if !input.is_empty() {
        return Err(InventoryError::Format);
    }
    sample.validate_shape()?;
    Ok(sample)
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], InventoryError> {
    let (head, rest) = input.split_at_checked(N).ok_or(InventoryError::Format)?;
    *input = rest;
    head.try_into().map_err(|_| InventoryError::Format)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn n(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }

    fn fixture() -> (InventorySample, InventoryVerificationPin, SigningKey) {
        let scope = TelemetryScope {
            tenant_id: Uuid::from_bytes([1; 16]),
            server_id: Uuid::from_bytes([2; 16]),
            key_epoch: n(3),
        };
        let key = SigningKey::from_bytes(&[4; 32]);
        let pin = InventoryVerificationPin {
            scope,
            public_key: key.verifying_key().to_bytes(),
            policy: InventoryMetricPolicy {
                package_count: true,
                service_unit_file_count: true,
            },
        };
        let sample = InventorySample {
            scope,
            sequence: n(1),
            observed_unix: 1000,
            expires_unix: 1120,
            metric: InventoryMetric::Heartbeat,
            value: 1,
        };
        (sample, pin, key)
    }

    #[test]
    fn canonical_bytes_are_exact_and_allowlisted_metrics_round_trip() {
        let (mut sample, pin, key) = fixture();
        let bytes = sample.canonical_bytes().unwrap();
        let between = bytes[DOMAIN.len()..].to_vec();
        assert_eq!(&between[..32], &[[1u8; 16], [2u8; 16]].concat());
        assert_eq!(
            &between[32..48],
            &[3u64.to_be_bytes(), 1u64.to_be_bytes()].concat()
        );
        assert_eq!(
            &between[48..64],
            &[1000u64.to_be_bytes(), 1120u64.to_be_bytes()].concat()
        );
        assert_eq!(between[64], 1);
        assert_eq!(&between[65..], &1u64.to_be_bytes());
        for metric in [
            InventoryMetric::Heartbeat,
            InventoryMetric::UptimeSeconds,
            InventoryMetric::AvailableMemoryKib,
            InventoryMetric::PackageCount,
            InventoryMetric::ServiceUnitFileCount,
        ] {
            sample.metric = metric;
            let bytes = sample.canonical_bytes().unwrap();
            let sig = key.sign(&bytes).to_bytes();
            let verified = verify_inventory_sample(&pin, &bytes, &sig, 1000, None).unwrap();
            assert_eq!(verified.sample(), sample);
            assert_eq!(verified.cursor_transition(), (None, n(1)));
        }
    }

    #[test]
    fn pinned_tenant_server_epoch_and_key_cannot_be_substituted() {
        let (sample, mut pin, key) = fixture();
        let bytes = sample.canonical_bytes().unwrap();
        let sig = key.sign(&bytes).to_bytes();
        for scope in [
            TelemetryScope {
                tenant_id: Uuid::from_bytes([11; 16]),
                ..sample.scope
            },
            TelemetryScope {
                server_id: Uuid::from_bytes([12; 16]),
                ..sample.scope
            },
            TelemetryScope {
                key_epoch: n(4),
                ..sample.scope
            },
        ] {
            pin.scope = scope;
            assert_eq!(
                verify_inventory_sample(&pin, &bytes, &sig, 1000, None),
                Err(InventoryError::Scope)
            );
        }
        pin.scope = sample.scope;
        pin.public_key = SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes();
        assert_eq!(
            verify_inventory_sample(&pin, &bytes, &sig, 1000, None),
            Err(InventoryError::Signature)
        );
    }

    #[test]
    fn signature_binds_value_and_domain_and_rejects_malformed_frames() {
        let (mut sample, pin, key) = fixture();
        sample.metric = InventoryMetric::PackageCount;
        let mut bytes = sample.canonical_bytes().unwrap();
        let sig = key.sign(&bytes).to_bytes();
        bytes[INVENTORY_SAMPLE_BYTES - 1] ^= 1;
        assert_eq!(
            verify_inventory_sample(&pin, &bytes, &sig, 1000, None),
            Err(InventoryError::Signature)
        );
        let mut bad = bytes;
        bad[0] ^= 1;
        assert_eq!(
            verify_inventory_sample(&pin, &bad, &key.sign(&bad).to_bytes(), 1000, None),
            Err(InventoryError::Format)
        );
        let mut unknown = bytes;
        unknown[INVENTORY_SAMPLE_BYTES - 9] = 6;
        assert_eq!(
            verify_inventory_sample(&pin, &unknown, &key.sign(&unknown).to_bytes(), 1000, None),
            Err(InventoryError::Metric)
        );
        assert_eq!(
            verify_inventory_sample(&pin, &bytes[..bytes.len() - 1], &sig, 1000, None),
            Err(InventoryError::Format)
        );
        assert_eq!(
            verify_inventory_sample(&pin, &[bytes.as_slice(), &[0]].concat(), &sig, 1000, None),
            Err(InventoryError::Format)
        );
        assert_eq!(
            InventorySample {
                metric: InventoryMetric::Heartbeat,
                value: 0,
                ..sample
            }
            .canonical_bytes(),
            Err(InventoryError::Value)
        );
        assert_eq!(
            InventorySample {
                value: u64::MAX,
                ..sample
            }
            .canonical_bytes(),
            Err(InventoryError::Value)
        );
    }

    #[test]
    fn rejects_future_expired_and_long_lived_samples() {
        let (sample, pin, key) = fixture();
        let bytes = sample.canonical_bytes().unwrap();
        let sig = key.sign(&bytes).to_bytes();
        for now in [
            0,
            sample.observed_unix - 1,
            sample.expires_unix,
            sample.expires_unix + 1,
        ] {
            assert_eq!(
                verify_inventory_sample(&pin, &bytes, &sig, now, None),
                Err(InventoryError::Time)
            );
        }
        assert!(verify_inventory_sample(&pin, &bytes, &sig, sample.expires_unix - 1, None).is_ok());
        for expiry in [
            sample.observed_unix,
            sample.observed_unix + MAX_SAMPLE_LIFETIME_SECS + 1,
        ] {
            assert_eq!(
                InventorySample {
                    expires_unix: expiry,
                    ..sample
                }
                .canonical_bytes(),
                Err(InventoryError::Time)
            );
        }
    }

    #[test]
    fn current_metric_permissions_narrow_authenticated_input() {
        let (mut sample, mut pin, key) = fixture();
        pin.policy = InventoryMetricPolicy::default();
        sample.metric = InventoryMetric::PackageCount;
        let package = sample.canonical_bytes().unwrap();
        let sig = key.sign(&package).to_bytes();
        assert_eq!(
            verify_inventory_sample(&pin, &package, &sig, 1000, None),
            Err(InventoryError::Capability)
        );
        pin.policy.package_count = true;
        assert!(verify_inventory_sample(&pin, &package, &sig, 1000, None).is_ok());
        sample.metric = InventoryMetric::ServiceUnitFileCount;
        let service = sample.canonical_bytes().unwrap();
        assert_eq!(
            verify_inventory_sample(&pin, &service, &key.sign(&service).to_bytes(), 1000, None),
            Err(InventoryError::Capability)
        );
    }

    #[test]
    fn contiguous_replay_policy_returns_exact_persistence_watermark() {
        let (mut sample, pin, key) = fixture();
        let verify = |sample: InventorySample, previous| {
            let bytes = sample.canonical_bytes().unwrap();
            verify_inventory_sample(&pin, &bytes, &key.sign(&bytes).to_bytes(), 1000, previous)
        };
        assert_eq!(verify(sample, Some(n(1))), Err(InventoryError::Sequence));
        sample.sequence = n(2);
        assert_eq!(verify(sample, None), Err(InventoryError::Sequence));
        assert_eq!(
            verify(sample, Some(n(1))).unwrap().cursor_transition(),
            (Some(n(1)), n(2))
        );
        assert_eq!(
            verify(sample, Some(n(u64::MAX))),
            Err(InventoryError::Sequence)
        );
        sample.sequence = n(4);
        assert_eq!(verify(sample, Some(n(2))), Err(InventoryError::Sequence));
    }
}
