//! Native Administration laboratory records. MAPT-056/061/064/068/072.
//! All operations use pinned libssdb, exact scopes and native CAS. Cross-RACK
//! grant checks are not atomic with target writes; writers stay internal.
use super::*;
use arcum_domain::{
    administration::{Action, Grant, Module},
    finance::{self, Dispute, ReviewGrant, ReviewState},
    inventory::ResourceType,
    metering::{self, Allocation, MeterAuthority, MeterSigningKeys, SignedMeterReport},
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedGrant {
    grant: Grant,
    signature: Vec<u8>,
}
#[derive(Clone)]
pub struct AdminAuthority {
    rack: Rack,
    issuer: [u8; 32],
}
/// Opaque native grant snapshot, not a transferable bearer or execution lease.
#[derive(Clone)]
pub struct Permit {
    grant: Grant,
}
impl Permit {
    pub fn grant(&self) -> &Grant {
        &self.grant
    }
}
/// Display-only collection bound to one native Administration RACK fence.
/// This is not a permit and cannot authorize an operation or write.
/// A caller must finish it after checking its separate current session.
pub struct ReadGrantSnapshot<'a> {
    auth: &'a AdminAuthority,
    fence: Fence,
    grants: Vec<Grant>,
}
impl ReadGrantSnapshot<'_> {
    pub fn finish(self, now: u64) -> Result<Vec<Grant>, StoreError> {
        finish_read_grants(self.grants, now, || self.auth.rack.check(&self.fence))
    }
}

const MAX_READ_GRANTS: usize = 64;

fn collect_read_grants(
    operator: Uuid,
    scope: ScopeKey,
    ids: &[Uuid],
    now: u64,
    first_only: bool,
    mut read: impl FnMut(Uuid) -> Result<Option<Grant>, StoreError>,
) -> Result<Vec<Grant>, StoreError> {
    if operator.is_nil()
        || scope.purpose != Purpose::Platform
        || ids.len() > MAX_READ_GRANTS
        || ids.iter().any(Uuid::is_nil)
        || ids.iter().collect::<std::collections::HashSet<_>>().len() != ids.len()
    {
        return Err(StoreError::Denied);
    }
    let mut grants = Vec::new();
    for &id in ids {
        // Preserve omission of a denied/missing grant. A storage conflict or
        // decode/transport failure cannot yield a partial display snapshot.
        let g = match read(id) {
            Ok(Some(g)) => g,
            Ok(None) | Err(StoreError::Denied) => continue,
            Err(e) => return Err(e),
        };
        if g.id != id {
            return Err(StoreError::Decode);
        }
        if g.allows(
            operator,
            scope.tenant,
            scope.policy_revision,
            g.module,
            Action::Read,
            g.subject,
            g.object,
            now,
        ) {
            grants.push(g);
            if first_only {
                break;
            }
        }
    }
    Ok(grants)
}

fn finish_read_grants(
    mut grants: Vec<Grant>,
    now: u64,
    check: impl FnOnce() -> Result<(), StoreError>,
) -> Result<Vec<Grant>, StoreError> {
    // Require one current native fence for the whole returned read set, even
    // an empty set. No mixed grant revisions, partial reply or retry.
    check()?;
    grants.retain(|g| now < g.expires);
    Ok(grants)
}

impl AdminAuthority {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
        issuer: [u8; 32],
    ) -> Result<Self, StoreError> {
        if issuer == [0; 32] {
            return Err(StoreError::Denied);
        }
        Ok(Self {
            rack: Rack::open_initialized(registry, scope, connection, Purpose::Platform)?,
            issuer,
        })
    }
    fn verify(&self, s: &SignedGrant) -> Result<(), StoreError> {
        let g = &s.grant;
        if !g.valid()
            || g.platform != self.rack.scope.tenant
            || g.policy_revision != self.rack.scope.policy_revision
        {
            return Err(StoreError::Denied);
        }
        let sig = s
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Decode)?;
        arcum_domain::verify_execution_outcome(&self.issuer, &g.signing_bytes(), &sig)
            .map_err(|_| StoreError::Denied)
    }
    fn read(&self, f: &Fence, id: Uuid) -> Result<Option<Record<SignedGrant>>, StoreError> {
        let r = self
            .rack
            .get::<SignedGrant>(f, &format!("@admin-grant/{id}"), "ADMIN_GRANT")?;
        if let Some(r) = &r {
            self.verify(&r.value)?;
            if r.value.grant.id != id || r.value.grant.revision != r.rev {
                return Err(StoreError::Decode);
            }
        }
        Ok(r)
    }
    /// Offline independently signed issuance/revocation only. Identity,
    /// action and target cannot change in place. Revoked IDs never reopen.
    pub fn install_grant(
        &self,
        grant: Grant,
        signature: [u8; 64],
        now: u64,
    ) -> Result<(), StoreError> {
        let signed = SignedGrant {
            grant,
            signature: signature.to_vec(),
        };
        self.verify(&signed)?;
        let g = &signed.grant;
        let f = self.rack.fence()?;
        let old = self.read(&f, g.id)?;
        if let Some(r) = &old {
            if r.value == signed {
                self.rack.check(&f)?;
                return Ok(());
            }
            let prior = &r.value.grant;
            if !prior.active
                || g.active
                || prior.revision.checked_add(1) != Some(g.revision)
                || prior.operator != g.operator
                || prior.module != g.module
                || prior.action != g.action
                || prior.subject != g.subject
                || prior.object != g.object
                || prior.expires != g.expires
            {
                return Err(StoreError::Denied);
            }
        } else if !g.active || g.revision != 1 || now >= g.expires {
            return Err(StoreError::Denied);
        }
        let row = Row::new(
            self.rack.scope,
            format!("@admin-grant/{}", g.id),
            "ADMIN_GRANT",
            &signed,
            g.revision,
        )?;
        let event = Row::new(
            self.rack.scope,
            format!("@admin-grant-event/{}/{}", g.id, g.revision),
            "ADMIN_GRANT_EVENT",
            &signed,
            g.revision,
        )?;
        match old {
            Some(r) => self
                .rack
                .commit(&f, vec![(r.row, r.version, row)], vec![event]),
            None => self.rack.commit(&f, vec![], vec![row, event]),
        }
    }
    pub fn authorize(&self, operator: Uuid, id: Uuid, now: u64) -> Result<Permit, StoreError> {
        let f = self.rack.fence()?;
        let g = self.read(&f, id)?.ok_or(StoreError::Denied)?.value.grant;
        if !g.allows(
            operator,
            self.rack.scope.tenant,
            self.rack.scope.policy_revision,
            g.module,
            g.action,
            g.subject,
            g.object,
            now,
        ) {
            return Err(StoreError::Denied);
        }
        self.rack.check(&f)?;
        Ok(Permit { grant: g })
    }
    /// Read only the session's bounded exact grant IDs under one fence.
    /// `first_only` limits login discovery to the first matching Read grant.
    /// No raw row, signature, RACK key or new authority is exposed.
    pub fn read_grant_snapshot(
        &self,
        operator: Uuid,
        ids: &[Uuid],
        now: u64,
        first_only: bool,
    ) -> Result<ReadGrantSnapshot<'_>, StoreError> {
        let fence = self.rack.fence()?;
        let grants = collect_read_grants(operator, self.rack.scope, ids, now, first_only, |id| {
            self.read(&fence, id).map(|r| r.map(|r| r.value.grant))
        })?;
        Ok(ReadGrantSnapshot {
            auth: self,
            fence,
            grants,
        })
    }
    pub fn revalidate(&self, p: &Permit, now: u64) -> Result<(), StoreError> {
        if self.authorize(p.grant.operator, p.grant.id, now)?.grant != p.grant {
            return Err(StoreError::Denied);
        }
        Ok(())
    }
}
pub(super) fn allowed(
    auth: &AdminAuthority,
    p: &Permit,
    module: Module,
    action: Action,
    subject: Uuid,
    object: Uuid,
    now: u64,
) -> Result<(), StoreError> {
    auth.revalidate(p, now)?;
    let g = &p.grant;
    if !g.allows(
        g.operator,
        auth.rack.scope.tenant,
        auth.rack.scope.policy_revision,
        module,
        action,
        subject,
        object,
        now,
    ) {
        return Err(StoreError::Denied);
    }
    Ok(())
}
pub(super) fn compatible(auth: &AdminAuthority, rack: &Rack) -> Result<(), StoreError> {
    if rack.scope.tenant != auth.rack.scope.tenant
        || rack.scope.policy_revision != auth.rack.scope.policy_revision
    {
        return Err(StoreError::Denied);
    }
    Ok(())
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShipDirectory {
    pub ship: Uuid,
    pub active: bool,
    pub provider: bool,
    pub revision: u64,
    pub verified_at: u64,
}
fn validate_directory_projection(
    value: &ShipDirectory,
    id: Uuid,
    rev: u64,
    now: u64,
) -> Result<(), StoreError> {
    if value.ship != id
        || value.revision != rev
        || rev == 0
        || value.verified_at == 0
        || value.verified_at > now
    {
        return Err(StoreError::Decode);
    }
    Ok(())
}
impl AdminAuthority {
    /// Only independent verified directory metadata, never Ship content or
    /// a user-supplied membership list. Record grant names this exact Ship.
    pub fn directory(
        &self,
        p: &Permit,
        v: ShipDirectory,
        independent_registration_verified: bool,
        now: u64,
    ) -> Result<(), StoreError> {
        allowed(
            self,
            p,
            Module::ShipManager,
            Action::Record,
            v.ship,
            v.ship,
            now,
        )?;
        if !independent_registration_verified || v.verified_at == 0 || v.verified_at > now {
            return Err(StoreError::Denied);
        }
        let f = self.rack.fence()?;
        if self
            .read(&f, p.grant.id)?
            .is_none_or(|r| r.value.grant != p.grant)
        {
            return Err(StoreError::Denied);
        }
        let key = format!("@ship-directory/{}", v.ship);
        let old = self.rack.get::<ShipDirectory>(&f, &key, "SHIP_DIRECTORY")?;
        if let Some(r) = &old {
            validate_directory_projection(&r.value, v.ship, r.rev, now)?;
            if r.value == v {
                self.rack.check(&f)?;
                return Ok(());
            }
            if r.rev.checked_add(1) != Some(v.revision) || v.verified_at < r.value.verified_at {
                return Err(StoreError::Conflict);
            }
        } else if v.revision != 1 {
            return Err(StoreError::Conflict);
        }
        let row = Row::new(self.rack.scope, key, "SHIP_DIRECTORY", &v, v.revision)?;
        match old {
            Some(r) => self.rack.commit(&f, vec![(r.row, r.version, row)], vec![]),
            None => self.rack.commit(&f, vec![], vec![row]),
        }
    }
    pub fn read_directory(&self, p: &Permit, now: u64) -> Result<ShipDirectory, StoreError> {
        let id = p.grant.subject;
        allowed(self, p, Module::ShipManager, Action::Read, id, id, now)?;
        let f = self.rack.fence()?;
        let r = self
            .rack
            .get::<ShipDirectory>(&f, &format!("@ship-directory/{id}"), "SHIP_DIRECTORY")?
            .ok_or(StoreError::Missing)?;
        validate_directory_projection(&r.value, id, r.rev, now)?;
        self.rack.check(&f)?;
        self.revalidate(p, now)?;
        Ok(r.value)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    pub id: Uuid,
    pub provider: Uuid,
    pub resource: Uuid,
    pub resource_type: ResourceType,
    pub verifier: Uuid,
    pub reviewer: Uuid,
    pub passed: bool,
    pub measured_at: u64,
    pub expires: u64,
    pub evidence: [u8; 32],
}
impl Verification {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut b = b"arcum-v4/resource-verification/v1\0".to_vec();
        for id in [
            self.id,
            self.provider,
            self.resource,
            self.verifier,
            self.reviewer,
        ] {
            b.extend_from_slice(id.as_bytes());
        }
        b.extend_from_slice(&(self.resource_type.id.len() as u64).to_be_bytes());
        b.extend_from_slice(self.resource_type.id.as_bytes());
        for n in [
            u64::from(self.resource_type.version),
            self.measured_at,
            self.expires,
        ] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        b.push(u8::from(self.passed));
        b.extend_from_slice(&self.evidence);
        b
    }
}
#[derive(Clone, Debug)]
pub struct VerificationKeys {
    pub verifier: Uuid,
    pub reviewer: Uuid,
    pub verifier_key: [u8; 32],
    pub reviewer_key: [u8; 32],
    pub expires: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attestation {
    verification: Verification,
    verifier_key: [u8; 32],
    reviewer_key: [u8; 32],
    verifier_signature: Vec<u8>,
    reviewer_signature: Vec<u8>,
    key_expires: u64,
}
// Historical readback still exposes expired evidence as evidence, never
// current authority. Enforce the same intrinsic identity/measurement metadata
// as the original writer without requiring a currently active signer roster.
fn valid_verification_metadata(v: &Verification, now: u64) -> bool {
    v.verifier != v.reviewer
        && v.verifier != v.provider
        && v.reviewer != v.provider
        && [v.id, v.provider, v.resource, v.verifier, v.reviewer]
            .iter()
            .all(|id| !id.is_nil())
        && !v.resource_type.id.is_empty()
        && v.resource_type.id.len() <= 64
        && v.resource_type.version != 0
        && v.evidence != [0; 32]
        && v.measured_at <= now
        && v.measured_at < v.expires
}
impl Attestation {
    fn verify(&self, now: u64) -> Result<(), StoreError> {
        let v = &self.verification;
        if !valid_verification_metadata(v, now)
            || self.verifier_key == self.reviewer_key
            || v.expires > self.key_expires
        {
            return Err(StoreError::Decode);
        }
        let bytes = v.signing_bytes();
        let a = self
            .verifier_signature
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Decode)?;
        let b = self
            .reviewer_signature
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Decode)?;
        arcum_domain::verify_execution_outcome(&self.verifier_key, &bytes, &a)
            .map_err(|_| StoreError::Denied)?;
        let mut reviewed = b"arcum-v4/verification-review/v1\0".to_vec();
        reviewed.extend_from_slice(&bytes);
        reviewed.extend_from_slice(&a);
        arcum_domain::verify_execution_outcome(&self.reviewer_key, &reviewed, &b)
            .map_err(|_| StoreError::Denied)
    }
}
#[cfg(test)]
mod immutable_record_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn record() -> Verification {
        Verification {
            id: Uuid::from_u128(1),
            provider: Uuid::from_u128(2),
            resource: Uuid::from_u128(3),
            resource_type: ResourceType {
                id: "host".into(),
                version: 1,
            },
            verifier: Uuid::from_u128(4),
            reviewer: Uuid::from_u128(5),
            passed: true,
            measured_at: 10,
            expires: 20,
            evidence: [7; 32],
        }
    }
    fn signed(v: Verification) -> Attestation {
        // Fixed synthetic keys, solely to check the production decoder.
        let a = SigningKey::from_bytes(&[31; 32]);
        let b = SigningKey::from_bytes(&[32; 32]);
        let bytes = v.signing_bytes();
        let sig = a.sign(&bytes).to_bytes();
        let mut reviewed = b"arcum-v4/verification-review/v1\0".to_vec();
        reviewed.extend_from_slice(&bytes);
        reviewed.extend_from_slice(&sig);
        Attestation {
            verification: v,
            verifier_key: a.verifying_key().to_bytes(),
            reviewer_key: b.verifying_key().to_bytes(),
            verifier_signature: sig.to_vec(),
            reviewer_signature: b.sign(&reviewed).to_bytes().to_vec(),
            key_expires: 30,
        }
    }
    #[test]
    fn signatures_do_not_override_independent_verification_metadata() {
        let good = record();
        signed(good.clone()).verify(10).unwrap();
        signed(good.clone()).verify(31).unwrap(); // historical expired evidence
        let mut wrong = good.clone();
        wrong.reviewer = wrong.provider;
        assert!(signed(wrong).verify(10).is_err());
        let mut wrong = good.clone();
        wrong.verifier = wrong.provider;
        assert!(signed(wrong).verify(10).is_err());
        let mut wrong = good.clone();
        wrong.resource = Uuid::nil();
        assert!(signed(wrong).verify(10).is_err());
        let mut wrong = good.clone();
        wrong.reviewer = Uuid::nil();
        assert!(signed(wrong).verify(10).is_err());
        let mut wrong = good.clone();
        wrong.resource_type.id = String::new();
        assert!(signed(wrong).verify(10).is_err());
        let mut wrong = good.clone();
        wrong.resource_type.id = "x".repeat(65);
        assert!(signed(wrong).verify(10).is_err());
        let mut wrong = good.clone();
        wrong.resource_type.version = 0;
        assert!(signed(wrong).verify(10).is_err());
        let mut forged = signed(good);
        forged.verifier_signature[0] ^= 1;
        assert!(forged.verify(10).is_err());
    }
    #[test]
    fn valid_signatures_cannot_project_future_measurements() {
        let v = record();
        let attestation = signed(v);
        assert!(attestation.verify(9).is_err());
        attestation.verify(10).unwrap();
        attestation.verify(20).unwrap();
    }
    #[test]
    fn existing_directory_projection_applies_committed_writer_metadata() {
        let id = Uuid::from_u128(8);
        let mut v = ShipDirectory {
            ship: id,
            active: true,
            provider: false,
            revision: 1,
            verified_at: 10,
        };
        validate_directory_projection(&v, id, 1, 10).unwrap();
        validate_directory_projection(&v, id, 1, 100).unwrap();
        assert!(validate_directory_projection(&v, id, 1, 9).is_err());
        v.verified_at = 0;
        assert!(validate_directory_projection(&v, id, 1, 100).is_err());
        v.verified_at = 10;
        v.revision = 0;
        assert!(validate_directory_projection(&v, id, 0, 100).is_err());
    }
}
#[derive(Clone)]
pub struct EvidenceStore(Rack);
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeterSummary {
    pub allocation: Uuid,
    pub customer: Uuid,
    pub provider: Uuid,
    pub quote: Uuid,
    pub starts: u64,
    pub ends: u64,
    pub reserved_seconds: u64,
    pub delivered_seconds: u64,
    pub consumed_seconds: u64,
    pub gross_minor: String,
    pub credit_minor: String,
    pub net_minor: String,
    pub evidence_digest: [u8; 32],
    pub samples: u32,
}
impl EvidenceStore {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(Rack::open_initialized(
            registry,
            scope,
            connection,
            Purpose::PlatformVerification,
        )?))
    }
    pub fn record_verification(
        &self,
        auth: &AdminAuthority,
        p: &Permit,
        v: Verification,
        keys: &VerificationKeys,
        verifier_sig: [u8; 64],
        reviewer_sig: [u8; 64],
        now: u64,
    ) -> Result<(), StoreError> {
        compatible(auth, &self.0)?;
        allowed(
            auth,
            p,
            Module::Verification,
            Action::Record,
            v.provider,
            v.id,
            now,
        )?;
        if v.verifier != p.grant.operator
            || v.verifier != keys.verifier
            || v.reviewer != keys.reviewer
            || !valid_verification_metadata(&v, now)
            || now >= v.expires
            || v.expires > keys.expires
            || keys.verifier_key == keys.reviewer_key
        {
            return Err(StoreError::Denied);
        }
        let id = v.id;
        let attestation = Attestation {
            verification: v,
            verifier_key: keys.verifier_key,
            reviewer_key: keys.reviewer_key,
            verifier_signature: verifier_sig.to_vec(),
            reviewer_signature: reviewer_sig.to_vec(),
            key_expires: keys.expires,
        };
        attestation.verify(now)?;
        let f = self.0.fence()?;
        let key = format!("@verification/{id}");
        if let Some(old) = self.0.get::<Attestation>(&f, &key, "VERIFICATION")? {
            if old.rev != 1 || old.value != attestation {
                return Err(StoreError::Conflict);
            }
            self.0.check(&f)?;
            return Ok(());
        }
        self.0.commit(
            &f,
            vec![],
            vec![Row::new(
                self.0.scope,
                key,
                "VERIFICATION",
                &attestation,
                1,
            )?],
        )
    }
    pub fn read_verification(
        &self,
        auth: &AdminAuthority,
        p: &Permit,
        now: u64,
    ) -> Result<Verification, StoreError> {
        compatible(auth, &self.0)?;
        let g = p.grant();
        allowed(
            auth,
            p,
            Module::Verification,
            Action::Read,
            g.subject,
            g.object,
            now,
        )?;
        let f = self.0.fence()?;
        let r = self
            .0
            .get::<Attestation>(&f, &format!("@verification/{}", g.object), "VERIFICATION")?
            .ok_or(StoreError::Missing)?;
        if r.rev != 1
            || r.value.verification.id != g.object
            || r.value.verification.provider != g.subject
        {
            return Err(StoreError::Decode);
        }
        r.value.verify(now)?;
        self.0.check(&f)?;
        auth.revalidate(p, now)?;
        Ok(r.value.verification)
    }
    /// Reconcile a complete signed interval partition. Small native commit
    /// budget: up to 12 reports. No rounding by fragment, no billing on UNKNOWN.
    /// The caller independently pins allocation, rate and current signer roster.
    pub fn record_metering(
        &self,
        auth: &AdminAuthority,
        p: &Permit,
        a: Allocation,
        authority: MeterAuthority,
        keys: MeterSigningKeys,
        reports: &[SignedMeterReport],
        now: u64,
    ) -> Result<MeterSummary, StoreError> {
        compatible(auth, &self.0)?;
        let id = Uuid::from_u128(a.allocation_id);
        let customer = Uuid::from_u128(a.customer_ship);
        allowed(auth, p, Module::Metering, Action::Record, customer, id, now)?;
        if p.grant.operator.as_u128() != authority.independent_meter
            || a.end > now
            || reports.is_empty()
            || reports.len() > 12
        {
            return Err(StoreError::Denied);
        }
        let result = metering::reconcile_signed_reservation(a, authority, keys, reports)
            .map_err(|_| StoreError::Denied)?;
        let mut bytes = b"arcum-v4/meter-evidence-set/v1\0".to_vec();
        for r in reports {
            bytes.extend(metering::meter_report_bytes(
                &r.report,
                keys.meter_epoch,
                keys.reviewer_epoch,
            ));
            bytes.extend_from_slice(&r.meter_signature);
            bytes.extend_from_slice(&r.reviewer_signature);
        }
        let v = MeterSummary {
            allocation: id,
            customer,
            provider: Uuid::from_u128(a.provider_ship),
            quote: Uuid::from_u128(a.quote_id),
            starts: a.start,
            ends: a.end,
            reserved_seconds: result.charge.reserved_seconds,
            delivered_seconds: result.charge.delivered_seconds,
            consumed_seconds: result.consumed_seconds,
            gross_minor: result.charge.gross_minor.to_string(),
            credit_minor: result.charge.credit_minor.to_string(),
            net_minor: result.charge.net_minor.to_string(),
            evidence_digest: arcum_domain::execution_authority::operation_digest(&bytes),
            samples: reports.len() as u32,
        };
        let f = self.0.fence()?;
        let key = format!("@meter-summary/{id}");
        if let Some(old) = self.0.get::<MeterSummary>(&f, &key, "METER_SUMMARY")? {
            if old.rev != 1 || old.value != v {
                return Err(StoreError::Conflict);
            }
            for r in reports {
                let index = self
                    .0
                    .get::<Uuid>(
                        &f,
                        &format!("@meter-evidence/{}", Uuid::from_u128(r.report.evidence_id)),
                        "METER_EVIDENCE_ID",
                    )?
                    .ok_or(StoreError::Decode)?;
                if index.rev != 1 || index.value != id {
                    return Err(StoreError::Decode);
                }
            }
            self.0.check(&f)?;
            return Ok(v);
        }
        let mut rows = vec![Row::new(self.0.scope, key, "METER_SUMMARY", &v, 1)?];
        for r in reports {
            rows.push(Row::new(
                self.0.scope,
                format!("@meter-evidence/{}", Uuid::from_u128(r.report.evidence_id)),
                "METER_EVIDENCE_ID",
                &id,
                1,
            )?);
        }
        self.0.commit(&f, vec![], rows)?;
        Ok(v)
    }
    pub fn read_metering(
        &self,
        auth: &AdminAuthority,
        p: &Permit,
        now: u64,
    ) -> Result<MeterSummary, StoreError> {
        compatible(auth, &self.0)?;
        let g = p.grant();
        allowed(
            auth,
            p,
            Module::Metering,
            Action::Read,
            g.subject,
            g.object,
            now,
        )?;
        let f = self.0.fence()?;
        let r = self
            .0
            .get::<MeterSummary>(&f, &format!("@meter-summary/{}", g.object), "METER_SUMMARY")?
            .ok_or(StoreError::Missing)?;
        if r.rev != 1 || r.value.allocation != g.object || r.value.customer != g.subject {
            return Err(StoreError::Decode);
        }
        self.0.check(&f)?;
        auth.revalidate(p, now)?;
        Ok(r.value)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signal {
    pub id: Uuid,
    pub observer: Uuid,
    pub subject: Uuid,
    pub allocation: Uuid,
    pub rule_version: u64,
    pub observed_at: u64,
    pub evidence: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalDecision {
    pub signal: Uuid,
    pub subject: Uuid,
    pub reviewer: Uuid,
    pub decision: Uuid,
    pub state: ReviewState,
    pub evidence: [u8; 32],
    pub revision: u64,
}
fn validate_signal_decision(
    v: &Signal,
    decision: &SignalDecision,
    rev: u64,
    event: impl FnOnce(&str) -> Result<Option<(u64, SignalDecision)>, StoreError>,
) -> Result<(), StoreError> {
    if rev == 0
        || rev != decision.revision
        || decision.signal != v.id
        || decision.subject != v.subject
        || decision.reviewer.is_nil()
        || decision.reviewer == v.observer
        || decision.reviewer == v.subject
        || decision.decision.is_nil()
        || decision.evidence == [0; 32]
        || !matches!(
            decision.state,
            ReviewState::Upheld | ReviewState::Dismissed | ReviewState::Appealed
        )
    {
        return Err(StoreError::Decode);
    }
    // Native review starts at revision one. An appeal changes evidence and
    // advances the revision while retaining the exact preceding decision ID.
    let appealed = decision.state == ReviewState::Appealed;
    if (rev % 2 == 0) != appealed {
        return Err(StoreError::Decode);
    }
    let (event_rev, committed) =
        event(&format!("@signal-decision/{}", decision.decision))?.ok_or(StoreError::Decode)?;
    if !appealed {
        if event_rev != rev || committed != *decision {
            return Err(StoreError::Decode);
        }
    } else {
        // The appeal request ID is not part of the current record; this
        // verifies the retained decision predecessor, not the appeal receipt.
        if event_rev != rev - 1
            || committed.revision != event_rev
            || committed.signal != decision.signal
            || committed.subject != decision.subject
            || committed.reviewer != decision.reviewer
            || committed.decision != decision.decision
            || !matches!(
                committed.state,
                ReviewState::Upheld | ReviewState::Dismissed
            )
            || committed.evidence == [0; 32]
            || committed.evidence == decision.evidence
        {
            return Err(StoreError::Decode);
        }
    }
    Ok(())
}

#[cfg(test)]
mod signal_history_tests {
    use super::*;
    fn fixture() -> (Signal, SignalDecision) {
        let signal = Signal {
            id: Uuid::from_u128(1),
            observer: Uuid::from_u128(2),
            subject: Uuid::from_u128(3),
            allocation: Uuid::from_u128(4),
            rule_version: 1,
            observed_at: 10,
            evidence: [5; 32],
        };
        let decision = SignalDecision {
            signal: signal.id,
            subject: signal.subject,
            reviewer: Uuid::from_u128(6),
            decision: Uuid::from_u128(7),
            state: ReviewState::Upheld,
            evidence: [8; 32],
            revision: 1,
        };
        (signal, decision)
    }
    #[test]
    fn signal_review_requires_exact_committed_decision() {
        let (signal, decision) = fixture();
        let result = validate_signal_decision(&signal, &decision, 1, |_| Ok(None));
        assert!(matches!(result, Err(StoreError::Decode)));
        let mut crossed = decision.clone();
        crossed.signal = Uuid::from_u128(42);
        assert!(matches!(
            validate_signal_decision(&signal, &decision, 1, |_| Ok(Some((1, crossed)))),
            Err(StoreError::Decode)
        ));
        validate_signal_decision(&signal, &decision, 1, |key| {
            assert_eq!(key, format!("@signal-decision/{}", decision.decision));
            Ok(Some((1, decision.clone())))
        })
        .unwrap();
        assert!(matches!(
            validate_signal_decision(&signal, &decision, 1, |_| Ok(Some((2, decision.clone())))),
            Err(StoreError::Decode)
        ));
        assert!(matches!(
            validate_signal_decision(&signal, &decision, 1, |_| Err(StoreError::Conflict)),
            Err(StoreError::Conflict)
        ));
    }
    #[test]
    fn signal_review_after_appeal_uses_new_exact_decision() {
        let (signal, mut decision) = fixture();
        let prior = decision.clone();
        decision.revision = 3;
        decision.reviewer = Uuid::from_u128(10);
        decision.decision = Uuid::from_u128(11);
        decision.evidence = [12; 32];
        decision.state = ReviewState::Dismissed;
        validate_signal_decision(&signal, &decision, 3, |_| Ok(Some((3, decision.clone()))))
            .unwrap();
        assert!(matches!(
            validate_signal_decision(&signal, &decision, 3, |_| Ok(Some((1, prior)))),
            Err(StoreError::Decode)
        ));
        let mut next_appeal = decision.clone();
        next_appeal.revision = 4;
        next_appeal.state = ReviewState::Appealed;
        next_appeal.evidence = [13; 32];
        validate_signal_decision(&signal, &next_appeal, 4, |_| {
            Ok(Some((3, decision.clone())))
        })
        .unwrap();
        decision.state = ReviewState::Appealed;
        assert!(matches!(
            validate_signal_decision(&signal, &next_appeal, 4, |_| Ok(Some((3, decision)))),
            Err(StoreError::Decode)
        ));
    }
    #[test]
    fn signal_appeal_requires_previous_decision_and_new_evidence() {
        let (signal, prior) = fixture();
        let mut appealed = prior.clone();
        appealed.state = ReviewState::Appealed;
        appealed.revision = 2;
        appealed.evidence = [9; 32];
        validate_signal_decision(&signal, &appealed, 2, |_| Ok(Some((1, prior.clone())))).unwrap();
        assert!(matches!(
            validate_signal_decision(&signal, &appealed, 2, |_| Ok(None)),
            Err(StoreError::Decode)
        ));
        appealed.evidence = prior.evidence;
        assert!(matches!(
            validate_signal_decision(&signal, &appealed, 2, |_| Ok(Some((1, prior.clone())))),
            Err(StoreError::Decode)
        ));
        appealed.evidence = [9; 32];
        appealed.reviewer = Uuid::from_u128(12);
        assert!(matches!(
            validate_signal_decision(&signal, &appealed, 2, |_| Ok(Some((1, prior.clone())))),
            Err(StoreError::Decode)
        ));
        let mut impossible = prior.clone();
        impossible.revision = 2;
        assert!(matches!(
            validate_signal_decision(&signal, &impossible, 2, |_| Ok(Some((
                2,
                impossible.clone()
            )))),
            Err(StoreError::Decode)
        ));
        impossible.revision = 0;
        assert!(matches!(
            validate_signal_decision(&signal, &impossible, 0, |_| Ok(Some((
                0,
                impossible.clone()
            )))),
            Err(StoreError::Decode)
        ));
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct SignalView {
    pub signal: Signal,
    pub review: Option<SignalDecision>,
}
#[derive(Clone)]
pub struct Cases(Rack);
impl Cases {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(Rack::open_initialized(
            registry,
            scope,
            connection,
            Purpose::PlatformCases,
        )?))
    }
    /// Signal is immutable evidence metadata, not guilt or an automatic sanction.
    pub fn record_signal(
        &self,
        auth: &AdminAuthority,
        p: &Permit,
        v: Signal,
        now: u64,
    ) -> Result<(), StoreError> {
        compatible(auth, &self.0)?;
        allowed(
            auth,
            p,
            Module::AntiCheat,
            Action::Record,
            v.subject,
            v.id,
            now,
        )?;
        if v.observer != p.grant.operator
            || v.observer == v.subject
            || v.allocation.is_nil()
            || v.rule_version == 0
            || v.evidence == [0; 32]
            || v.observed_at == 0
            || v.observed_at > now
        {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let key = format!("@signal/{}", v.id);
        if let Some(old) = self.0.get::<Signal>(&f, &key, "FRAUD_SIGNAL")? {
            if old.rev != 1 || old.value != v {
                return Err(StoreError::Conflict);
            }
            self.0.check(&f)?;
            return Ok(());
        }
        self.0.commit(
            &f,
            vec![],
            vec![Row::new(self.0.scope, key, "FRAUD_SIGNAL", &v, 1)?],
        )
    }
    fn signal(&self, f: &Fence, id: Uuid) -> Result<Signal, StoreError> {
        let r = self
            .0
            .get::<Signal>(f, &format!("@signal/{id}"), "FRAUD_SIGNAL")?
            .ok_or(StoreError::Missing)?;
        let v = r.value;
        if r.rev != 1
            || v.id != id
            || v.subject.is_nil()
            || v.observer.is_nil()
            || v.observer == v.subject
            || v.allocation.is_nil()
            || v.rule_version == 0
            || v.evidence == [0; 32]
        {
            return Err(StoreError::Decode);
        }
        Ok(v)
    }
    fn signal_decision(
        &self,
        f: &Fence,
        v: &Signal,
    ) -> Result<Option<Record<SignalDecision>>, StoreError> {
        let r = self.0.get::<SignalDecision>(
            f,
            &format!("@signal-review/{}", v.id),
            "SIGNAL_REVIEW",
        )?;
        if let Some(r) = &r {
            validate_signal_decision(v, &r.value, r.rev, |key| {
                self.0
                    .get::<SignalDecision>(f, key, "SIGNAL_DECISION")
                    .map(|r| r.map(|r| (r.rev, r.value)))
            })?;
        }
        Ok(r)
    }
    /// Independent human review of a signal only. No financial sanctions,
    /// capacity release, settlement, or customer restriction follows here.
    pub fn review_signal(
        &self,
        auth: &AdminAuthority,
        p: &Permit,
        decision: Uuid,
        expected: Option<u64>,
        uphold: bool,
        review_evidence: [u8; 32],
        human_confirmed: bool,
        now: u64,
    ) -> Result<SignalDecision, StoreError> {
        compatible(auth, &self.0)?;
        let g = p.grant();
        allowed(
            auth,
            p,
            Module::AntiCheat,
            Action::Review,
            g.subject,
            g.object,
            now,
        )?;
        let f = self.0.fence()?;
        let v = self.signal(&f, g.object)?;
        if v.subject != g.subject
            || v.observer == g.operator
            || v.subject == g.operator
            || decision.is_nil()
            || review_evidence == [0; 32]
            || !human_confirmed
        {
            return Err(StoreError::Denied);
        }
        let old = self.signal_decision(&f, &v)?;
        let revision = match (&old, expected) {
            (None, None) => 1,
            (Some(r), Some(e))
                if r.rev == e
                    && r.value.state == ReviewState::Appealed
                    && r.value.reviewer != g.operator =>
            {
                e.checked_add(1).ok_or(StoreError::Limit)?
            }
            _ => return Err(StoreError::Conflict),
        };
        let next = SignalDecision {
            signal: v.id,
            subject: v.subject,
            reviewer: g.operator,
            decision,
            state: if uphold {
                ReviewState::Upheld
            } else {
                ReviewState::Dismissed
            },
            evidence: review_evidence,
            revision,
        };
        let row = Row::new(
            self.0.scope,
            format!("@signal-review/{}", v.id),
            "SIGNAL_REVIEW",
            &next,
            revision,
        )?;
        let event = Row::new(
            self.0.scope,
            format!("@signal-decision/{decision}"),
            "SIGNAL_DECISION",
            &next,
            revision,
        )?;
        match old {
            Some(r) => self
                .0
                .commit(&f, vec![(r.row, r.version, row)], vec![event])?,
            None => self.0.commit(&f, vec![], vec![row, event])?,
        }
        Ok(next)
    }
    /// Independently authenticated affected subject may submit new evidence.
    pub fn appeal_signal(
        &self,
        id: Uuid,
        subject: Uuid,
        expected: u64,
        evidence: [u8; 32],
        request: Uuid,
    ) -> Result<SignalDecision, StoreError> {
        let f = self.0.fence()?;
        let v = self.signal(&f, id)?;
        let old = self.signal_decision(&f, &v)?.ok_or(StoreError::Missing)?;
        if v.subject != subject
            || old.rev != expected
            || !matches!(
                old.value.state,
                ReviewState::Upheld | ReviewState::Dismissed
            )
            || evidence == [0; 32]
            || evidence == old.value.evidence
            || request.is_nil()
        {
            return Err(StoreError::Denied);
        }
        let mut next = old.value;
        next.state = ReviewState::Appealed;
        next.evidence = evidence;
        next.revision = expected.checked_add(1).ok_or(StoreError::Limit)?;
        self.0.commit(
            &f,
            vec![(
                old.row,
                old.version,
                Row::new(
                    self.0.scope,
                    format!("@signal-review/{id}"),
                    "SIGNAL_REVIEW",
                    &next,
                    next.revision,
                )?,
            )],
            vec![Row::new(
                self.0.scope,
                format!("@signal-appeal/{request}"),
                "SIGNAL_APPEAL",
                &next,
                next.revision,
            )?],
        )?;
        Ok(next)
    }
    pub fn read_signal(
        &self,
        auth: &AdminAuthority,
        p: &Permit,
        now: u64,
    ) -> Result<SignalView, StoreError> {
        compatible(auth, &self.0)?;
        let g = p.grant();
        allowed(
            auth,
            p,
            Module::AntiCheat,
            Action::Read,
            g.subject,
            g.object,
            now,
        )?;
        let f = self.0.fence()?;
        let v = self.signal(&f, g.object)?;
        if v.subject != g.subject {
            return Err(StoreError::Denied);
        }
        let review = self.signal_decision(&f, &v)?.map(|r| r.value);
        self.0.check(&f)?;
        auth.revalidate(p, now)?;
        Ok(SignalView { signal: v, review })
    }
    fn dispute(&self, f: &Fence, id: Uuid) -> Result<Record<Dispute>, StoreError> {
        let r = self
            .0
            .get::<Dispute>(f, &format!("@dispute/{id}"), "DISPUTE")?
            .ok_or(StoreError::Missing)?;
        let d = &r.value;
        if d.id != id
            || d.revision != r.rev
            || d.claimant_scope.is_nil()
            || d.respondent_scope.is_nil()
            || d.claimant_scope == d.respondent_scope
            || d.invoice.is_nil()
            || d.contested_minor == 0
            || d.evidence == [0; 32]
        {
            return Err(StoreError::Decode);
        }
        Ok(r)
    }
    pub fn open_dispute(
        &self,
        auth: &AdminAuthority,
        p: &Permit,
        d: Dispute,
        invoice_independently_verified: bool,
        now: u64,
    ) -> Result<(), StoreError> {
        compatible(auth, &self.0)?;
        allowed(
            auth,
            p,
            Module::Disputes,
            Action::Record,
            d.claimant_scope,
            d.id,
            now,
        )?;
        if !invoice_independently_verified
            || d.state != ReviewState::Open
            || d.revision != 1
            || d.reviewer.is_some()
            || d.decision.is_some()
            || d.respondent_scope.is_nil()
            || d.respondent_scope == d.claimant_scope
            || d.invoice.is_nil()
            || d.contested_minor == 0
            || d.evidence == [0; 32]
        {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let key = format!("@dispute/{}", d.id);
        if let Some(old) = self.0.get::<Dispute>(&f, &key, "DISPUTE")? {
            if old.rev != 1 || old.value != d {
                return Err(StoreError::Conflict);
            }
            self.0.check(&f)?;
            return Ok(());
        }
        self.0.commit(
            &f,
            vec![],
            vec![Row::new(self.0.scope, key, "DISPUTE", &d, 1)?],
        )
    }
    pub fn review(
        &self,
        auth: &AdminAuthority,
        p: &Permit,
        expected: u64,
        decision: Uuid,
        uphold: bool,
        human_confirmed: bool,
        now: u64,
    ) -> Result<Dispute, StoreError> {
        compatible(auth, &self.0)?;
        let g = p.grant();
        allowed(
            auth,
            p,
            Module::Disputes,
            Action::Review,
            g.subject,
            g.object,
            now,
        )?;
        let f = self.0.fence()?;
        let old = self.dispute(&f, g.object)?;
        if old.value.claimant_scope != g.subject {
            return Err(StoreError::Denied);
        }
        let next = finance::review(
            &old.value,
            expected,
            &ReviewGrant {
                reviewer: g.operator,
                case: g.object,
                expires: g.expires,
                active: g.active,
                revision: g.revision,
            },
            decision,
            uphold,
            human_confirmed,
            now,
        )
        .map_err(|_| StoreError::Denied)?;
        self.0.commit(
            &f,
            vec![(
                old.row,
                old.version,
                Row::new(
                    self.0.scope,
                    format!("@dispute/{}", g.object),
                    "DISPUTE",
                    &next,
                    next.revision,
                )?,
            )],
            vec![Row::new(
                self.0.scope,
                format!("@dispute-decision/{decision}"),
                "DISPUTE_DECISION",
                &next,
                next.revision,
            )?],
        )?;
        Ok(next)
    }
    /// Claimant identity is supplied only by separately qualified account custody.
    pub fn appeal(
        &self,
        id: Uuid,
        claimant: Uuid,
        expected: u64,
        evidence: [u8; 32],
        request: Uuid,
    ) -> Result<Dispute, StoreError> {
        if request.is_nil() {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let old = self.dispute(&f, id)?;
        let next = finance::appeal(&old.value, expected, claimant, evidence)
            .map_err(|_| StoreError::Denied)?;
        self.0.commit(
            &f,
            vec![(
                old.row,
                old.version,
                Row::new(
                    self.0.scope,
                    format!("@dispute/{id}"),
                    "DISPUTE",
                    &next,
                    next.revision,
                )?,
            )],
            vec![Row::new(
                self.0.scope,
                format!("@appeal/{request}"),
                "DISPUTE_APPEAL",
                &next,
                next.revision,
            )?],
        )?;
        Ok(next)
    }
    pub fn read_dispute(
        &self,
        auth: &AdminAuthority,
        p: &Permit,
        now: u64,
    ) -> Result<Dispute, StoreError> {
        compatible(auth, &self.0)?;
        let g = p.grant();
        allowed(
            auth,
            p,
            Module::Disputes,
            Action::Read,
            g.subject,
            g.object,
            now,
        )?;
        let f = self.0.fence()?;
        let r = self.dispute(&f, g.object)?;
        if r.value.claimant_scope != g.subject {
            return Err(StoreError::Denied);
        }
        self.0.check(&f)?;
        auth.revalidate(p, now)?;
        Ok(r.value)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    pub id: Uuid,
    pub subject: Uuid,
    pub source_event: Uuid,
    pub module: Module,
    pub actor: Uuid,
    pub committed_at: u64,
    pub digest: [u8; 32],
}
fn valid_audit_metadata(value: &AuditRecord, now: u64) -> bool {
    [value.id, value.subject, value.source_event, value.actor]
        .iter()
        .all(|id| !id.is_nil())
        && value.committed_at != 0
        && value.committed_at <= now
        && value.digest != [0; 32]
}

fn audit_source_key(value: &AuditRecord) -> String {
    format!("@audit-source/{}/{}", value.subject, value.source_event)
}

// An append commits the immutable row and unique source index together.
// A display projection or idempotent acknowledgement must see that exact
// pair, not just a plausible record body. The lookup runs under the
// caller's original native RACK fence; no different scope is inferred.
fn validate_audit_projection(
    value: &AuditRecord,
    row_revision: u64,
    subject: Uuid,
    object: Uuid,
    now: u64,
    source: impl FnOnce(&str) -> Result<Option<(Uuid, u64)>, StoreError>,
) -> Result<(), StoreError> {
    if row_revision != 1
        || value.id != object
        || value.subject != subject
        || !valid_audit_metadata(value, now)
    {
        return Err(StoreError::Decode);
    }
    if source(&audit_source_key(value))? != Some((value.id, 1)) {
        return Err(StoreError::Decode);
    }
    Ok(())
}

#[cfg(test)]
mod audit_projection_tests {
    use super::*;
    use std::cell::Cell;

    fn fixture() -> AuditRecord {
        AuditRecord {
            id: Uuid::from_u128(101),
            subject: Uuid::from_u128(102),
            source_event: Uuid::from_u128(103),
            module: Module::Verification,
            actor: Uuid::from_u128(104),
            committed_at: 10,
            digest: [7; 32],
        }
    }

    #[test]
    fn audit_projection_requires_exact_committed_source_index() {
        let v = fixture();
        let key = format!("@audit-source/{}/{}", v.subject, v.source_event);
        let calls = Cell::new(0);
        let check = |source: Option<(Uuid, u64)>| {
            validate_audit_projection(&v, 1, v.subject, v.id, 10, |requested| {
                assert_eq!(requested, key);
                calls.set(calls.get() + 1);
                Ok(source)
            })
        };
        for bad in [None, Some((Uuid::from_u128(999), 1)), Some((v.id, 2))] {
            assert!(
                matches!(check(bad), Err(StoreError::Decode)),
                "partial or crossed source pair cannot display or acknowledge a commit"
            );
        }
        assert!(check(Some((v.id, 1))).is_ok());
        assert_eq!(calls.get(), 4);
    }

    #[test]
    fn foreign_audit_projection_or_native_lookup_failure_is_not_a_success() {
        let v = fixture();
        fn unexpected_lookup(_: &str) -> Result<Option<(Uuid, u64)>, StoreError> {
            panic!("invalid record must not trigger source lookup")
        }
        assert!(matches!(
            validate_audit_projection(&v, 2, v.subject, v.id, 10, unexpected_lookup),
            Err(StoreError::Decode)
        ));
        assert!(matches!(
            validate_audit_projection(&v, 1, Uuid::from_u128(999), v.id, 10, unexpected_lookup),
            Err(StoreError::Decode)
        ));
        assert!(matches!(
            validate_audit_projection(
                &v,
                1,
                v.subject,
                Uuid::from_u128(999),
                10,
                unexpected_lookup
            ),
            Err(StoreError::Decode)
        ));
        assert!(matches!(
            validate_audit_projection(&v, 1, v.subject, v.id, 10, |_| Err(StoreError::Conflict)),
            Err(StoreError::Conflict)
        ));
        assert!(matches!(
            validate_audit_projection(&v, 1, v.subject, v.id, 10, |_| Err(StoreError::Engine(
                "fixture".into()
            ))),
            Err(StoreError::Engine(_))
        ));
    }

    #[test]
    fn malformed_audit_metadata_cannot_be_projected() {
        let v = fixture();
        for bad in [
            AuditRecord {
                source_event: Uuid::nil(),
                ..v.clone()
            },
            AuditRecord {
                actor: Uuid::nil(),
                ..v.clone()
            },
            AuditRecord {
                committed_at: 0,
                ..v.clone()
            },
            AuditRecord {
                committed_at: 11,
                ..v.clone()
            },
            AuditRecord {
                digest: [0; 32],
                ..v.clone()
            },
        ] {
            assert!(matches!(
                validate_audit_projection(&bad, 1, v.subject, v.id, 10, |_| Ok(Some((v.id, 1)))),
                Err(StoreError::Decode)
            ));
        }
    }
}
#[derive(Clone)]
pub struct AuditStore(Rack);
impl AuditStore {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(Rack::open_initialized(
            registry,
            scope,
            connection,
            Purpose::Audit,
        )?))
    }
    /// Trusted independent projector supplies a verified committed source event.
    /// Append-only metadata, never raw user payload or credential material.
    pub fn append(
        &self,
        auth: &AdminAuthority,
        p: &Permit,
        v: AuditRecord,
        source_verified: bool,
        now: u64,
    ) -> Result<(), StoreError> {
        compatible(auth, &self.0)?;
        allowed(auth, p, Module::Audit, Action::Record, v.subject, v.id, now)?;
        if !source_verified || !valid_audit_metadata(&v, now) {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let key = format!("@audit/{}", v.id);
        if let Some(old) = self.0.get::<AuditRecord>(&f, &key, "AUDIT_RECORD")? {
            if old.rev != 1 || old.value != v {
                return Err(StoreError::Conflict);
            }
            validate_audit_projection(&old.value, old.rev, v.subject, v.id, now, |key| {
                self.0
                    .get::<Uuid>(&f, key, "AUDIT_SOURCE")
                    .map(|r| r.map(|r| (r.value, r.rev)))
            })?;
            self.0.check(&f)?;
            auth.revalidate(p, now)?;
            return Ok(());
        }
        self.0.commit(
            &f,
            vec![],
            vec![
                Row::new(self.0.scope, key, "AUDIT_RECORD", &v, 1)?,
                Row::new(self.0.scope, audit_source_key(&v), "AUDIT_SOURCE", &v.id, 1)?,
            ],
        )
    }
    pub fn read(
        &self,
        auth: &AdminAuthority,
        p: &Permit,
        now: u64,
    ) -> Result<AuditRecord, StoreError> {
        compatible(auth, &self.0)?;
        let g = p.grant();
        allowed(
            auth,
            p,
            Module::Audit,
            Action::Read,
            g.subject,
            g.object,
            now,
        )?;
        let f = self.0.fence()?;
        let r = self
            .0
            .get::<AuditRecord>(&f, &format!("@audit/{}", g.object), "AUDIT_RECORD")?
            .ok_or(StoreError::Missing)?;
        validate_audit_projection(&r.value, r.rev, g.subject, g.object, now, |key| {
            self.0
                .get::<Uuid>(&f, key, "AUDIT_SOURCE")
                .map(|r| r.map(|r| (r.value, r.rev)))
        })?;
        self.0.check(&f)?;
        auth.revalidate(p, now)?;
        Ok(r.value)
    }
}

#[cfg(test)]
mod read_snapshot_tests {
    use super::*;
    use std::cell::Cell;

    fn fixture(id: u128) -> Grant {
        Grant {
            id: Uuid::from_u128(id),
            operator: Uuid::from_u128(100),
            platform: Uuid::from_u128(200),
            module: Module::Audit,
            action: Action::Read,
            subject: Uuid::from_u128(300),
            object: Uuid::from_u128(400),
            revision: 1,
            policy_revision: 2,
            expires: 50,
            active: true,
        }
    }
    fn scope() -> ScopeKey {
        ScopeKey {
            tenant: Uuid::from_u128(200),
            purpose: Purpose::Platform,
            policy_revision: 2,
        }
    }
    #[test]
    fn only_exact_session_read_ids_are_collected_in_order() {
        let current = fixture(1);
        let mut revoked = fixture(2);
        revoked.active = false;
        let mut write = fixture(3);
        write.action = Action::Approve;
        let mut foreign = fixture(4);
        foreign.operator = Uuid::from_u128(101);
        let mut stale = fixture(5);
        stale.policy_revision = 1;
        let mut expired = fixture(6);
        expired.expires = 10;
        let second = fixture(7);
        let records = [
            current.clone(),
            revoked,
            write,
            foreign,
            stale,
            expired,
            second.clone(),
        ];
        let mut ids: Vec<_> = records.iter().map(|g| g.id).collect();
        ids.push(Uuid::from_u128(8));
        ids.push(Uuid::from_u128(9));
        let calls = Cell::new(0);
        let reads = collect_read_grants(current.operator, scope(), &ids, 10, false, |id| {
            calls.set(calls.get() + 1);
            if id == Uuid::from_u128(8) {
                return Err(StoreError::Denied);
            }
            Ok(records.iter().find(|g| g.id == id).cloned())
        })
        .unwrap();
        assert_eq!(reads, vec![current.clone(), second]);
        assert_eq!(calls.get(), ids.len());
        calls.set(0);
        let first = collect_read_grants(current.operator, scope(), &ids, 10, true, |id| {
            calls.set(calls.get() + 1);
            Ok(records.iter().find(|g| g.id == id).cloned())
        })
        .unwrap();
        assert_eq!(first, vec![current]);
        assert_eq!(calls.get(), 1, "login does not enumerate later grants");
    }
    #[test]
    fn changed_native_fence_refuses_entire_read_set_and_expiry_is_checked() {
        let first = fixture(1);
        let mut second = fixture(2);
        second.expires = 20;
        let ids = [first.id, second.id];
        let changed = Cell::new(false);
        let records = [first.clone(), second.clone()];
        let reads = collect_read_grants(first.operator, scope(), &ids, 10, false, |id| {
            // Model a native commit between exact row reads. The actual
            // production finisher invokes Rack::check on the original fence.
            if id == second.id {
                changed.set(true);
            }
            Ok(records.iter().find(|g| g.id == id).cloned())
        })
        .unwrap();
        assert_eq!(reads.len(), 2);
        assert!(matches!(
            finish_read_grants(reads.clone(), 10, || {
                if changed.get() {
                    Err(StoreError::Conflict)
                } else {
                    Ok(())
                }
            }),
            Err(StoreError::Conflict)
        ));
        let checked = Cell::new(0);
        assert_eq!(
            finish_read_grants(reads, 20, || {
                checked.set(checked.get() + 1);
                Ok(())
            })
            .unwrap(),
            vec![first]
        );
        assert_eq!(
            checked.get(),
            1,
            "one enclosing fence check, not one per grant"
        );
        assert!(matches!(
            finish_read_grants(vec![], 20, || Err(StoreError::Conflict)),
            Err(StoreError::Conflict)
        ));
    }
    #[test]
    fn duplicate_excessive_ids_and_storage_failures_cannot_yield_partial_snapshot() {
        let g = fixture(1);
        for ids in [
            vec![g.id, g.id],
            vec![Uuid::nil()],
            (1..=65).map(Uuid::from_u128).collect(),
        ] {
            assert!(matches!(
                collect_read_grants(g.operator, scope(), &ids, 10, false, |_| panic!(
                    "invalid input must not read"
                )),
                Err(StoreError::Denied)
            ));
        }
        let ids = [g.id, Uuid::from_u128(2)];
        assert!(matches!(
            collect_read_grants(g.operator, scope(), &ids, 10, false, |id| {
                if id == g.id {
                    Ok(Some(g.clone()))
                } else {
                    Err(StoreError::Contract)
                }
            }),
            Err(StoreError::Contract)
        ));
        assert!(matches!(
            collect_read_grants(g.operator, scope(), &ids, 10, false, |_| Ok(Some(fixture(
                3
            )))),
            Err(StoreError::Decode)
        ));
    }
}
