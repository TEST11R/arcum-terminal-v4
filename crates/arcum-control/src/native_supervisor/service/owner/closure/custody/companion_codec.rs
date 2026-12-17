//! Private row BODY only. No prepared metadata may confirm a job, reopen
//! custody or substitute for independent observer verification.
use super::*;

const KIND: &str = "RETIRED_CLOSURE_V1";
const MAX_BODY: usize = 2048;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Persisted {
    kind: String,
    ship: Uuid,
    resource: Uuid,
    resource_revision: u64,
    policy_revision: u64,
    connector: Uuid,
    generation: u64,
    job: Uuid,
    request: Uuid,
    nonce: Uuid,
    dispatch_digest: [u8; 32],
    terminal_revision: u64,
    observed_at: u64,
    original_check: u64,
    observer: [u8; 32],
    worker: [u8; 32],
    // Existing independent proof only; no worker output or credentials.
    observer_signature: Vec<u8>,
}

/// Syntactically checked archival data. Decoding cannot produce Retained.
/// No decoder is installed in any live reader.
struct UnverifiedRow(Persisted);

impl Persisted {
    fn check_shape(&self) -> Result<(), DeliveryError> {
        if self.kind != KIND
            || [
                self.ship,
                self.resource,
                self.connector,
                self.job,
                self.request,
                self.nonce,
            ]
            .iter()
            .any(Uuid::is_nil)
            || [
                self.resource_revision,
                self.policy_revision,
                self.generation,
                self.observed_at,
            ]
            .contains(&0)
            || self.terminal_revision < 3
            || self.observed_at > self.original_check
            || self.original_check - self.observed_at > MAX_AGE_SECONDS
            || self.dispatch_digest == [0; 32]
            || self.observer == [0; 32]
            || self.worker == [0; 32]
            || self.observer == self.worker
            || self.observer_signature.len() != 64
        {
            return Err(absent());
        }
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>, DeliveryError> {
        self.check_shape()?;
        let result = serde_json::to_vec(self).map_err(|_| absent())?;
        if result.len() > MAX_BODY {
            return Err(absent());
        }
        Ok(result)
    }
}

fn decode(bytes: &[u8]) -> Result<UnverifiedRow, DeliveryError> {
    if bytes.len() > MAX_BODY {
        return Err(absent());
    }
    let row: Persisted = serde_json::from_slice(bytes).map_err(|_| absent())?;
    if row.encode()? != bytes {
        return Err(absent()); // strict shape, framing, order and encoding
    }
    Ok(UnverifiedRow(row))
}

impl UnverifiedRow {
    /// Exact scope/lineage comparison after parsing, still not signature
    /// verification. The supplied original check time must be independent.
    fn matches(&self, pin: &Pins, expected: &Expected<'_>) -> bool {
        let r = &self.0;
        let d = expected.dispatch;
        let b = &d.lease.binding;
        let Ok(lineage) = Lineage::bind(pin, expected) else {
            return false;
        };
        pin.matches(d)
            && r.ship == b.ship
            && r.resource == b.resource
            && r.resource_revision == b.resource_revision
            && r.policy_revision == b.policy_revision
            && r.connector == b.connector
            && r.generation == b.connector_generation
            && r.job == b.job
            && r.request == d.request
            && r.nonce == d.lease.nonce
            && r.dispatch_digest == lineage.dispatch_digest
            && r.terminal_revision == lineage.terminal_job_revision
            && r.original_check == lineage.checked_at
            && r.observer == lineage.observer
            && r.worker == lineage.worker
            && r.observed_at >= d.claimed_at
            && r.original_check < d.lease.expires_at
    }
}

// Parent verifies the opaque Retained and supplies its original lineage
// before calling this detached encoding path.
pub(super) fn prepare(
    lineage: &Lineage,
    expected: &Expected<'_>,
    observed_at: u64,
    observer_signature: &[u8],
) -> Result<Vec<u8>, DeliveryError> {
    let d = expected.dispatch;
    let b = &d.lease.binding;
    Persisted {
        kind: KIND.into(),
        ship: b.ship,
        resource: b.resource,
        resource_revision: b.resource_revision,
        policy_revision: b.policy_revision,
        connector: b.connector,
        generation: b.connector_generation,
        job: b.job,
        request: d.request,
        nonce: d.lease.nonce,
        dispatch_digest: lineage.dispatch_digest,
        terminal_revision: lineage.terminal_job_revision,
        observed_at,
        original_check: lineage.checked_at,
        observer: lineage.observer,
        worker: lineage.worker,
        observer_signature: observer_signature.to_vec(),
    }
    .encode()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closure_companion_codec_canonical_decode_is_not_verified_evidence() {
        let (stat, read, mut pin) = super::super::tests::pair();
        let [_, mut expected] = super::super::tests::expected(&stat, &read);
        // These placeholders exercise format only; no claims are verified.
        pin.worker = [7; 32];
        pin.observer = [8; 32];
        let lineage = Lineage::bind(&pin, &expected).unwrap();
        let bytes = prepare(&lineage, &expected, 23, &[0; 64]).unwrap();
        let row = decode(&bytes).unwrap();
        assert!(row.matches(&pin, &expected));
        expected.checked_at += 1;
        assert!(!row.matches(&pin, &expected));
        expected.checked_at -= 1;
        pin.observer = [9; 32];
        assert!(!row.matches(&pin, &expected));
        pin.observer = [8; 32];
        expected.terminal_job_revision += 1;
        assert!(!row.matches(&pin, &expected));
        expected.terminal_job_revision -= 1;
        expected.dispatch = &stat;
        assert!(!row.matches(&pin, &expected));

        let mut padded = bytes.clone();
        padded.push(b' ');
        assert!(decode(&padded).is_err());
        assert!(decode(&vec![b' '; MAX_BODY + 1]).is_err());
        let mut altered = row.0;
        altered.kind = "UNKNOWN".into();
        assert!(decode(&serde_json::to_vec(&altered).unwrap()).is_err());
        altered.kind = KIND.into();
        altered.observer_signature.pop();
        assert!(decode(&serde_json::to_vec(&altered).unwrap()).is_err());
    }
}
