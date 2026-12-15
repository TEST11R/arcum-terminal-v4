//! Private destination scheduling protocol, not execution authority.
//! The native attestor still verifies every actual signed dispatch.
use crate::{execution_authority::{operation_digest, Capability}, read_wire::Receipt, typed_read::ReadDispatch};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MAX_CONTROL: usize = 8192;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantBinding {
    pub nonce: Uuid,
    pub expires: u64,
    pub capability: Capability,
    pub dispatch_digest: [u8; 32],
}
impl GrantBinding {
    pub fn from_dispatch(dispatch: &ReadDispatch) -> Option<Self> {
        let lease = &dispatch.lease;
        let binding = Self {
            nonce: lease.nonce, expires: lease.expires_at,
            capability: lease.binding.capability,
            dispatch_digest: operation_digest(&dispatch.signing_bytes().ok()?),
        };
        if lease.binding.capability != dispatch.operation.capability()
            || !binding.valid_at(dispatch.claimed_at) { return None; }
        Some(binding)
    }
    pub fn valid_at(&self, now: u64) -> bool {
        !self.nonce.is_nil() && self.dispatch_digest != [0; 32]
            && matches!(self.capability, Capability::FilesRead | Capability::FilesWrite)
            && self.expires > now && self.expires <= now.saturating_add(30)
    }
    pub fn matches(&self, dispatch: &ReadDispatch) -> bool {
        Self::from_dispatch(dispatch).as_ref() == Some(self)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub enum GrantRequest {
    // Legacy local scheduling; still requires independent attestation.
    Run { nonce: Uuid, expires: u64, capability: Capability },
    // Exact two-stage request. Never fall back to Run after uncertainty.
    RunConfirmed(GrantBinding),
    Stop,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub enum GrantReply {
    /// In-memory scheduling acknowledgement, NOT a permit or closure.
    Queued(GrantBinding),
    /// Device receipt, NOT independent supervisor closure.
    Completed(Receipt),
    RefusedOrUncertain,
    Stopped,
}
