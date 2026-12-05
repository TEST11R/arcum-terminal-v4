//! MAPT-072: exact Administration grant and module contract. Platform
//! authority is independent of account/Ship membership and execution grants.
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Module {
    ShipManager,
    ProviderManager,
    Verification,
    AntiCheat,
    Metering,
    Billing,
    Settlement,
    Disputes,
    Audit,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Read,
    Record,
    Review,
    Approve,
    Reconcile,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub id: Uuid,
    pub operator: Uuid,
    pub platform: Uuid,
    pub module: Module,
    pub action: Action,
    pub subject: Uuid,
    pub object: Uuid,
    pub revision: u64,
    pub policy_revision: u64,
    pub expires: u64,
    pub active: bool,
}
impl Grant {
    pub fn valid(&self) -> bool {
        [
            self.id,
            self.operator,
            self.platform,
            self.subject,
            self.object,
        ]
        .iter()
        .all(|id| !id.is_nil())
            && self.revision > 0
            && self.policy_revision > 0
            && self.expires > 0
    }
    pub fn allows(
        &self,
        operator: Uuid,
        platform: Uuid,
        policy_revision: u64,
        module: Module,
        action: Action,
        subject: Uuid,
        object: Uuid,
        now: u64,
    ) -> bool {
        self.valid()
            && self.active
            && self.operator == operator
            && self.platform == platform
            && self.policy_revision == policy_revision
            && self.module == module
            && self.action == action
            && self.subject == subject
            && self.object == object
            && now < self.expires
    }
    /// Offline platform issuer signs the exact revision and state. No generic
    /// role or wildcard object is encoded. Revoke by signed next revision.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut b = b"arcum-v4/platform-grant/v1\0".to_vec();
        for id in [
            self.id,
            self.operator,
            self.platform,
            self.subject,
            self.object,
        ] {
            b.extend_from_slice(id.as_bytes());
        }
        b.push(match self.module {
            Module::ShipManager => 1,
            Module::ProviderManager => 2,
            Module::Verification => 3,
            Module::AntiCheat => 4,
            Module::Metering => 5,
            Module::Billing => 6,
            Module::Settlement => 7,
            Module::Disputes => 8,
            Module::Audit => 9,
        });
        b.push(match self.action {
            Action::Read => 1,
            Action::Record => 2,
            Action::Review => 3,
            Action::Approve => 4,
            Action::Reconcile => 5,
        });
        for n in [self.revision, self.policy_revision, self.expires] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        b.push(u8::from(self.active));
        b
    }
}
