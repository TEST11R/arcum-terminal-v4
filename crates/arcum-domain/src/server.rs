//! Static server details (MAPT-007), independently bound to the exact
//! enrolled device. This is a recorded description, not a heartbeat.
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerDetails {
    pub resource: Uuid,
    pub ship: Uuid,
    pub resource_revision: u64,
    pub revision: u64,
    pub connector: Uuid,
    pub generation: u64,
    pub host_identity: [u8; 32],
    pub os_name: String,
    pub os_version: String,
    pub architecture: String,
    pub cpu_count: u32,
    pub ram_bytes: u64,
    pub observed_at: u64,
}
fn text(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}
impl ServerDetails {
    pub fn valid(&self) -> bool {
        !self.resource.is_nil()
            && !self.ship.is_nil()
            && !self.connector.is_nil()
            && self.resource_revision > 0
            && self.revision > 0
            && self.generation > 0
            && self.host_identity != [0; 32]
            && text(&self.os_name, 80)
            && text(&self.os_version, 100)
            && text(&self.architecture, 32)
            && self.cpu_count > 0
            && self.cpu_count <= 65536
            && self.ram_bytes > 0
            && self.observed_at > 0
    }
    pub fn signing_bytes(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let mut b = b"arcum-v4/server-details/v1\0".to_vec();
        for id in [self.resource, self.ship, self.connector] {
            b.extend_from_slice(id.as_bytes());
        }
        for n in [
            self.resource_revision,
            self.revision,
            self.generation,
            self.ram_bytes,
            self.observed_at,
        ] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        b.extend_from_slice(&self.cpu_count.to_be_bytes());
        b.extend_from_slice(&self.host_identity);
        for s in [&self.os_name, &self.os_version, &self.architecture] {
            b.extend_from_slice(&(s.len() as u32).to_be_bytes());
            b.extend_from_slice(s.as_bytes());
        }
        Some(b)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerMetrics {
    pub uptime_seconds: u64,
    pub logical_cpu_count: u32,
    pub memory_total_bytes: u64,
    pub memory_available_bytes: u64,
    /// Kernel CPU counters, not percentages; deltas require two samples.
    pub cpu_total_ticks: u64,
    pub cpu_idle_ticks: u64,
    /// Load averages scaled by 1000; not CPU utilization.
    pub load_milli: [u64; 3],
}
impl ServerMetrics {
    pub fn valid(&self) -> bool {
        self.logical_cpu_count > 0
            && self.logical_cpu_count <= 65536
            && self.memory_total_bytes > 0
            && self.memory_available_bytes <= self.memory_total_bytes
            && self.cpu_total_ticks > 0
            && self.cpu_idle_ticks <= self.cpu_total_ticks
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedServerDetails {
    pub details: ServerDetails,
    pub signature: Vec<u8>,
}
impl SignedServerDetails {
    pub fn verify(&self, key: &[u8; 32]) -> bool {
        let Some(bytes) = self.details.signing_bytes() else {
            return false;
        };
        let Ok(signature) = self.signature.as_slice().try_into() else {
            return false;
        };
        crate::verify_execution_outcome(key, &bytes, &signature).is_ok()
    }
}
