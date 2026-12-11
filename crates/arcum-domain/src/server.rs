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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemMetrics {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkTotals {
    pub received_bytes: u64,
    pub transmitted_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoMetrics {
    pub root_filesystem: Option<FilesystemMetrics>,
    pub network: Option<NetworkTotals>,
}

impl IoMetrics {
    fn valid(&self) -> bool {
        (self.root_filesystem.is_some() || self.network.is_some())
            && self
                .root_filesystem
                .as_ref()
                .is_none_or(|fs| fs.total_bytes != 0 && fs.available_bytes <= fs.total_bytes)
    }

    fn append_signing_bytes(&self, bytes: &mut Vec<u8>) {
        if let Some(fs) = &self.root_filesystem {
            bytes.push(1);
            bytes.extend_from_slice(&fs.total_bytes.to_be_bytes());
            bytes.extend_from_slice(&fs.available_bytes.to_be_bytes());
        } else {
            bytes.push(0);
        }
        if let Some(network) = &self.network {
            bytes.push(1);
            bytes.extend_from_slice(&network.received_bytes.to_be_bytes());
            bytes.extend_from_slice(&network.transmitted_bytes.to_be_bytes());
        } else {
            bytes.push(0);
        }
    }
}

/// Device-signed passive observations. Independent from command admission.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub ship: Uuid,
    pub resource: Uuid,
    pub connector: Uuid,
    pub generation: u64,
    pub observed_at: u64,
    pub kernel: String,
    pub architecture: String,
    pub metrics: ServerMetrics,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io: Option<IoMetrics>,
    pub signature: Vec<u8>,
}
impl Observation {
    pub fn signing_bytes(&self) -> Option<Vec<u8>> {
        if [self.ship, self.resource, self.connector]
            .iter()
            .any(Uuid::is_nil)
            || self.generation == 0
            || self.observed_at == 0
            || !text(&self.kernel, 160)
            || !text(&self.architecture, 32)
            || !self.metrics.valid()
            || self.io.as_ref().is_some_and(|io| !io.valid())
        {
            return None;
        }
        let mut b = if self.io.is_some() {
            b"arcum-v4/server-observation/v2\0".to_vec()
        } else {
            b"arcum-v4/server-observation/v1\0".to_vec()
        };
        for id in [self.ship, self.resource, self.connector] {
            b.extend_from_slice(id.as_bytes());
        }
        for n in [
            self.generation,
            self.observed_at,
            self.metrics.uptime_seconds,
            self.metrics.memory_total_bytes,
            self.metrics.memory_available_bytes,
            self.metrics.cpu_total_ticks,
            self.metrics.cpu_idle_ticks,
        ] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        b.extend_from_slice(&self.metrics.logical_cpu_count.to_be_bytes());
        for n in self.metrics.load_milli {
            b.extend_from_slice(&n.to_be_bytes());
        }
        for s in [&self.kernel, &self.architecture] {
            b.extend_from_slice(&(s.len() as u32).to_be_bytes());
            b.extend_from_slice(s.as_bytes());
        }
        if let Some(io) = &self.io {
            io.append_signing_bytes(&mut b);
        }
        Some(b)
    }
    pub fn verifies(&self, g: &crate::enrollment::Generation, now: u64) -> bool {
        g.active
            && g.ship == self.ship
            && g.resource == self.resource
            && g.connector == self.connector
            && g.generation == self.generation
            && g.ceiling
                .capabilities
                .contains(&crate::execution_authority::Capability::InventoryRead)
            && self.observed_at <= now.saturating_add(5)
            && now.saturating_sub(self.observed_at) <= 120
            && self.signing_bytes().is_some_and(|b| {
                self.signature
                    .as_slice()
                    .try_into()
                    .ok()
                    .is_some_and(|s| crate::verify_execution_outcome(&g.public_key, &b, s).is_ok())
            })
    }
}
