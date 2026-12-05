//! Typed, bounded connector read operations. No shell, executable, arbitrary
//! argument vector or secret locator is accepted by this contract.
use crate::{execution_authority::Capability, inventory::ResourceType};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MAX_FILE_READ: u32 = 32_768;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReadKind {
    HostFacts,
    FileRead,
    FileStat,
    DirectoryList,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", deny_unknown_fields, rename_all = "snake_case")]
pub enum ReadRequest {
    HostFacts,
    DirectoryList {
        path: Option<String>,
        max_entries: u32,
    },
    FileStat {
        path: String,
    },
    FileRead {
        path: String,
        offset: u64,
        length: u32,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unsupported,
}
impl ReadRequest {
    pub fn kind(&self) -> ReadKind {
        match self {
            Self::HostFacts => ReadKind::HostFacts,
            Self::DirectoryList { .. } => ReadKind::DirectoryList,
            Self::FileStat { .. } => ReadKind::FileStat,
            Self::FileRead { .. } => ReadKind::FileRead,
        }
    }
    pub fn capability(&self) -> Capability {
        match self.kind() {
            ReadKind::HostFacts => Capability::InventoryRead,
            ReadKind::FileRead | ReadKind::FileStat | ReadKind::DirectoryList => {
                Capability::FilesRead
            }
        }
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut b = b"arcum-v4/connector-read/v1\0".to_vec();
        match self {
            Self::HostFacts => b.push(1),
            Self::DirectoryList { path, max_entries } => {
                if *max_entries == 0 || *max_entries > 32 {
                    return Err(Error::Invalid);
                }
                b.push(4);
                if let Some(path) = path {
                    validate_path(path)?;
                    b.push(1);
                    b.extend_from_slice(&(path.len() as u32).to_be_bytes());
                    b.extend_from_slice(path.as_bytes());
                } else {
                    b.push(0);
                }
                b.extend_from_slice(&max_entries.to_be_bytes());
            }

            Self::FileStat { path } => {
                validate_path(path)?;
                b.push(3);
                b.extend_from_slice(&(path.len() as u32).to_be_bytes());
                b.extend_from_slice(path.as_bytes());
            }

            Self::FileRead {
                path,
                offset,
                length,
            } => {
                validate_path(path)?;
                if *length == 0
                    || *length > MAX_FILE_READ
                    || offset.checked_add(u64::from(*length)).is_none()
                {
                    return Err(Error::Invalid);
                }
                b.push(2);
                b.extend_from_slice(&(path.len() as u32).to_be_bytes());
                b.extend_from_slice(path.as_bytes());
                b.extend_from_slice(&offset.to_be_bytes());
                b.extend_from_slice(&length.to_be_bytes());
            }
        }
        Ok(b)
    }
}
fn validate_path(path: &str) -> Result<(), Error> {
    if path.is_empty()
        || path.len() > 1024
        || path.starts_with('/')
        || path
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == ".." || p.len() > 255)
        || path.chars().any(|c| c.is_control() || c == char::from(92))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
/// Trusted platform catalog pin, not a tool grant. Tool/adapter versions
/// remain explicit and are bound by the signed operation lease.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadTool {
    pub id: Uuid,
    pub resource_type: ResourceType,
    pub version: u64,
    pub adapter: Uuid,
    pub adapter_version: u64,
    pub kind: ReadKind,
    pub active: bool,
}
impl ReadTool {
    pub fn supports(&self, resource_type: &ResourceType, capability: Capability) -> bool {
        self.active
            && !self.id.is_nil()
            && !self.adapter.is_nil()
            && self.version != 0
            && self.adapter_version != 0
            && &self.resource_type == resource_type
            && match self.kind {
                ReadKind::HostFacts => {
                    resource_type.id == "server" && capability == Capability::InventoryRead
                }
                ReadKind::FileRead | ReadKind::FileStat | ReadKind::DirectoryList => {
                    capability == Capability::FilesRead
                }
            }
    }
    pub fn matches(&self, resource_type: &ResourceType, request: &ReadRequest) -> bool {
        self.supports(resource_type, request.capability()) && self.kind == request.kind()
    }
}

// Signed dispatch envelope is distinct from the execution lease: a lease
// alone is not proof that the job was durably claimed by the control plane.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadDispatch {
    pub lease: crate::execution_authority::Lease,
    pub operation: ReadRequest,
    pub request: Uuid,
    pub job_revision: u64,
    pub claimed_at: u64,
}
impl ReadDispatch {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        if self.request.is_nil()
            || self.job_revision < 2
            || self.claimed_at < self.lease.issued_at
            || self.claimed_at >= self.lease.expires_at
            || self.lease.binding.capability != self.operation.capability()
        {
            return Err(Error::Invalid);
        }
        let mut b = b"arcum-v4/read-dispatch/v1\0".to_vec();
        b.extend_from_slice(self.request.as_bytes());
        b.extend_from_slice(&self.job_revision.to_be_bytes());
        b.extend_from_slice(&self.claimed_at.to_be_bytes());
        b.extend_from_slice(&self.lease.signing_bytes());
        b.extend_from_slice(&self.operation.canonical_bytes()?);
        Ok(b)
    }
}
