//! Typed, bounded connector operations (historical read module). No shell, executable, arbitrary
//! argument vector or secret locator is accepted by this contract.
use crate::{execution_authority::Capability, inventory::ResourceType};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MAX_FILE_READ: u32 = 32_768;
pub const MAX_FILE_CREATE: u32 = 2048;
pub const MAX_UPLOAD_CHUNK: u32 = MAX_FILE_READ;
pub const MAX_UPLOAD_BYTES: u64 = 128 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", deny_unknown_fields, rename_all = "snake_case")]
pub enum UploadStep {
    Status,
    Append {
        offset: u64,
        length: u32,
        content_digest: [u8; 32],
    },
    Publish {
        size: u64,
        content_digest: [u8; 32],
    },
    Abort,
    Verify {
        size: u64,
        content_digest: [u8; 32],
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperationKind {
    HostFacts,
    ServerMetrics,
    ServerDescribe,
    ServiceStatus,
    FileRead,
    FileStat,
    DirectoryList,
    DirectoryCreate,
    DirectoryRemove,
    FileMove,
    FileReplace,
    FileSetMode,
    FileRemove,
    FileCreate,
    TerminalOpen,
    FileUpload,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", deny_unknown_fields, rename_all = "snake_case")]
pub enum OperationRequest {
    TerminalOpen {
        cols: u16,
        rows: u16,
    },
    HostFacts,
    ServerMetrics,
    ServerDescribe {
        revision: u64,
    },
    ServiceStatus {
        unit: String,
    },
    DirectoryCreate {
        path: String,
    },
    DirectoryRemove {
        path: String,
        expected_identity: [u8; 32],
    },
    FileMove {
        from: String,
        to: String,
    },
    FileReplace {
        path: String,
        expected_digest: [u8; 32],
        length: u32,
        content_digest: [u8; 32],
    },
    FileRemove {
        path: String,
        expected_digest: [u8; 32],
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_identity: Option<[u8; 32]>,
    },
    FileSetMode {
        path: String,
        expected_identity: [u8; 32],
        mode: u32,
    },
    FileRemovePinned {
        path: String,
        expected_digest: [u8; 32],
        expected_identity: [u8; 32],
    },
    FileCreate {
        path: String,
        length: u32,
        content_digest: [u8; 32],
    },
    FileUpload {
        path: String,
        upload: Uuid,
        action: UploadStep,
    },
    DirectoryPage {
        path: Option<String>,
        max_entries: u32,
        cursor: Option<DirectoryCursor>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        contains: Option<String>,
    },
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_identity: Option<[u8; 32]>,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unsupported,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryCursor {
    pub after: String,
    pub identity: [u8; 32],
}

impl OperationRequest {
    pub fn kind(&self) -> OperationKind {
        match self {
            Self::TerminalOpen { .. } => OperationKind::TerminalOpen,
            Self::HostFacts => OperationKind::HostFacts,
            Self::ServerMetrics => OperationKind::ServerMetrics,
            Self::ServerDescribe { .. } => OperationKind::ServerDescribe,
            Self::ServiceStatus { .. } => OperationKind::ServiceStatus,
            Self::FileUpload { .. } => OperationKind::FileUpload,
            Self::FileCreate { .. } => OperationKind::FileCreate,
            Self::DirectoryCreate { .. } => OperationKind::DirectoryCreate,
            Self::DirectoryRemove { .. } => OperationKind::DirectoryRemove,
            Self::FileMove { .. } => OperationKind::FileMove,
            Self::FileReplace { .. } => OperationKind::FileReplace,
            Self::FileSetMode { .. } => OperationKind::FileSetMode,
            Self::FileRemove { .. } | Self::FileRemovePinned { .. } => OperationKind::FileRemove,
            Self::DirectoryList { .. } | Self::DirectoryPage { .. } => OperationKind::DirectoryList,
            Self::FileStat { .. } => OperationKind::FileStat,
            Self::FileRead { .. } => OperationKind::FileRead,
        }
    }
    pub fn capability(&self) -> Capability {
        match self.kind() {
            OperationKind::TerminalOpen => Capability::TerminalOpen,
            OperationKind::HostFacts
            | OperationKind::ServerMetrics
            | OperationKind::ServerDescribe
            | OperationKind::ServiceStatus => Capability::InventoryRead,
            OperationKind::FileUpload
            | OperationKind::FileCreate
            | OperationKind::DirectoryCreate
            | OperationKind::DirectoryRemove
            | OperationKind::FileMove
            | OperationKind::FileReplace
            | OperationKind::FileSetMode
            | OperationKind::FileRemove => Capability::FilesWrite,
            OperationKind::FileRead | OperationKind::FileStat | OperationKind::DirectoryList => {
                Capability::FilesRead
            }
        }
    }
    /// Payload bytes travel on the confidential connector channel, never in
    /// the durable authority/dispatch record. The signed digest binds them.
    pub fn validate_payload(&self, payload: &[u8]) -> Result<(), Error> {
        self.canonical_bytes()?;
        match self {
            Self::FileUpload {
                action:
                    UploadStep::Append {
                        length,
                        content_digest,
                        ..
                    },
                ..
            }
            | Self::FileCreate {
                length,
                content_digest,
                ..
            }
            | Self::FileReplace {
                length,
                content_digest,
                ..
            } if payload.len() == *length as usize
                && crate::execution_authority::operation_digest(payload) == *content_digest =>
            {
                Ok(())
            }
            Self::FileUpload {
                action: UploadStep::Append { .. },
                ..
            }
            | Self::FileCreate { .. }
            | Self::FileReplace { .. } => Err(Error::Invalid),
            _ if payload.is_empty() => Ok(()),
            _ => Err(Error::Invalid),
        }
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut b = b"arcum-v4/connector-read/v1\0".to_vec();
        match self {
            Self::TerminalOpen { cols, rows } => {
                if !(1..=500).contains(cols) || !(1..=200).contains(rows) {
                    return Err(Error::Invalid);
                }
                b.push(13);
                b.extend_from_slice(&cols.to_be_bytes());
                b.extend_from_slice(&rows.to_be_bytes());
            }
            Self::HostFacts => b.push(1),
            Self::ServerMetrics => b.push(6),
            Self::ServerDescribe { revision } => {
                if *revision == 0 {
                    return Err(Error::Invalid);
                }
                b.push(8);
                b.extend_from_slice(&revision.to_be_bytes());
            }
            Self::ServiceStatus { unit } => {
                if unit.len() > 128
                    || !unit.ends_with(".service")
                    || unit.starts_with('-')
                    || unit.starts_with('.')
                    || !unit.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b':')
                    })
                {
                    return Err(Error::Invalid);
                }
                b.push(7);
                b.extend_from_slice(&(unit.len() as u32).to_be_bytes());
                b.extend_from_slice(unit.as_bytes());
            }
            Self::FileMove { from, to } => {
                validate_path(from)?;
                validate_path(to)?;
                if from == to {
                    return Err(Error::Invalid);
                }
                b.push(10);
                for path in [from, to] {
                    b.extend_from_slice(&(path.len() as u32).to_be_bytes());
                    b.extend_from_slice(path.as_bytes());
                }
            }
            Self::FileReplace {
                path,
                expected_digest,
                length,
                content_digest,
            } => {
                validate_path(path)?;
                if *length > MAX_FILE_CREATE
                    || *expected_digest == [0; 32]
                    || *content_digest == [0; 32]
                {
                    return Err(Error::Invalid);
                }
                b.push(11);
                b.extend_from_slice(&(path.len() as u32).to_be_bytes());
                b.extend_from_slice(path.as_bytes());
                b.extend_from_slice(expected_digest);
                b.extend_from_slice(&length.to_be_bytes());
                b.extend_from_slice(content_digest);
            }
            Self::FileRemove {
                path,
                expected_digest,
                expected_identity,
            } => {
                validate_path(path)?;
                if *expected_digest == [0; 32] {
                    return Err(Error::Invalid);
                }
                b.push(12);
                b.extend_from_slice(&(path.len() as u32).to_be_bytes());
                b.extend_from_slice(path.as_bytes());
                b.extend_from_slice(expected_digest);
                if let Some(identity) = expected_identity {
                    if *identity == [0; 32] {
                        return Err(Error::Invalid);
                    }
                    b.extend_from_slice(identity);
                }
            }
            Self::FileSetMode {
                path,
                expected_identity,
                mode,
            } => {
                validate_path(path)?;
                if *expected_identity == [0; 32] || !matches!(*mode, 0o600 | 0o700) {
                    return Err(Error::Invalid);
                }
                b.push(18);
                b.extend_from_slice(&(path.len() as u32).to_be_bytes());
                b.extend_from_slice(path.as_bytes());
                b.extend_from_slice(expected_identity);
                b.extend_from_slice(&mode.to_be_bytes());
            }
            Self::FileRemovePinned {
                path,
                expected_digest,
                expected_identity,
            } => {
                validate_path(path)?;
                if *expected_digest == [0; 32] || *expected_identity == [0; 32] {
                    return Err(Error::Invalid);
                }
                b.push(17);
                b.extend_from_slice(&(path.len() as u32).to_be_bytes());
                b.extend_from_slice(path.as_bytes());
                b.extend_from_slice(expected_digest);
                b.extend_from_slice(expected_identity);
            }
            Self::DirectoryRemove {
                path,
                expected_identity,
            } => {
                validate_path(path)?;
                if *expected_identity == [0; 32] {
                    return Err(Error::Invalid);
                }
                b.push(19);
                b.extend_from_slice(&(path.len() as u32).to_be_bytes());
                b.extend_from_slice(path.as_bytes());
                b.extend_from_slice(expected_identity);
            }
            Self::DirectoryCreate { path } => {
                validate_path(path)?;
                b.push(9);
                b.extend_from_slice(&(path.len() as u32).to_be_bytes());
                b.extend_from_slice(path.as_bytes());
            }
            Self::FileCreate {
                path,
                length,
                content_digest,
            } => {
                validate_path(path)?;
                if *length > MAX_FILE_CREATE || *content_digest == [0; 32] {
                    return Err(Error::Invalid);
                }
                b.push(5);
                b.extend_from_slice(&(path.len() as u32).to_be_bytes());
                b.extend_from_slice(path.as_bytes());
                b.extend_from_slice(&length.to_be_bytes());
                b.extend_from_slice(content_digest);
            }

            Self::DirectoryPage {
                path,
                max_entries,
                cursor,
                contains,
            } => {
                b.push(16);
                b.extend_from_slice(
                    &Self::DirectoryList {
                        path: path.clone(),
                        max_entries: *max_entries,
                    }
                    .canonical_bytes()?,
                );
                if let Some(cursor) = cursor {
                    validate_path(&cursor.after)?;
                    if cursor.after.contains('/') {
                        return Err(Error::Invalid);
                    }
                    b.push(1);
                    b.extend_from_slice(&(cursor.after.len() as u32).to_be_bytes());
                    b.extend_from_slice(cursor.after.as_bytes());
                    b.extend_from_slice(&cursor.identity);
                } else {
                    b.push(0);
                }
                if let Some(contains) = contains {
                    if contains.is_empty()
                        || contains.len() > 255
                        || contains.chars().any(char::is_control)
                    {
                        return Err(Error::Invalid);
                    }
                    b.extend_from_slice(&(contains.len() as u32).to_be_bytes());
                    b.extend_from_slice(contains.as_bytes());
                }
            }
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

            Self::FileUpload {
                path,
                upload,
                action,
            } => {
                validate_path(path)?;
                if upload.is_nil() {
                    return Err(Error::Invalid);
                }
                b.push(15);
                b.extend_from_slice(&(path.len() as u32).to_be_bytes());
                b.extend_from_slice(path.as_bytes());
                b.extend_from_slice(upload.as_bytes());
                match action {
                    UploadStep::Status => b.push(1),
                    UploadStep::Append {
                        offset,
                        length,
                        content_digest,
                    } => {
                        if !(1..=MAX_UPLOAD_CHUNK).contains(length)
                            || offset
                                .checked_add(u64::from(*length))
                                .is_none_or(|end| end > MAX_UPLOAD_BYTES)
                            || *content_digest == [0; 32]
                        {
                            return Err(Error::Invalid);
                        }
                        b.push(2);
                        b.extend_from_slice(&offset.to_be_bytes());
                        b.extend_from_slice(&length.to_be_bytes());
                        b.extend_from_slice(content_digest);
                    }
                    UploadStep::Publish {
                        size,
                        content_digest,
                    }
                    | UploadStep::Verify {
                        size,
                        content_digest,
                    } => {
                        if *size > MAX_UPLOAD_BYTES
                            || *content_digest == [0; 32]
                            || (*size == 0
                                && *content_digest
                                    != crate::execution_authority::operation_digest(&[]))
                        {
                            return Err(Error::Invalid);
                        }
                        b.push(if matches!(action, UploadStep::Verify { .. }) {
                            5
                        } else {
                            3
                        });
                        b.extend_from_slice(&size.to_be_bytes());
                        b.extend_from_slice(content_digest);
                    }
                    UploadStep::Abort => b.push(4),
                }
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
                expected_identity,
            } => {
                validate_path(path)?;
                if *length == 0
                    || *length > MAX_FILE_READ
                    || offset.checked_add(u64::from(*length)).is_none()
                    || expected_identity == &Some([0; 32])
                {
                    return Err(Error::Invalid);
                }
                b.push(if expected_identity.is_some() { 14 } else { 2 });
                b.extend_from_slice(&(path.len() as u32).to_be_bytes());
                b.extend_from_slice(path.as_bytes());
                b.extend_from_slice(&offset.to_be_bytes());
                b.extend_from_slice(&length.to_be_bytes());
                if let Some(identity) = expected_identity {
                    b.extend_from_slice(identity);
                }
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
pub struct OperationTool {
    pub id: Uuid,
    pub resource_type: ResourceType,
    pub version: u64,
    pub adapter: Uuid,
    pub adapter_version: u64,
    pub kind: OperationKind,
    pub active: bool,
}
impl OperationTool {
    pub fn supports(&self, resource_type: &ResourceType, capability: Capability) -> bool {
        self.active
            && !self.id.is_nil()
            && !self.adapter.is_nil()
            && self.version != 0
            && self.adapter_version != 0
            && &self.resource_type == resource_type
            && match self.kind {
                OperationKind::TerminalOpen => {
                    resource_type.id == "server" && capability == Capability::TerminalOpen
                }
                OperationKind::FileUpload
                | OperationKind::FileCreate
                | OperationKind::DirectoryCreate
                | OperationKind::DirectoryRemove
                | OperationKind::FileMove
                | OperationKind::FileReplace
                | OperationKind::FileSetMode
                | OperationKind::FileRemove => {
                    matches!(resource_type.id.as_str(), "server" | "storage")
                        && capability == Capability::FilesWrite
                }
                OperationKind::HostFacts
                | OperationKind::ServerMetrics
                | OperationKind::ServerDescribe
                | OperationKind::ServiceStatus => {
                    resource_type.id == "server" && capability == Capability::InventoryRead
                }
                OperationKind::FileRead
                | OperationKind::FileStat
                | OperationKind::DirectoryList => capability == Capability::FilesRead,
            }
    }
    pub fn matches(&self, resource_type: &ResourceType, request: &OperationRequest) -> bool {
        self.supports(resource_type, request.capability()) && self.kind == request.kind()
    }
}

// Signed dispatch envelope is distinct from the execution lease: a lease
// alone is not proof that the job was durably claimed by the control plane.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationDispatch {
    pub lease: crate::execution_authority::Lease,
    pub operation: OperationRequest,
    pub request: Uuid,
    pub job_revision: u64,
    pub claimed_at: u64,
}
impl OperationDispatch {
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

// Compatibility names for the original read-only implementation. Callers
// must still use the read-only entry points when accepting arbitrary requests.
pub type ReadKind = OperationKind;
pub type ReadRequest = OperationRequest;
pub type ReadTool = OperationTool;
pub type ReadDispatch = OperationDispatch;

#[cfg(test)]
mod move_tests {
    use super::*;
    #[test]
    fn file_move_binds_both_paths_and_refuses_unsafe_paths() {
        let make = |from: &str, to: &str| OperationRequest::FileMove {
            from: from.into(),
            to: to.into(),
        };
        let good = make("a/report", "b/report");
        assert_eq!(good.capability(), Capability::FilesWrite);
        assert!(good.validate_payload(&[]).is_ok());
        assert!(good.validate_payload(b"unexpected").is_err());
        let bytes = good.canonical_bytes().unwrap();
        assert_ne!(
            bytes,
            make("a/report", "b/other").canonical_bytes().unwrap()
        );
        assert_ne!(
            bytes,
            make("b/report", "a/report").canonical_bytes().unwrap()
        );
        for bad in [
            make("a", "a"),
            make("../a", "b"),
            make("a", "/b"),
            make("a", "b/../c"),
            make("", "b"),
        ] {
            assert_eq!(bad.canonical_bytes(), Err(Error::Invalid));
        }
    }
}

#[cfg(test)]
mod small_mutation_tests {
    use super::*;
    use crate::execution_authority::operation_digest;
    #[test]
    fn pinned_file_read_binds_identity_and_retains_legacy_encoding() {
        let preview: ReadRequest = serde_json::from_value(serde_json::json!({
            "operation": "file_read", "path": "docs/a", "offset": 5, "length": 2
        }))
        .unwrap();
        let mut expected = b"arcum-v4/connector-read/v1\0".to_vec();
        expected.push(2);
        expected.extend_from_slice(&6u32.to_be_bytes());
        expected.extend_from_slice(b"docs/a");
        expected.extend_from_slice(&5u64.to_be_bytes());
        expected.extend_from_slice(&2u32.to_be_bytes());
        assert_eq!(preview.canonical_bytes().unwrap(), expected);
        assert!(serde_json::to_value(preview)
            .unwrap()
            .get("expected_identity")
            .is_none());

        let pinned = |identity| ReadRequest::FileRead {
            path: "docs/a".into(),
            offset: 5,
            length: 2,
            expected_identity: Some(identity),
        };
        expected[b"arcum-v4/connector-read/v1\0".len()] = 14;
        expected.extend_from_slice(&[7; 32]);
        assert_eq!(pinned([7; 32]).canonical_bytes().unwrap(), expected);
        assert_ne!(pinned([8; 32]).canonical_bytes().unwrap(), expected);
        assert!(pinned([0; 32]).canonical_bytes().is_err());
    }

    #[test]
    fn small_mutations_bind_old_and_new_content_and_path() {
        let old = operation_digest(b"old");
        let replacement = |path: &str, expected_digest: [u8; 32]| OperationRequest::FileReplace {
            path: path.into(),
            expected_digest,
            length: 3,
            content_digest: operation_digest(b"new"),
        };
        let a = replacement("docs/a", old);
        assert_eq!(a.capability(), Capability::FilesWrite);
        assert!(a.validate_payload(b"new").is_ok());
        assert!(a.validate_payload(b"bad").is_err());
        assert_ne!(
            a.canonical_bytes(),
            replacement("docs/b", old).canonical_bytes()
        );
        assert_ne!(
            a.canonical_bytes(),
            replacement("docs/a", operation_digest(b"stale")).canonical_bytes()
        );
        assert!(replacement("../a", old).canonical_bytes().is_err());
        assert!(replacement("docs/a", [0; 32]).canonical_bytes().is_err());
        let remove = OperationRequest::FileRemove {
            path: "docs/a".into(),
            expected_digest: old,
            expected_identity: None,
        };
        assert_eq!(remove.capability(), Capability::FilesWrite);
        assert!(remove.validate_payload(&[]).is_ok());
        assert!(remove.validate_payload(b"x").is_err());
        assert_ne!(remove.canonical_bytes(), a.canonical_bytes());
        let identity = [8; 32];
        let guarded = OperationRequest::FileRemove {
            path: "docs/a".into(),
            expected_digest: old,
            expected_identity: Some(identity),
        };
        let mut expected = remove.canonical_bytes().unwrap();
        expected.extend_from_slice(&identity);
        assert_eq!(guarded.canonical_bytes().unwrap(), expected);
        let pinned = |expected_identity| OperationRequest::FileRemovePinned {
            path: "docs/a".into(),
            expected_digest: old,
            expected_identity,
        };
        assert_eq!(pinned(identity).kind(), guarded.kind());
        assert_ne!(
            pinned(identity).canonical_bytes(),
            guarded.canonical_bytes()
        );
        assert!(pinned([0; 32]).canonical_bytes().is_err());
        assert!(pinned(identity).validate_payload(b"x").is_err());
    }
}
