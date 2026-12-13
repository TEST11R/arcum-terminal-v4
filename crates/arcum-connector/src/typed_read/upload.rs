//! Private connector staging for signed, create-only uploads.
use super::{file_identity, lock_write_root, move_parent, unix_now, ReadError};
use arcum_domain::{
    execution_authority::{operation_digest, operation_hasher, Actor, Binding},
    typed_read::{ReadDispatch, ReadRequest, UploadStep, MAX_UPLOAD_BYTES},
};
use sha2::Digest;
use std::{
    ffi::CString,
    fs::File,
    io::{ErrorKind, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{FileExt, MetadataExt},
    },
};

const MAX_STAGED: usize = 32;
const MAX_RECEIPTS: usize = 4096;
const RECEIPT_BYTES: usize = 72;

fn before(expires: u64) -> Result<(), ReadError> {
    if unix_now()? >= expires {
        return Err(ReadError::Stale);
    }
    Ok(())
}

fn staging(journal: &File) -> Result<File, ReadError> {
    let name = c"upload-staging";
    let result = unsafe { libc::mkdirat(journal.as_raw_fd(), name.as_ptr(), 0o700) };
    if result == 0 {
        journal.sync_all().map_err(|_| ReadError::Io)?;
    } else if std::io::Error::last_os_error().kind() != ErrorKind::AlreadyExists {
        return Err(ReadError::Io);
    }
    let (dir, _) = move_parent(journal, "upload-staging/item")?;
    lock_write_root(&dir)?;
    Ok(dir)
}

// The staging lock is held across every operation, including receipt access.
// Keep completed receipts outside the bounded active staging directory.
fn receipts(journal: &File) -> Result<File, ReadError> {
    let result = unsafe { libc::mkdirat(journal.as_raw_fd(), c"upload-receipts".as_ptr(), 0o700) };
    if result == 0 {
        journal.sync_all().map_err(|_| ReadError::Io)?;
    } else if std::io::Error::last_os_error().kind() != ErrorKind::AlreadyExists {
        return Err(ReadError::Io);
    }
    let (dir, _) = move_parent(journal, "upload-receipts/item")?;
    Ok(dir)
}

struct Publication {
    size: u64,
    digest: [u8; 32],
    identity: [u8; 32],
}

fn load_receipt(dir: &File, name: &CString) -> Result<Option<Publication>, ReadError> {
    let Some(mut file) = open_stage(dir, name, libc::O_RDONLY)? else {
        return Ok(None);
    };
    if file.metadata().map_err(|_| ReadError::Io)?.len() != RECEIPT_BYTES as u64 {
        return Err(ReadError::Stale);
    }
    let mut bytes = [0; RECEIPT_BYTES];
    file.read_exact(&mut bytes).map_err(|_| ReadError::Io)?;
    let mut size = [0; 8];
    let mut digest = [0; 32];
    let mut identity = [0; 32];
    size.copy_from_slice(&bytes[..8]);
    digest.copy_from_slice(&bytes[8..40]);
    identity.copy_from_slice(&bytes[40..]);
    let size = u64::from_be_bytes(size);
    if size > MAX_UPLOAD_BYTES || identity == [0; 32] {
        return Err(ReadError::Stale);
    }
    Ok(Some(Publication { size, digest, identity }))
}

fn reserve_receipt(dir: &File) -> Result<(), ReadError> {
    let entries = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))
        .map_err(|_| ReadError::Io)?;
    if entries.take(MAX_RECEIPTS).count() >= MAX_RECEIPTS {
        return Err(ReadError::Denied);
    }
    Ok(())
}

fn save_receipt(dir: &File, name: &CString, receipt: &Publication) -> Result<(), ReadError> {
    let mut file = open_stage(dir, name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?
        .ok_or(ReadError::Io)?;
    file.write_all(&receipt.size.to_be_bytes())
        .and_then(|()| file.write_all(&receipt.digest))
        .and_then(|()| file.write_all(&receipt.identity))
        .and_then(|()| file.sync_all())
        .map_err(|_| ReadError::Io)?;
    dir.sync_all().map_err(|_| ReadError::Io)
}

fn current_publication(
    parent: &File,
    name: &CString,
    receipt: &Publication,
    expires: u64,
) -> Result<File, ReadError> {
    before(expires)?;
    let file = open_stage(parent, name, libc::O_RDONLY)?.ok_or(ReadError::Stale)?;
    let metadata = file.metadata().map_err(|_| ReadError::Io)?;
    if metadata.len() != receipt.size || file_identity(&metadata) != receipt.identity {
        return Err(ReadError::Stale);
    }
    Ok(file)
}

fn verify_publication(
    parent: &File,
    name: &CString,
    receipt: &Publication,
    expires: u64,
) -> Result<(), ReadError> {
    let mut file = current_publication(parent, name, receipt, expires)?;
    let mut hash = operation_hasher();
    let mut remaining = receipt.size;
    let mut buffer = [0; 32768];
    while remaining != 0 {
        before(expires)?;
        let count = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..count]).map_err(|_| ReadError::Io)?;
        hash.update(&buffer[..count]);
        remaining -= count as u64;
    }
    if <[u8; 32]>::from(hash.finalize()) != receipt.digest
        || file_identity(&file.metadata().map_err(|_| ReadError::Io)?) != receipt.identity
    {
        return Err(ReadError::Stale);
    }
    // Reopen the name: the original file handle alone is not evidence that
    // the destination still refers to that file.
    current_publication(parent, name, receipt, expires)?;
    Ok(())
}

fn entry_name(
    binding: &Binding,
    parent: &File,
    path: &str,
    upload: uuid::Uuid,
) -> Result<CString, ReadError> {
    let mut identity = b"arcum/upload-stage/v1\0".to_vec();
    for id in [
        binding.ship,
        binding.resource,
        binding.connector,
        binding.actor,
        binding.membership_or_delegation,
        binding.grant,
        binding.tool,
        binding.adapter,
        upload,
    ] {
        identity.extend_from_slice(id.as_bytes());
    }
    let metadata = parent.metadata().map_err(|_| ReadError::Io)?;
    for revision in [
        binding.connector_generation,
        binding.authority_revision,
        binding.grant_revision,
        binding.resource_revision,
        binding.policy_revision,
        binding.tool_version,
        binding.adapter_version,
        metadata.dev(),
        metadata.ino(),
    ] {
        identity.extend_from_slice(&revision.to_be_bytes());
    }
    identity.extend_from_slice(path.as_bytes());
    CString::new(hex::encode(operation_digest(&identity))).map_err(|_| ReadError::Denied)
}

fn open_stage(dir: &File, name: &CString, flags: i32) -> Result<Option<File>, ReadError> {
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0o600,
        )
    };
    if fd < 0 {
        return if std::io::Error::last_os_error().kind() == ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(ReadError::Io)
        };
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata().map_err(|_| ReadError::Io)?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o600
        || metadata.len() > MAX_UPLOAD_BYTES
    {
        return Err(ReadError::Denied);
    }
    Ok(Some(file))
}

fn append(
    dir: &File,
    name: &CString,
    offset: u64,
    bytes: &[u8],
    expires: u64,
) -> Result<u64, ReadError> {
    before(expires)?;
    let file = match open_stage(dir, name, libc::O_RDWR)? {
        Some(file) => file,
        None if offset == 0 => {
            let entries = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))
                .map_err(|_| ReadError::Io)?;
            if entries.take(MAX_STAGED).count() >= MAX_STAGED {
                return Err(ReadError::Denied);
            }
            open_stage(dir, name, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL)?
                .ok_or(ReadError::Io)?
        }
        None => return Err(ReadError::Stale),
    };
    let existing = file.metadata().map_err(|_| ReadError::Io)?.len();
    if offset > existing {
        return Err(ReadError::Stale);
    }
    let overlap = (existing - offset).min(bytes.len() as u64) as usize;
    let mut known = vec![0; overlap];
    file.read_exact_at(&mut known, offset)
        .map_err(|_| ReadError::Io)?;
    if known != bytes[..overlap] {
        return Err(ReadError::Stale);
    }
    let tail = &bytes[overlap..];
    if !tail.is_empty() {
        before(expires)?;
        file.write_all_at(tail, existing)
            .map_err(|_| ReadError::Io)?;
    }
    file.sync_data().map_err(|_| ReadError::Io)?;
    dir.sync_all().map_err(|_| ReadError::Io)?;
    Ok(existing + tail.len() as u64)
}

fn publish(
    stage: (&File, &CString),
    destination: (&File, &CString),
    size: u64,
    expected: &[u8; 32],
    expires: u64,
) -> Result<Publication, ReadError> {
    let (dir, name) = stage;
    let (target, destination_name) = destination;
    let mut file = open_stage(dir, name, libc::O_RDONLY)?.ok_or(ReadError::Stale)?;
    if file.metadata().map_err(|_| ReadError::Io)?.len() != size {
        return Err(ReadError::Stale);
    }
    let mut hash = operation_hasher();
    let mut remaining = size;
    let mut buf = [0; 32768];
    while remaining > 0 {
        before(expires)?;
        let count = remaining.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..count])
            .map_err(|_| ReadError::Io)?;
        hash.update(&buf[..count]);
        remaining -= count as u64;
    }
    let digest: [u8; 32] = hash.finalize().into();
    if digest != *expected {
        return Err(ReadError::Stale);
    }
    file.sync_all().map_err(|_| ReadError::Io)?;
    before(expires)?;
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            dir.as_raw_fd(),
            name.as_ptr(),
            target.as_raw_fd(),
            destination_name.as_ptr(),
            1u32,
        )
    };
    if result != 0 {
        return Err(ReadError::Io);
    }
    target.sync_all().map_err(|_| ReadError::Io)?;
    dir.sync_all().map_err(|_| ReadError::Io)?;
    let receipt = Publication {
        size,
        digest,
        identity: file_identity(&file.metadata().map_err(|_| ReadError::Io)?),
    };
    current_publication(target, destination_name, &receipt, expires)?;
    Ok(receipt)
}

pub(super) fn execute(
    root: &File,
    journal: &File,
    dispatch: &ReadDispatch,
    bytes: &[u8],
    expires: u64,
) -> Result<Vec<u8>, ReadError> {
    let ReadRequest::FileUpload {
        path,
        upload,
        action,
    } = &dispatch.operation
    else {
        return Err(ReadError::Unsupported);
    };
    let binding = &dispatch.lease.binding;
    if binding.actor_kind != Actor::Member {
        return Err(ReadError::Denied);
    }
    let (parent, destination_name) = move_parent(root, path)?;
    let name = entry_name(binding, &parent, path, *upload)?;
    before(expires)?;
    let dir = staging(journal)?;
    if dir.metadata().map_err(|_| ReadError::Io)?.dev()
        != parent.metadata().map_err(|_| ReadError::Io)?.dev()
    {
        return Err(ReadError::Denied);
    }
    let receipt_dir = receipts(journal)?;
    before(expires)?;
    let receipt = load_receipt(&receipt_dir, &name)?;
    let status = match action {
        UploadStep::Status => {
            let file = open_stage(&dir, &name, libc::O_RDONLY)?;
            let received = file
                .as_ref()
                .map(File::metadata)
                .transpose()
                .map_err(|_| ReadError::Io)?
                .map_or(0, |m| m.len());
            let published_size = if let Some(receipt) = &receipt {
                if file.is_some() {
                    return Err(ReadError::Stale);
                }
                current_publication(&parent, &destination_name, receipt, expires)?;
                Some(receipt.size)
            } else {
                None
            };
            serde_json::json!({"received":received,"staged":file.is_some(),"published_size":published_size})
        }
        UploadStep::Append { offset, .. } => {
            if receipt.is_some() {
                return Err(ReadError::Stale);
            }
            let received = append(&dir, &name, *offset, bytes, expires)?;
            serde_json::json!({"received":received,"staged":true})
        }
        UploadStep::Publish {
            size,
            content_digest,
        } => {
            if let Some(receipt) = &receipt {
                if receipt.size != *size || receipt.digest != *content_digest
                    || open_stage(&dir, &name, libc::O_RDONLY)?.is_some()
                {
                    return Err(ReadError::Stale);
                }
                verify_publication(&parent, &destination_name, receipt, expires)?;
                receipt_dir.sync_all().map_err(|_| ReadError::Io)?;
            } else {
                // Reserve bounded journal capacity before an irreversible rename.
                reserve_receipt(&receipt_dir)?;
                if *size == 0 && append(&dir, &name, 0, &[], expires)? != 0 {
                    return Err(ReadError::Stale);
                }
                let completed = publish(
                    (&dir, &name),
                    (&parent, &destination_name),
                    *size,
                    content_digest,
                    expires,
                )?;
                // A failure between rename and this durable receipt remains
                // uncertain. Never infer publication from equal destination bytes.
                save_receipt(&receipt_dir, &name, &completed)?;
            }
            serde_json::json!({"published":true,"size_bytes":size})
        }
        UploadStep::Verify { size, content_digest } => {
            let receipt = receipt.as_ref().ok_or(ReadError::Stale)?;
            if receipt.size != *size || receipt.digest != *content_digest {
                return Err(ReadError::Stale);
            }
            verify_publication(&parent, &destination_name, receipt, expires)?;
            serde_json::json!({"published":true,"verified":true,"size_bytes":size})
        }
        UploadStep::Abort => {
            // A publication receipt is not staging and cannot be erased by abort.
            if receipt.is_some() {
                return serde_json::to_vec(&serde_json::json!({"discarded":false}))
                    .map_err(|_| ReadError::Io);
            }
            let exists = open_stage(&dir, &name, libc::O_RDONLY)?.is_some();
            if exists {
                before(expires)?;
                if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
                    return Err(ReadError::Io);
                }
                dir.sync_all().map_err(|_| ReadError::Io)?;
            }
            serde_json::json!({"discarded":exists})
        }
    };
    serde_json::to_vec(&status).map_err(|_| ReadError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{file_attestor::proof_test_dispatch, typed_read::root_dir};
    use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};
    use uuid::Uuid;

    #[test]
    fn upload_dispatch_preserves_small_frames_and_accepts_bounded_large_payloads() {
        use arcum_domain::{
            read_wire::{receive_dispatch, send_dispatch, SignedDispatch, MAX_REQUEST},
            typed_read::{MAX_FILE_CREATE, MAX_UPLOAD_CHUNK},
        };
        for length in [MAX_FILE_CREATE, MAX_UPLOAD_CHUNK] {
            let payload = vec![255; length as usize];
            let dispatch = proof_test_dispatch(ReadRequest::FileUpload {
                path: "output".into(),
                upload: Uuid::new_v4(),
                action: UploadStep::Append {
                    offset: 0,
                    length,
                    content_digest: operation_digest(&payload),
                },
            });
            let request = SignedDispatch {
                dispatch,
                lease_signature: vec![0; 64],
                dispatch_signature: vec![0; 64],
                payload,
            };
            let mut wire = Vec::new();
            send_dispatch(&mut wire, &request).unwrap();
            assert_eq!(wire[4], if length == MAX_FILE_CREATE { 1 } else { 3 });
            assert_eq!(wire.len() > MAX_REQUEST, length > MAX_FILE_CREATE);
            assert_eq!(receive_dispatch(&mut wire.as_slice()).unwrap(), request);
            wire[4] = if length == MAX_FILE_CREATE { 3 } else { 1 };
            assert!(receive_dispatch(&mut wire.as_slice()).is_err());
        }
    }

    #[test]
    fn upload_survives_reopen_and_publishes_only_verified_bytes() {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let root = Cleanup(std::env::temp_dir().join(format!("arcum-upload-{}", Uuid::new_v4())));
        let destination = root.0.join("dest");
        let journal = root.0.join("journal");
        for path in [&root.0, &destination, &journal] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let upload = Uuid::new_v4();
        let operation = |action| ReadRequest::FileUpload {
            path: "output".into(),
            upload,
            action,
        };
        let mut dispatch = proof_test_dispatch(operation(UploadStep::Status));
        let expires = unix_now().unwrap() + 30;
        let mut run = |action, bytes: &[u8]| {
            dispatch.operation = operation(action);
            dispatch.operation.validate_payload(bytes).unwrap();
            let output = execute(
                &root_dir(&destination, true).unwrap(),
                &root_dir(&journal, true).unwrap(),
                &dispatch,
                bytes,
                expires,
            )?;
            Ok::<serde_json::Value, ReadError>(serde_json::from_slice(&output).unwrap())
        };
        let append = |offset, bytes: &[u8]| UploadStep::Append {
            offset,
            length: bytes.len() as u32,
            content_digest: operation_digest(bytes),
        };
        let first = vec![7; 2048];
        let second = b"tail";
        let large = vec![255; arcum_domain::typed_read::MAX_UPLOAD_CHUNK as usize];
        assert_eq!(run(UploadStep::Status, &[]).unwrap()["received"], 0);
        assert_eq!(run(append(0, &first), &first).unwrap()["received"], 2048);
        assert!(!destination.join("output").exists());
        assert_eq!(run(UploadStep::Status, &[]).unwrap()["received"], 2048);
        assert_eq!(run(append(0, &first), &first).unwrap()["received"], 2048);
        assert!(matches!(
            run(append(2049, second), second),
            Err(ReadError::Stale)
        ));
        assert!(matches!(
            run(append(0, b"bad"), b"bad"),
            Err(ReadError::Stale)
        ));
        assert_eq!(run(append(2048, second), second).unwrap()["received"], 2052);
        let complete = 2052 + large.len() as u64;
        assert_eq!(
            run(append(2052, &large), &large).unwrap()["received"],
            complete
        );
        assert_eq!(
            run(append(2052, &large), &large).unwrap()["received"],
            complete
        );
        let empty = UploadStep::Publish {
            size: 0,
            content_digest: operation_digest(&[]),
        };
        assert!(matches!(run(empty.clone(), &[]), Err(ReadError::Stale)));
        let mut expected = first;
        expected.extend_from_slice(second);
        expected.extend_from_slice(&large);
        let publish = |digest| UploadStep::Publish {
            size: expected.len() as u64,
            content_digest: digest,
        };
        assert!(matches!(
            run(publish(operation_digest(b"bad")), &[]),
            Err(ReadError::Stale)
        ));
        fs::write(destination.join("output"), b"existing").unwrap();
        assert!(run(publish(operation_digest(&expected)), &[]).is_err());
        assert_eq!(fs::read(destination.join("output")).unwrap(), b"existing");
        fs::remove_file(destination.join("output")).unwrap();
        assert_eq!(
            run(publish(operation_digest(&expected)), &[]).unwrap()["published"],
            true
        );
        assert_eq!(fs::read(destination.join("output")).unwrap(), expected);
        assert_eq!(run(UploadStep::Status, &[]).unwrap()["staged"], false);
        assert_eq!(run(UploadStep::Status, &[]).unwrap()["published_size"], complete);
        assert_eq!(
            run(publish(operation_digest(&expected)), &[]).unwrap()["published"],
            true
        );
        assert!(matches!(run(append(0, second), second), Err(ReadError::Stale)));
        assert_eq!(run(UploadStep::Abort, &[]).unwrap()["discarded"], false);
        assert_eq!(fs::read(destination.join("output")).unwrap(), expected);
        fs::rename(destination.join("output"), destination.join("old-output")).unwrap();
        fs::write(destination.join("output"), &expected).unwrap();
        assert!(run(publish(operation_digest(&expected)), &[]).is_err());
        assert!(run(UploadStep::Status, &[]).is_err());
    }
}
