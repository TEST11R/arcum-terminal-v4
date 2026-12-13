//! Private connector staging for signed, create-only uploads.
use super::{lock_write_root, move_parent, unix_now, ReadError};
use arcum_domain::{
    execution_authority::{operation_digest, operation_hasher, Actor, Binding},
    typed_read::{ReadDispatch, ReadRequest, UploadStep, MAX_UPLOAD_BYTES},
};
use sha2::Digest;
use std::{
    ffi::CString,
    fs::File,
    io::{ErrorKind, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{FileExt, MetadataExt},
    },
};

const MAX_STAGED: usize = 32;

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

// Separate from the stage quota. Only a fixed-size commitment is retained.
// Slot collisions evict evidence and fail closed, never authorize another upload.
fn receipt_slot(name: &CString) -> Result<CString, ReadError> {
    CString::new([b"upload-proof-".as_slice(), &name.as_bytes()[..4]].concat())
        .map_err(|_| ReadError::Denied)
}

fn commitment(name: &CString, file: &File, digest: &[u8; 32]) -> Result<[u8; 32], ReadError> {
    let metadata = file.metadata().map_err(|_| ReadError::Io)?;
    let mut material = b"arcum/published-upload/v1\0".to_vec();
    material.extend_from_slice(name.as_bytes());
    material.extend_from_slice(&super::file_identity(&metadata));
    material.extend_from_slice(digest);
    Ok(operation_digest(&material))
}

fn verify_contents(
    mut file: &File,
    size: u64,
    expected: &[u8; 32],
    expires: u64,
) -> Result<(), ReadError> {
    let initial = super::file_identity(&file.metadata().map_err(|_| ReadError::Io)?);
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
    if super::file_identity(&file.metadata().map_err(|_| ReadError::Io)?) != initial {
        return Err(ReadError::Stale);
    }
    Ok(())
}

fn verify_publication(
    journal: &File,
    name: &CString,
    destination: (&File, &CString),
    size: u64,
    digest: &[u8; 32],
    expires: u64,
) -> Result<(), ReadError> {
    let slot = receipt_slot(name)?;
    let receipt = open_stage(journal, &slot, libc::O_RDONLY)?.ok_or(ReadError::Stale)?;
    if receipt.metadata().map_err(|_| ReadError::Io)?.len() != 32 {
        return Err(ReadError::Stale);
    }
    let mut proof = [0; 32];
    receipt
        .read_exact_at(&mut proof, 0)
        .map_err(|_| ReadError::Io)?;
    let current =
        || open_stage(destination.0, destination.1, libc::O_RDONLY)?.ok_or(ReadError::Stale);
    let file = current()?;
    if commitment(name, &file, digest)? != proof {
        return Err(ReadError::Stale);
    }
    verify_contents(&file, size, digest, expires)?;
    before(expires)?;
    if commitment(name, &current()?, digest)? != proof {
        return Err(ReadError::Stale);
    }
    Ok(())
}

fn publish(
    journal: &File,
    stage: (&File, &CString),
    destination: (&File, &CString),
    size: u64,
    expected: &[u8; 32],
    expires: u64,
) -> Result<(), ReadError> {
    let (dir, name) = stage;
    let (target, destination_name) = destination;
    let file = open_stage(dir, name, libc::O_RDONLY)?.ok_or(ReadError::Stale)?;
    verify_contents(&file, size, expected, expires)?;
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
    let proof = commitment(name, &file, expected)?;
    let slot = receipt_slot(name)?;
    // A torn write can never match a new commitment. Serialize under the
    // staging lock, and sync the receipt before returning publication success.
    let receipt = open_stage(journal, &slot, libc::O_RDWR | libc::O_CREAT)?.ok_or(ReadError::Io)?;
    receipt.set_len(0).map_err(|_| ReadError::Io)?;
    receipt.write_all_at(&proof, 0).map_err(|_| ReadError::Io)?;
    receipt
        .sync_all()
        .and_then(|_| journal.sync_all())
        .map_err(|_| ReadError::Io)?;
    Ok(())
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
    before(expires)?;
    let status = match action {
        UploadStep::Status => {
            let file = open_stage(&dir, &name, libc::O_RDONLY)?;
            let received = file
                .as_ref()
                .map(File::metadata)
                .transpose()
                .map_err(|_| ReadError::Io)?
                .map_or(0, |m| m.len());
            serde_json::json!({"received":received,"staged":file.is_some()})
        }
        UploadStep::Append { offset, .. } => {
            let received = append(&dir, &name, *offset, bytes, expires)?;
            serde_json::json!({"received":received,"staged":true})
        }
        UploadStep::Publish {
            size,
            content_digest,
        } => {
            if *size == 0 && append(&dir, &name, 0, &[], expires)? != 0 {
                return Err(ReadError::Stale);
            }
            publish(
                journal,
                (&dir, &name),
                (&parent, &destination_name),
                *size,
                content_digest,
                expires,
            )?;
            serde_json::json!({"published":true,"size_bytes":size})
        }
        UploadStep::Verify {
            size,
            content_digest,
        } => {
            if open_stage(&dir, &name, libc::O_RDONLY)?.is_some() {
                return Err(ReadError::Stale);
            }
            verify_publication(
                journal,
                &name,
                (&parent, &destination_name),
                *size,
                content_digest,
                expires,
            )?;
            serde_json::json!({"published":true,"size_bytes":size,"verified":true})
        }
        UploadStep::Abort => {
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
        let verify = |digest| UploadStep::Verify {
            size: complete,
            content_digest: digest,
        };
        assert_eq!(
            run(verify(operation_digest(&expected)), &[]).unwrap()["verified"],
            true
        );
        assert!(run(verify(operation_digest(b"wrong")), &[]).is_err());
        assert_eq!(fs::read(destination.join("output")).unwrap(), expected);
        assert_eq!(run(UploadStep::Status, &[]).unwrap()["staged"], false);
        assert_eq!(run(append(0, second), second).unwrap()["received"], 4);
        assert_eq!(run(UploadStep::Abort, &[]).unwrap()["discarded"], true);
        assert_eq!(run(UploadStep::Status, &[]).unwrap()["staged"], false);
        assert_eq!(fs::read(destination.join("output")).unwrap(), expected);
        fs::remove_file(destination.join("output")).unwrap();
        fs::write(destination.join("output"), &expected).unwrap();
        assert!(run(verify(operation_digest(&expected)), &[]).is_err());
        fs::remove_file(destination.join("output")).unwrap();
        assert_eq!(run(empty, &[]).unwrap()["published"], true);
        assert_eq!(fs::metadata(destination.join("output")).unwrap().len(), 0);
    }
}
