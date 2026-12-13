//! Independent updater checks. It does not speak to panels and does not own a database.
//! A release is accepted only when the signature matches and the version moves forward.

use arcum_domain::lifecycle::ReleaseId;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum UpgradeError {
    #[error("release signature rejected")]
    Signature,
    #[error("release is not newer than the installed version")]
    NotNewer,
    #[error("manifest version is not semantic")]
    Version,
    #[error("backup or staging I/O rejected")]
    Backup,
    #[error("retained rollback does not match the pinned signed release")]
    RollbackMismatch,
    #[error("rollback already retained; resolve it explicitly before a new stage")]
    PendingRollback,
    #[error("the replacement may be visible but directory synchronization failed")]
    CommitUncertain,
}

pub struct SignedRelease {
    pub version: String,
    pub payload: Vec<u8>,
    pub signature: [u8; 64],
}

pub fn sign_release(key: &SigningKey, version: &str, payload: &[u8]) -> [u8; 64] {
    key.sign(&manifest_bytes(version, payload)).to_bytes()
}

pub fn accept_release(
    installed: &str,
    public: &[u8; 32],
    release: &SignedRelease,
) -> Result<ReleaseId, UpgradeError> {
    let next = verify_release(public, release)?;
    let current = ReleaseId::parse(installed).ok_or(UpgradeError::Version)?;
    if !next.newer_than(current) {
        return Err(UpgradeError::NotNewer);
    }
    Ok(next)
}

fn verify_release(public: &[u8; 32], release: &SignedRelease) -> Result<ReleaseId, UpgradeError> {
    let key = VerifyingKey::from_bytes(public).map_err(|_| UpgradeError::Signature)?;
    let signature = Signature::from_bytes(&release.signature);
    key.verify(
        &manifest_bytes(&release.version, &release.payload),
        &signature,
    )
    .map_err(|_| UpgradeError::Signature)?;
    ReleaseId::parse(&release.version).ok_or(UpgradeError::Version)
}

pub fn manifest_bytes(version: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = b"arcum-release-v1\n".to_vec();
    out.extend(version.as_bytes());
    out.push(b'\n');
    out.extend(Sha256::digest(payload));
    out
}

/// Publish a private, complete backup of a quiescent plain-file tree.
/// The caller controls both trees exclusively. Existing destinations and
/// special files are errors. A crash can leave a private staging directory.
pub fn backup_tree(source: &Path, destination: &Path) -> Result<u64, UpgradeError> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};
    use std::os::unix::fs::DirBuilderExt;
    let _guard = UPGRADE_FILES.lock().map_err(|_| UpgradeError::Backup)?;
    let parent = destination.parent().ok_or(UpgradeError::Backup)?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let parent = parent.canonicalize().map_err(|_| UpgradeError::Backup)?;
    let dest = parent.join(destination.file_name().ok_or(UpgradeError::Backup)?);
    if !fs::symlink_metadata(source)
        .map_err(|_| UpgradeError::Backup)?
        .is_dir()
    {
        return Err(UpgradeError::Backup);
    }
    let source = source.canonicalize().map_err(|_| UpgradeError::Backup)?;
    if parent.starts_with(&source) || fs::symlink_metadata(&dest).is_ok() {
        return Err(UpgradeError::Backup);
    }
    let directory = File::open(&parent).map_err(|_| UpgradeError::Backup)?;
    let id = NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed);
    let staging = parent.join(format!(".arcum-backup-{}-{id}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .map_err(|_| UpgradeError::Backup)?;
    let published = copy_dir(&source, &staging).and_then(|count| {
        renameat_with(CWD, &staging, CWD, &dest, RenameFlags::NOREPLACE)
            .map_err(|_| UpgradeError::Backup)?;
        Ok(count)
    });
    if published.is_err() {
        let _ = fs::remove_dir_all(&staging);
        return published;
    }
    directory
        .sync_all()
        .map_err(|_| UpgradeError::CommitUncertain)?;
    published
}

fn copy_dir(source: &Path, destination: &Path) -> Result<u64, UpgradeError> {
    use std::os::unix::fs::DirBuilderExt;
    let mut count = 0u64;
    for entry in fs::read_dir(source).map_err(|_| UpgradeError::Backup)? {
        let entry = entry.map_err(|_| UpgradeError::Backup)?;
        let target = destination.join(entry.file_name());
        let kind = entry.file_type().map_err(|_| UpgradeError::Backup)?;
        if kind.is_dir() {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&target)
                .map_err(|_| UpgradeError::Backup)?;
            count += copy_dir(&entry.path(), &target)?;
        } else if kind.is_file() {
            let (mut input, mode) = open_regular(&entry.path())?;
            let before = input.metadata().map_err(|_| UpgradeError::Backup)?;
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(target)
                .map_err(|_| UpgradeError::Backup)?;
            let copied = io::copy(&mut input, &mut output).map_err(|_| UpgradeError::Backup)?;
            let after = input.metadata().map_err(|_| UpgradeError::Backup)?;
            if copied != before.len()
                || after.len() != copied
                || (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
            {
                return Err(UpgradeError::Backup);
            }
            output
                .set_permissions(fs::Permissions::from_mode(mode))
                .and_then(|()| output.sync_all())
                .map_err(|_| UpgradeError::Backup)?;
            count += 1;
        } else {
            return Err(UpgradeError::Backup);
        }
    }
    File::open(destination)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| UpgradeError::Backup)?;
    Ok(count)
}

/// Verify the pinned signature and version, then stage the exact verified slice.
/// This does not activate or run the candidate. `installed` and the public key
/// must come from the caller's trusted local state.
pub fn stage_signed_release(
    root: &Path,
    relative: &str,
    installed: &str,
    public: &[u8; 32],
    release: &SignedRelease,
) -> Result<ReleaseId, UpgradeError> {
    let id = accept_release(installed, public, release)?;
    stage_file(root, relative, &release.payload)?;
    Ok(id)
}

static UPGRADE_FILES: Mutex<()> = Mutex::new(());

/// Stage an already trusted payload without executing it. This lower-level
/// API does not enforce signature or version policy.
///
/// The caller must exclusively control the root and its directory tree for the
/// duration of staging or restore. This crate serializes its own mutations in
/// this process only, not other processes or writers. An existing rollback is
/// never replaced. This plain-file API does not preserve ACLs or xattrs.
pub fn stage_file(root: &Path, relative: &str, payload: &[u8]) -> Result<u64, UpgradeError> {
    let _lock = UPGRADE_FILES.lock().map_err(|_| UpgradeError::Backup)?;
    let target = rooted(root, relative)?;
    let parent = target.parent().ok_or(UpgradeError::Backup)?;
    let directory = File::open(parent).map_err(|_| UpgradeError::Backup)?;
    let (mut old, mode) = open_regular(&target)?;
    let backup = previous_path(&target)?;
    match fs::symlink_metadata(&backup) {
        Ok(_) => return Err(UpgradeError::PendingRollback),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(UpgradeError::Backup),
    }
    let mut candidate = Temporary::create(parent, mode)?;
    candidate.require_same_owner(&old)?;
    candidate
        .file
        .write_all(payload)
        .map_err(|_| UpgradeError::Backup)?;
    candidate.seal()?;
    let mut rollback = Temporary::create(parent, mode)?;
    rollback.require_same_owner(&old)?;
    io::copy(&mut old, &mut rollback.file).map_err(|_| UpgradeError::Backup)?;
    rollback.seal()?;

    rollback.publish(&backup, &directory)?;
    candidate.publish(&target, &directory)?;
    Ok(payload.len() as u64)
}

/// Restore the original bytes by atomic replacement; retain the rollback so an
/// interrupted restore can be retried. The caller owns rollback retirement and
/// must not clear it before independent confirmation, including after uncertainty.
pub fn restore_file(root: &Path, relative: &str) -> Result<(), UpgradeError> {
    restore(root, relative, None)
}

/// Restore the retained backup only when it matches the independently pinned
/// previous release and signing key. The caller still controls activation.
pub fn restore_signed_release(
    root: &Path,
    relative: &str,
    expected_previous: &str,
    public: &[u8; 32],
    release: &SignedRelease,
) -> Result<(), UpgradeError> {
    verify_release(public, release)?;
    if release.version != expected_previous {
        return Err(UpgradeError::RollbackMismatch);
    }
    restore(root, relative, Some(&release.payload))
}

fn restore(root: &Path, relative: &str, expected: Option<&[u8]>) -> Result<(), UpgradeError> {
    let _lock = UPGRADE_FILES.lock().map_err(|_| UpgradeError::Backup)?;
    let target = rooted(root, relative)?;
    let parent = target.parent().ok_or(UpgradeError::Backup)?;
    let directory = File::open(parent).map_err(|_| UpgradeError::Backup)?;
    match fs::symlink_metadata(&target) {
        Ok(_) => {
            open_regular(&target)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(UpgradeError::Backup),
    }
    let (mut backup, mode) = open_regular(&previous_path(&target)?)?;
    let mut restored = Temporary::create(parent, mode)?;
    restored.require_same_owner(&backup)?;
    if let Some(payload) = expected {
        let mut hash = Sha256::new();
        let limit = (payload.len() as u64).saturating_add(1);
        let bytes = io::copy(&mut (&mut backup).take(limit), &mut hash)
            .map_err(|_| UpgradeError::Backup)?;
        if bytes != payload.len() as u64 || hash.finalize() != Sha256::digest(payload) {
            return Err(UpgradeError::RollbackMismatch);
        }
        restored
            .file
            .write_all(payload)
            .map_err(|_| UpgradeError::Backup)?;
    } else {
        io::copy(&mut backup, &mut restored.file).map_err(|_| UpgradeError::Backup)?;
    }
    restored.seal()?;
    restored.publish(&target, &directory)
}

fn open_regular(path: &Path) -> Result<(File, u32), UpgradeError> {
    let info = fs::symlink_metadata(path).map_err(|_| UpgradeError::Backup)?;
    if !info.is_file() || info.nlink() != 1 || info.mode() & 0o7000 != 0 {
        return Err(UpgradeError::Backup);
    }
    let open = File::open(path).map_err(|_| UpgradeError::Backup)?;
    let held = open.metadata().map_err(|_| UpgradeError::Backup)?;
    if !held.is_file() || held.dev() != info.dev() || held.ino() != info.ino() {
        return Err(UpgradeError::Backup);
    }
    Ok((open, info.mode() & 0o777))
}

static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);

struct Temporary {
    path: PathBuf,
    file: File,
    mode: u32,
}

impl Temporary {
    fn create(parent: &Path, mode: u32) -> Result<Self, UpgradeError> {
        for _ in 0..64 {
            let id = NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(".arcum-upgrade-{}-{id}", std::process::id()));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => return Ok(Self { path, file, mode }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(UpgradeError::Backup),
            }
        }
        Err(UpgradeError::Backup)
    }

    fn require_same_owner(&self, original: &File) -> Result<(), UpgradeError> {
        let owner = self.file.metadata().map_err(|_| UpgradeError::Backup)?;
        let original = original.metadata().map_err(|_| UpgradeError::Backup)?;
        if owner.uid() != original.uid() || owner.gid() != original.gid() {
            return Err(UpgradeError::Backup);
        }
        Ok(())
    }

    fn seal(&self) -> Result<(), UpgradeError> {
        self.file
            .set_permissions(fs::Permissions::from_mode(self.mode))
            .and_then(|()| self.file.sync_all())
            .map_err(|_| UpgradeError::Backup)
    }

    fn publish(&self, target: &Path, directory: &File) -> Result<(), UpgradeError> {
        fs::rename(&self.path, target).map_err(|_| UpgradeError::Backup)?;
        directory
            .sync_all()
            .map_err(|_| UpgradeError::CommitUncertain)
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn rooted(root: &Path, relative: &str) -> Result<PathBuf, UpgradeError> {
    let mut parts = relative.split('/').peekable();
    let mut path = root.canonicalize().map_err(|_| UpgradeError::Backup)?;
    if !path.is_dir() || relative.contains('\0') {
        return Err(UpgradeError::Backup);
    }
    while let Some(part) = parts.next() {
        if matches!(part, "" | "." | "..") {
            return Err(UpgradeError::Backup);
        }
        path.push(part);
        if parts.peek().is_some()
            && !fs::symlink_metadata(&path)
                .map_err(|_| UpgradeError::Backup)?
                .is_dir()
        {
            return Err(UpgradeError::Backup);
        }
    }
    Ok(path)
}

fn previous_path(target: &Path) -> Result<PathBuf, UpgradeError> {
    let name = target.file_name().ok_or(UpgradeError::Backup)?;
    let mut backup = OsString::from(name);
    backup.push(".arcum-prev");
    Ok(target.with_file_name(backup))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand::{rngs::OsRng, RngCore};
    use std::io::Read;
    use std::os::unix::fs::symlink;

    #[test]
    fn upgrade_rejects_tamper_and_downgrade() {
        let key = SigningKey::generate(&mut OsRng);
        let public = key.verifying_key().to_bytes();
        let payload = b"control-plane-bytes";
        let signature = sign_release(&key, "0.2.0", payload);
        let release = SignedRelease {
            version: "0.2.0".into(),
            payload: payload.to_vec(),
            signature,
        };
        assert_eq!(accept_release("0.1.0", &public, &release).unwrap().patch, 0);
        let tampered_payload = {
            let mut bad = payload.to_vec();
            bad[0] ^= 1;
            bad
        };
        let tampered = SignedRelease {
            version: "0.2.0".into(),
            payload: tampered_payload,
            signature,
        };
        assert_eq!(
            accept_release("0.1.0", &public, &tampered),
            Err(UpgradeError::Signature)
        );
        let same = SignedRelease {
            version: "0.1.0".into(),
            payload: payload.to_vec(),
            signature: sign_release(&key, "0.1.0", payload),
        };
        assert_eq!(
            accept_release("0.1.0", &public, &same),
            Err(UpgradeError::NotNewer)
        );
    }

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "arcum-updater-{}-{:016x}",
                std::process::id(),
                OsRng.next_u64()
            ));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        fn file(&self) -> PathBuf {
            self.0.join("agent.bin")
        }

        fn rollback(&self) -> PathBuf {
            previous_path(&self.file()).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn signed_stage_verifies_exact_bytes_before_creating_a_rollback() {
        let f = Fixture::new();
        fs::write(f.file(), b"original").unwrap();
        let key = SigningKey::generate(&mut OsRng);
        let public = key.verifying_key().to_bytes();
        let mut r = SignedRelease {
            version: "0.2.0".into(),
            payload: b"tampered".to_vec(),
            signature: sign_release(&key, "0.2.0", b"candidate"),
        };
        assert_eq!(
            stage_signed_release(&f.0, "agent.bin", "0.1.0", &public, &r),
            Err(UpgradeError::Signature)
        );
        assert_eq!(fs::read(f.file()).unwrap(), b"original");
        assert!(!f.rollback().exists());
        r.payload = b"candidate".to_vec();
        assert_eq!(
            stage_signed_release(&f.0, "agent.bin", "0.1.0", &public, &r).unwrap(),
            ReleaseId::parse("0.2.0").unwrap()
        );
        assert_eq!(fs::read(f.file()).unwrap(), r.payload);
        assert_eq!(fs::read(f.rollback()).unwrap(), b"original");
    }

    #[test]
    fn signed_rollback_refuses_altered_backup_and_wrong_revision() {
        let f = Fixture::new();
        fs::write(f.file(), b"original").unwrap();
        let key = SigningKey::generate(&mut OsRng);
        let public = key.verifying_key().to_bytes();
        let original = SignedRelease {
            version: "0.1.0".into(),
            payload: b"original".to_vec(),
            signature: sign_release(&key, "0.1.0", b"original"),
        };
        stage_file(&f.0, "agent.bin", b"candidate").unwrap();
        assert_eq!(
            restore_signed_release(&f.0, "agent.bin", "0.0.9", &public, &original),
            Err(UpgradeError::RollbackMismatch)
        );
        fs::write(f.rollback(), b"modified").unwrap();
        assert_eq!(
            restore_signed_release(&f.0, "agent.bin", "0.1.0", &public, &original),
            Err(UpgradeError::RollbackMismatch)
        );
        assert_eq!(fs::read(f.file()).unwrap(), b"candidate");
        fs::write(f.rollback(), b"original").unwrap();
        restore_signed_release(&f.0, "agent.bin", "0.1.0", &public, &original).unwrap();
        assert_eq!(fs::read(f.file()).unwrap(), b"original");
        assert_eq!(fs::read(f.rollback()).unwrap(), b"original");
    }

    #[test]
    fn atomic_stage_keeps_original_inode_for_open_readers_and_pins_rollback() {
        let f = Fixture::new();
        fs::write(f.file(), b"original").unwrap();
        fs::set_permissions(f.file(), fs::Permissions::from_mode(0o750)).unwrap();
        let mut prior = File::open(f.file()).unwrap();
        stage_file(&f.0, "agent.bin", b"candidate").unwrap();
        let mut old = Vec::new();
        prior.read_to_end(&mut old).unwrap();
        assert_eq!(old, b"original");
        assert_eq!(fs::read(f.file()).unwrap(), b"candidate");
        assert_eq!(fs::metadata(f.file()).unwrap().mode() & 0o777, 0o750);
        assert_eq!(
            stage_file(&f.0, "agent.bin", b"second"),
            Err(UpgradeError::PendingRollback)
        );
        assert_eq!(fs::read(f.file()).unwrap(), b"candidate");
        assert_eq!(fs::read(f.rollback()).unwrap(), b"original");
        restore_file(&f.0, "agent.bin").unwrap();
        restore_file(&f.0, "agent.bin").unwrap();
        assert_eq!(fs::read(f.file()).unwrap(), b"original");
        assert_eq!(fs::metadata(f.file()).unwrap().mode() & 0o777, 0o750);
        assert_eq!(fs::read_dir(&f.0).unwrap().count(), 2);
    }

    #[test]
    fn concurrent_in_process_stages_cannot_replace_the_original_rollback() {
        let f = Fixture::new();
        fs::write(f.file(), b"old").unwrap();
        let begin = std::sync::Barrier::new(2);
        let (a, b) = std::thread::scope(|threads| {
            let run = |payload| {
                begin.wait();
                stage_file(&f.0, "agent.bin", payload)
            };
            let a = threads.spawn(move || run(b"new A"));
            let b = threads.spawn(move || run(b"new B"));
            (a.join().unwrap(), b.join().unwrap())
        });
        assert!(matches!(
            (a, b),
            (Ok(5), Err(UpgradeError::PendingRollback))
                | (Err(UpgradeError::PendingRollback), Ok(5))
        ));
        assert_eq!(fs::read(f.rollback()).unwrap(), b"old");
        assert!(matches!(
            fs::read(f.file()).unwrap().as_slice(),
            b"new A" | b"new B"
        ));
    }

    #[test]
    fn symlink_and_hardlink_are_never_used_as_targets_or_rollbacks() {
        let f = Fixture::new();
        let unrelated = f.0.join("unrelated");
        fs::write(&unrelated, b"canary").unwrap();
        symlink(&unrelated, f.file()).unwrap();
        assert_eq!(
            stage_file(&f.0, "agent.bin", b"x"),
            Err(UpgradeError::Backup)
        );
        fs::remove_file(f.file()).unwrap();
        fs::hard_link(&unrelated, f.file()).unwrap();
        assert_eq!(
            stage_file(&f.0, "agent.bin", b"x"),
            Err(UpgradeError::Backup)
        );
        fs::remove_file(f.file()).unwrap();
        fs::write(f.file(), b"original").unwrap();
        symlink(&unrelated, f.rollback()).unwrap();
        assert_eq!(
            stage_file(&f.0, "agent.bin", b"x"),
            Err(UpgradeError::PendingRollback)
        );
        assert_eq!(restore_file(&f.0, "agent.bin"), Err(UpgradeError::Backup));
        let nested = f.0.join("nested");
        symlink(&f.0, &nested).unwrap();
        assert_eq!(
            stage_file(&f.0, "nested/agent.bin", b"x"),
            Err(UpgradeError::Backup)
        );
        assert_eq!(fs::read(&unrelated).unwrap(), b"canary");
        assert_eq!(fs::read(f.file()).unwrap(), b"original");
    }

    #[test]
    fn backup_copies_files_and_refuses_overlap() {
        let root = std::env::temp_dir().join(format!("arcum-backup-{}", std::process::id()));
        let source = root.join("data");
        let dest = root.join("backup");
        std::fs::create_dir_all(source.join("nested")).unwrap();
        std::fs::write(source.join("nested").join("a.txt"), b"row").unwrap();
        assert_eq!(backup_tree(&source, &dest).unwrap(), 1);
        assert_eq!(
            std::fs::read(dest.join("nested").join("a.txt")).unwrap(),
            b"row"
        );
        assert!(backup_tree(&source, &source.join("inside")).is_err());
        fs::write(source.join("nested/a.txt"), b"later").unwrap();
        assert!(backup_tree(&source, &dest).is_err());
        assert_eq!(fs::read(dest.join("nested/a.txt")).unwrap(), b"row");
        std::os::unix::fs::symlink(&source, root.join("alias")).unwrap();
        assert!(backup_tree(&source, &root.join("alias/recursive")).is_err());
        std::os::unix::fs::symlink(&dest, source.join("link")).unwrap();
        assert!(backup_tree(&source, &root.join("failed")).is_err());
        assert!(!root.join("failed").exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn stage_file_replaces_bytes_and_restore_puts_them_back() {
        let root = std::env::temp_dir().join(format!("arcum-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("bin")).unwrap();
        let file = root.join("bin").join("agent.bin");
        std::fs::write(&file, b"old-bytes").unwrap();
        assert_eq!(stage_file(&root, "bin/agent.bin", b"new-bytes").unwrap(), 9);
        assert_eq!(std::fs::read(&file).unwrap(), b"new-bytes");
        assert_eq!(
            std::fs::read(root.join("bin").join("agent.bin.arcum-prev")).unwrap(),
            b"old-bytes"
        );
        restore_file(&root, "bin/agent.bin").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"old-bytes");
        assert!(stage_file(&root, "../agent.bin", b"x").is_err());
        let _ = std::fs::remove_dir_all(root);
    }
}
