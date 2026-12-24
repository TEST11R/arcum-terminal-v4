//! Independent updater checks. It does not speak to panels and does not own a database.
//! A release is accepted only when the signature matches and the version moves forward.

use arcum_domain::lifecycle::ReleaseId;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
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
    let key = VerifyingKey::from_bytes(public).map_err(|_| UpgradeError::Signature)?;
    let signature = Signature::from_bytes(&release.signature);
    key.verify(
        &manifest_bytes(&release.version, &release.payload),
        &signature,
    )
    .map_err(|_| UpgradeError::Signature)?;
    let next = ReleaseId::parse(&release.version).ok_or(UpgradeError::Version)?;
    let current = ReleaseId::parse(installed).ok_or(UpgradeError::Version)?;
    if !next.newer_than(current) {
        return Err(UpgradeError::NotNewer);
    }
    Ok(next)
}

pub fn manifest_bytes(version: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = b"arcum-release-v1\n".to_vec();
    out.extend(version.as_bytes());
    out.push(b'\n');
    out.extend(Sha256::digest(payload));
    out
}

/// Copy a quiescent, exclusively managed plain-file tree into a fresh private
/// directory under an existing trusted parent. A directory left by a crash
/// does not prove completion. Only journal a backup after this returns Ok.
pub fn backup_tree(source: &Path, destination: &Path) -> Result<u64, UpgradeError> {
    let _lock = UPGRADE_FILES.lock().map_err(|_| UpgradeError::Backup)?;
    if !fs::symlink_metadata(source)
        .map_err(|_| UpgradeError::Backup)?
        .is_dir()
    {
        return Err(UpgradeError::Backup);
    }
    let source = source.canonicalize().map_err(|_| UpgradeError::Backup)?;
    let name = destination.file_name().ok_or(UpgradeError::Backup)?;
    let parent = destination.parent().ok_or(UpgradeError::Backup)?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let parent = parent.canonicalize().map_err(|_| UpgradeError::Backup)?;
    if parent.starts_with(&source) {
        return Err(UpgradeError::Backup);
    }
    let directory = File::open(&parent).map_err(|_| UpgradeError::Backup)?;
    let destination = parent.join(name);
    // Exclusive creation is also the ownership boundary for cleanup on error.
    private_directory(&destination)?;
    match copy_dir(&source, &destination) {
        Ok(count) => {
            directory
                .sync_all()
                .map_err(|_| UpgradeError::CommitUncertain)?;
            Ok(count)
        }
        Err(error) => {
            let _ = fs::remove_dir_all(&destination);
            Err(error)
        }
    }
}

fn private_directory(path: &Path) -> Result<(), UpgradeError> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| UpgradeError::Backup)
}

fn copy_dir(source: &Path, destination: &Path) -> Result<u64, UpgradeError> {
    let mut count = 0u64;
    for entry in fs::read_dir(source).map_err(|_| UpgradeError::Backup)? {
        let entry = entry.map_err(|_| UpgradeError::Backup)?;
        let target = destination.join(entry.file_name());
        if entry
            .file_type()
            .map_err(|_| UpgradeError::Backup)?
            .is_dir()
        {
            private_directory(&target)?;
            count += copy_dir(&entry.path(), &target)?;
        } else {
            // Reject links, sockets and special files instead of silently omitting them.
            let (mut input, mode) = open_regular(&entry.path())?;
            let mut output = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&target)
                .map_err(|_| UpgradeError::Backup)?;
            io::copy(&mut input, &mut output).map_err(|_| UpgradeError::Backup)?;
            output
                .set_permissions(fs::Permissions::from_mode(mode))
                .and_then(|()| output.sync_all())
                .map_err(|_| UpgradeError::Backup)?;
            count += 1;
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
    io::copy(&mut backup, &mut restored.file).map_err(|_| UpgradeError::Backup)?;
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

const ROLLBACK_SUFFIX: &str = ".arcum-prev";

fn rooted(root: &Path, relative: &str) -> Result<PathBuf, UpgradeError> {
    let mut parts = relative.split('/').peekable();
    let mut path = root.canonicalize().map_err(|_| UpgradeError::Backup)?;
    if !path.is_dir() || relative.contains('\0') {
        return Err(UpgradeError::Backup);
    }
    while let Some(part) = parts.next() {
        // The updater owns rollback names. Treating its retained original
        // as a normal target would allow a later stage/restore to replace
        // the sole recovery copy via a nested rollback.
        if matches!(part, "" | "." | "..") || part.ends_with(ROLLBACK_SUFFIX) {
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
    backup.push(ROLLBACK_SUFFIX);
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
    fn rollback_artifact_cannot_be_staged_as_an_ordinary_target() {
        let f = Fixture::new();
        fs::write(f.file(), b"original").unwrap();
        stage_file(&f.0, "agent.bin", b"candidate").unwrap();
        let refused = stage_file(&f.0, "agent.bin.arcum-prev", b"wrong-recovery");
        let retained = fs::read(f.rollback()).unwrap();
        restore_file(&f.0, "agent.bin").unwrap();
        let restored = fs::read(f.file()).unwrap();
        assert_eq!(
            (refused, retained, restored),
            (
                Err(UpgradeError::Backup),
                b"original".to_vec(),
                b"original".to_vec()
            ),
            "retained rollback must not be an ordinary stage target or poison subsequent restore"
        );
        assert!(!previous_path(&f.rollback()).unwrap().exists());
    }

    #[test]
    fn rollback_artifact_cannot_be_restored_from_a_nested_rollback() {
        let f = Fixture::new();
        fs::write(f.file(), b"original").unwrap();
        stage_file(&f.0, "agent.bin", b"candidate").unwrap();
        let nested = previous_path(&f.rollback()).unwrap();
        // Existing malformed historical artifact must not be removed or
        // used to replace the retained original.
        fs::write(&nested, b"unrelated").unwrap();
        let refused = restore_file(&f.0, "agent.bin.arcum-prev");
        let retained = fs::read(f.rollback()).unwrap();
        assert_eq!(
            (refused, retained),
            (Err(UpgradeError::Backup), b"original".to_vec()),
            "restore must refuse a rollback artifact as a target"
        );
        assert_eq!(fs::read(nested).unwrap(), b"unrelated");
        restore_file(&f.0, "agent.bin").unwrap();
        assert_eq!(fs::read(f.file()).unwrap(), b"original");
    }

    #[test]
    fn rollback_namespace_is_reserved_but_nearby_ordinary_names_and_backups_still_work() {
        let f = Fixture::new();
        let reserved = f.0.join("reserved.arcum-prev");
        fs::create_dir(&reserved).unwrap();
        fs::write(reserved.join("file"), b"unchanged").unwrap();
        assert_eq!(
            stage_file(&f.0, "reserved.arcum-prev/file", b"x"),
            Err(UpgradeError::Backup)
        );
        assert_eq!(
            restore_file(&f.0, "reserved.arcum-prev/file"),
            Err(UpgradeError::Backup)
        );
        assert_eq!(fs::read(reserved.join("file")).unwrap(), b"unchanged");
        let ordinary = "file.arcum-prev.notes";
        fs::write(f.0.join(ordinary), b"note").unwrap();
        stage_file(&f.0, ordinary, b"new-note").unwrap();
        restore_file(&f.0, ordinary).unwrap();
        assert_eq!(fs::read(f.0.join(ordinary)).unwrap(), b"note");
        // The ordinary backup operation must preserve retained recovery
        // files; the restriction only applies to stage/restore targets.
        let source = f.0.join("source");
        let destination = f.0.join("saved");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("agent.bin"), b"candidate").unwrap();
        fs::write(source.join("agent.bin.arcum-prev"), b"original").unwrap();
        assert_eq!(backup_tree(&source, &destination), Ok(2));
        assert_eq!(
            fs::read(destination.join("agent.bin.arcum-prev")).unwrap(),
            b"original"
        );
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
    fn backup_never_merges_or_replaces_existing_bytes() {
        let f = Fixture::new();
        let source = f.0.join("source");
        let dest = f.0.join("saved");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("agent"), b"original").unwrap();
        fs::set_permissions(source.join("agent"), fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(backup_tree(&source, &dest), Ok(1));
        assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(dest.join("agent")).unwrap().mode() & 0o777,
            0o750
        );
        fs::write(source.join("agent"), b"changed").unwrap();
        assert_eq!(backup_tree(&source, &dest), Err(UpgradeError::Backup));
        assert_eq!(fs::read(dest.join("agent")).unwrap(), b"original");
    }

    #[test]
    fn backup_rejects_aliases_and_incomplete_trees() {
        let f = Fixture::new();
        let source = f.0.join("source");
        let dest = f.0.join("saved");
        let alias = f.0.join("alias");
        fs::create_dir(&source).unwrap();
        symlink(&source, &alias).unwrap();
        for (src, dst) in [
            (&alias, &dest),
            (&source, &alias),
            (&source, &alias.join("inside")),
        ] {
            assert_eq!(backup_tree(src, dst), Err(UpgradeError::Backup));
        }
        assert!(!source.join("inside").exists());
        fs::write(source.join("agent"), b"original").unwrap();
        let special = source.join("special");
        symlink("agent", &special).unwrap();
        assert_eq!(backup_tree(&source, &dest), Err(UpgradeError::Backup));
        assert!(!dest.exists());
        fs::remove_file(&special).unwrap();
        fs::hard_link(source.join("agent"), &special).unwrap();
        assert_eq!(backup_tree(&source, &dest), Err(UpgradeError::Backup));
        assert!(!dest.exists());
        fs::remove_file(&special).unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(&special).unwrap();
        assert_eq!(backup_tree(&source, &dest), Err(UpgradeError::Backup));
        assert!(!dest.exists());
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
