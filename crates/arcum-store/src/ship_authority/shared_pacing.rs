//! Linux process-shared client pacing. This is backpressure, never authority.
//! Bridge and attestor must use the same private directory and caller key.
//! No credentials, operation bytes or native receipts are stored here.
use super::{Caller, PROOF_BURST, PROOF_BURST_WINDOW, PROOF_LIVE, PROOF_LIVE_WINDOW, PROOF_WAIT};
use crate::{
    schema::{WAKE_MAXIMUM, WAKE_WINDOW_MS},
    StoreError,
};
use std::{
    fs::{self, File, OpenOptions, TryLockError},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const MAGIC: &[u8; 8] = b"APACE001";
const SLOTS: usize = WAKE_MAXIMUM as usize;
const BYTES: usize = MAGIC.len() + SLOTS * 8;
// File-lock and open latency only. This does not raise the engine budget.
const IO_WAIT: Duration = Duration::from_secs(30);

fn io_error(_: std::io::Error) -> StoreError {
    StoreError::Contract
}

pub(super) fn configured(caller: Caller) -> Result<Option<PathBuf>, StoreError> {
    let Some(dir) = std::env::var_os("ARCUM_SSDB_PACING_DIR") else {
        return Ok(None);
    };
    let dir = PathBuf::from(dir);
    let m = fs::symlink_metadata(&dir).map_err(io_error)?;
    if !dir.is_absolute()
        || fs::canonicalize(&dir).map_err(io_error)? != dir
        || !m.is_dir()
        || m.mode() & 0o077 != 0
    {
        return Err(StoreError::Contract);
    }
    let name = format!(
        "{}-{}.pace",
        uuid::Uuid::from_bytes(caller.0).simple(),
        uuid::Uuid::from_bytes(caller.1).simple()
    );
    Ok(Some(dir.join(name)))
}

fn validate(f: &File, path: &Path) -> Result<(), StoreError> {
    let m = f.metadata().map_err(io_error)?;
    let p = fs::symlink_metadata(path).map_err(io_error)?;
    let d = fs::symlink_metadata(path.parent().ok_or(StoreError::Contract)?).map_err(io_error)?;
    if !m.is_file()
        || !p.is_file()
        || !d.is_dir()
        || d.mode() & 0o077 != 0
        || m.nlink() != 1
        || m.mode() & 0o077 != 0
        || m.uid() != d.uid()
        || m.dev() != p.dev()
        || m.ino() != p.ino()
    {
        return Err(StoreError::Contract);
    }
    Ok(())
}

// Use Linux boot-time monotonic milliseconds, not a wall clock that can jump.
// A malformed or future timestamp denies requests; no implicit budget reset.
fn clock_ms() -> Result<u64, StoreError> {
    let s = fs::read_to_string("/proc/uptime").map_err(io_error)?;
    let v = s
        .split_ascii_whitespace()
        .next()
        .ok_or(StoreError::Contract)?;
    let (whole, frac) = v.split_once('.').ok_or(StoreError::Contract)?;
    if frac.len() != 2
        || !whole
            .bytes()
            .chain(frac.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return Err(StoreError::Contract);
    }
    let a: u64 = whole.parse().map_err(|_| StoreError::Contract)?;
    let b: u64 = frac.parse().map_err(|_| StoreError::Contract)?;
    a.checked_mul(1000)
        .and_then(|n| n.checked_add(b * 10))
        .filter(|n| *n != 0)
        .ok_or(StoreError::Contract)
}

// Publish a fully initialized inode atomically. A concurrent creator never
// truncates the winning ledger. A stale temporary file contains no secrets.
fn open(path: &Path) -> Result<File, StoreError> {
    match OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => {
            validate(&f, path)?;
            return Ok(f);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_error(e)),
    }
    let parent = path.parent().ok_or(StoreError::Contract)?;
    let temp = parent.join(format!(".pace-{}", uuid::Uuid::new_v4()));
    let result = (|| {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .map_err(io_error)?;
        let mut bytes = [0u8; BYTES];
        bytes[..8].copy_from_slice(MAGIC);
        f.write_all_at(&bytes, 0).map_err(io_error)?;
        f.sync_all().map_err(io_error)?;
        match fs::hard_link(&temp, path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io_error(e)),
        }
        Ok(())
    })();
    let cleanup = fs::remove_file(&temp);
    result?;
    cleanup.map_err(io_error)?;
    File::open(parent)
        .and_then(|d| d.sync_all())
        .map_err(io_error)?;
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(io_error)?;
    validate(&f, path)?;
    Ok(f)
}

fn lock(f: &File, deadline: Instant) -> Result<(), StoreError> {
    loop {
        if Instant::now() >= deadline {
            return Err(StoreError::Limit);
        }
        match f.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(5)),
            Err(TryLockError::Error(e)) => return Err(io_error(e)),
        }
    }
}

fn wait_ms(sorted: &[u64], now: u64, cap: usize, window: Duration) -> u64 {
    let width = window.as_millis() as u64;
    sorted
        .iter()
        .rev()
        .filter_map(|at| width.checked_sub(now - *at))
        .filter(|remaining| *remaining > 0)
        .nth(cap - 1)
        .unwrap_or(0)
}

pub(super) fn admit(path: &Path) -> Result<(), StoreError> {
    let proof_deadline = Instant::now() + PROOF_WAIT;
    loop {
        let f = open(path)?;
        lock(&f, Instant::now() + IO_WAIT)?;
        validate(&f, path)?;
        if f.metadata().map_err(io_error)?.len() != BYTES as u64 {
            return Err(StoreError::Contract);
        }
        let mut bytes = [0u8; BYTES];
        f.read_exact_at(&mut bytes, 0).map_err(io_error)?;
        if &bytes[..8] != MAGIC {
            return Err(StoreError::Contract);
        }
        let now = clock_ms()?;
        let mut active = Vec::with_capacity(SLOTS);
        let mut vacant = None;
        for (i, part) in bytes[8..].chunks_exact(8).enumerate() {
            let at = u64::from_le_bytes(part.try_into().map_err(|_| StoreError::Contract)?);
            if at > now {
                return Err(StoreError::Contract);
            }
            if at == 0 || now - at >= u64::from(WAKE_WINDOW_MS) {
                vacant.get_or_insert(i);
            } else {
                active.push(at);
            }
        }
        active.sort_unstable();
        let delay = wait_ms(&active, now, PROOF_BURST, PROOF_BURST_WINDOW).max(wait_ms(
            &active,
            now,
            PROOF_LIVE,
            PROOF_LIVE_WINDOW,
        ));
        let slot = vacant.ok_or(StoreError::Limit)?;
        if delay == 0 {
            // A slow lock is not a rate refusal. The reservation is still one slot.
            f.write_all_at(&now.to_le_bytes(), (8 + 8 * slot) as u64)
                .map_err(io_error)?;
            f.sync_data().map_err(io_error)?;
            return Ok(());
        }
        drop(f);
        let wait = Duration::from_millis(delay);
        if Instant::now() + wait > proof_deadline {
            return Err(StoreError::Limit);
        }
        std::thread::sleep(wait);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn private_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("arcum-pace-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let mut perms = fs::metadata(&dir).unwrap().permissions();
        perms.set_mode(0o700);
        fs::set_permissions(&dir, perms).unwrap();
        dir
    }

    fn seed(path: &Path, stamps: &[u64]) {
        let mut bytes = [0u8; BYTES];
        bytes[..8].copy_from_slice(MAGIC);
        for (i, at) in stamps.iter().enumerate() {
            bytes[8 + i * 8..16 + i * 8].copy_from_slice(&at.to_le_bytes());
        }
        fs::write(path, bytes).unwrap();
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o600);
        fs::set_permissions(path, perms).unwrap();
    }

    #[test]
    fn invalid_ledger_and_future_time_are_refused() {
        let dir = private_dir();
        let bad = dir.join("bad.pace");
        fs::write(&bad, vec![0u8; BYTES]).unwrap();
        let mut perms = fs::metadata(&bad).unwrap().permissions();
        perms.set_mode(0o600);
        fs::set_permissions(&bad, perms).unwrap();
        assert!(matches!(admit(&bad), Err(StoreError::Contract)));

        let future = dir.join("future.pace");
        let now = clock_ms().unwrap();
        seed(&future, &[now + 60_000]);
        assert!(matches!(admit(&future), Err(StoreError::Contract)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_full_burst_waits_then_reserves_without_raising_the_cap() {
        let dir = private_dir();
        let path = dir.join("burst.pace");
        let now = clock_ms().unwrap();
        seed(&path, &vec![now; PROOF_BURST]);
        let started = Instant::now();
        admit(&path).unwrap();
        assert!(started.elapsed() >= PROOF_BURST_WINDOW - Duration::from_millis(50));
        assert!(started.elapsed() < PROOF_WAIT);
        let bytes = fs::read(&path).unwrap();
        let reserved = bytes[8..]
            .chunks_exact(8)
            .filter(|part| {
                let mut buf = [0u8; 8];
                buf.copy_from_slice(part);
                u64::from_le_bytes(buf) != 0
            })
            .count();
        assert_eq!(reserved, PROOF_BURST + 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reopen_sees_the_previous_reservation() {
        let dir = private_dir();
        let path = dir.join("restart.pace");
        admit(&path).unwrap();
        admit(&path).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert_eq!(&bytes[..8], MAGIC);
        let used = bytes[8..]
            .chunks_exact(8)
            .filter(|part| {
                let mut buf = [0u8; 8];
                buf.copy_from_slice(part);
                u64::from_le_bytes(buf) != 0
            })
            .count();
        assert_eq!(used, 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restarted_child_cannot_reset_a_full_caller_ledger() {
        use std::process::{Command, Stdio};
        const CHILD: &str = "ARCUM_TEST_RESTART_LEDGER";
        if let Some(path) = std::env::var_os(CHILD) {
            let path = PathBuf::from(path);
            if std::env::var_os("ARCUM_TEST_EXPECT_LIMIT").is_some() {
                assert!(matches!(admit(&path), Err(StoreError::Limit)));
            } else {
                admit(&path).unwrap();
            }
            return;
        }
        let dir = private_dir();
        let path = dir.join("restart.pace");
        // The first process takes the last slot. Its replacement must see the
        // reservation and fail without modifying any timestamp.
        let age = PROOF_LIVE_WINDOW.as_millis() as u64 + 1;
        seed(
            &path,
            &vec![clock_ms().unwrap().saturating_sub(age).max(1); SLOTS - 1],
        );
        let run = |full: bool| {
            let mut child = Command::new("/proc/self/exe");
            child
                .env(CHILD, &path)
                .env_remove("ARCUM_TEST_EXPECT_LIMIT");
            if full {
                child.env("ARCUM_TEST_EXPECT_LIMIT", "1");
            }
            let status = child
                .args(["--exact", "ship_authority::shared_pacing::tests::restarted_child_cannot_reset_a_full_caller_ledger"])
                .stdout(Stdio::null()).status().unwrap();
            assert!(status.success());
        };
        run(false);
        let full = fs::read(&path).unwrap();
        assert!(full[8..].chunks_exact(8).all(|slot| slot != [0; 8]));
        run(true);
        assert_eq!(fs::read(&path).unwrap(), full);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn independent_processes_preserve_each_reservation() {
        use std::process::{Command, Stdio};
        const CHILD: &str = "ARCUM_TEST_PACING_CHILD";
        if let Some(dir) = std::env::var_os(CHILD) {
            let dir = PathBuf::from(dir);
            let path = dir.join("shared.pace");
            let file = File::open(&path).unwrap();
            assert!(matches!(file.try_lock(), Err(TryLockError::WouldBlock)));
            fs::write(dir.join(std::process::id().to_string()), []).unwrap();
            admit(&path).unwrap();
            return;
        }

        let dir = private_dir();
        let path = dir.join("shared.pace");
        let ledger = open(&path).unwrap();
        ledger.lock().unwrap();
        let children: Vec<_> = (0..4)
            .map(|_| {
                Command::new(std::env::current_exe().unwrap())
                    .env(CHILD, &dir)
                    .args(["--exact", "ship_authority::shared_pacing::tests::independent_processes_preserve_each_reservation"])
                    .stdout(Stdio::null())
                    .spawn()
                    .unwrap()
            })
            .collect();
        // Wait until every process has observed contention before releasing.
        let deadline = Instant::now() + Duration::from_secs(10);
        while children
            .iter()
            .any(|child| !dir.join(child.id().to_string()).exists())
        {
            assert!(Instant::now() < deadline, "pacing children did not start");
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(ledger);
        let expected = children.len();
        for mut child in children {
            assert!(child.wait().unwrap().success());
        }
        let bytes = fs::read(&path).unwrap();
        assert_eq!(bytes.len(), BYTES);
        assert_eq!(&bytes[..8], MAGIC);
        assert_eq!(
            bytes[8..]
                .chunks_exact(8)
                .filter(|slot| **slot != [0; 8])
                .count(),
            expected
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn group_writable_directory_is_refused() {
        let dir = private_dir();
        let mut perms = fs::metadata(&dir).unwrap().permissions();
        perms.set_mode(0o770);
        fs::set_permissions(&dir, perms).unwrap();
        let previous = std::env::var_os("ARCUM_SSDB_PACING_DIR");
        std::env::set_var("ARCUM_SSDB_PACING_DIR", &dir);
        let result = configured(([1; 16], [2; 16]));
        match previous {
            Some(value) => std::env::set_var("ARCUM_SSDB_PACING_DIR", value),
            None => std::env::remove_var("ARCUM_SSDB_PACING_DIR"),
        }
        assert!(matches!(result, Err(StoreError::Contract)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exact_window_boundary_does_not_reserve_an_extra_slot() {
        let width = Duration::from_millis(1000);
        assert_eq!(wait_ms(&[100, 200], 1099, 2, width), 1);
        assert_eq!(wait_ms(&[100, 200], 1100, 2, width), 0);
        assert_eq!(wait_ms(&[100, 200, 300], 1100, 2, width), 100);
        assert_eq!(wait_ms(&[100], 101, 2, width), 0);
    }

    #[test]
    fn truncated_or_extended_ledger_is_not_reset() {
        let dir = private_dir();
        for size in [BYTES - 1, BYTES + 1] {
            let path = dir.join(format!("length-{size}.pace"));
            let mut contents = vec![0u8; size];
            contents[..MAGIC.len()].copy_from_slice(MAGIC);
            fs::write(&path, &contents).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(matches!(admit(&path), Err(StoreError::Contract)));
            assert_eq!(fs::read(&path).unwrap(), contents);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn aliased_ledger_is_refused_without_mutating_the_original() {
        let dir = private_dir();
        let path = dir.join("original.pace");
        let alias = dir.join("alias.pace");
        seed(&path, &[]);
        let original = fs::read(&path).unwrap();
        fs::hard_link(&path, &alias).unwrap();
        assert!(matches!(admit(&path), Err(StoreError::Contract)));
        assert!(matches!(admit(&alias), Err(StoreError::Contract)));
        assert_eq!(fs::read(&path).unwrap(), original);
        fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        assert!(matches!(admit(&alias), Err(StoreError::Contract)));
        assert_eq!(fs::read(&path).unwrap(), original);
        let _ = fs::remove_dir_all(&dir);
    }
}
