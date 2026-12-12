//! Disposable least-privilege signed Operations process handover rehearsal.
use arcum_updater::{
    restore_signed_release, sign_release, stage_signed_release, SignedRelease, UpgradeError,
};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};
use std::{env, fs};

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(binary: &Path, address: SocketAddr) -> Process {
    Process(
        Command::new(binary)
            .env_clear()
            .env("ARCUM_OPERATIONS_BIND", address.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start private Operations"),
    )
}

fn free_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .expect("private loopback allocation")
        .local_addr()
        .expect("observe loopback port")
}

fn probe(address: SocketAddr) -> Option<()> {
    let timeout = Duration::from_millis(350);
    let mut conn = TcpStream::connect_timeout(&address, timeout).ok()?;
    conn.set_read_timeout(Some(timeout)).ok()?;
    conn.set_write_timeout(Some(timeout)).ok()?;
    conn.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .ok()?;
    let mut raw = String::new();
    conn.take(8192).read_to_string(&mut raw).ok()?;
    let (headers, body) = raw.split_once("\r\n\r\n")?;
    let expected = r#"{"component":"arcum-control","panel":"operations","database":"ssdb-grid","ready":false}"#;
    (headers.starts_with("HTTP/1.1 200 ") && body.trim() == expected).then_some(())
}

fn inode(path: impl AsRef<Path>) -> (u64, u64) {
    let m = fs::metadata(path).expect("metadata for known executable");
    (m.dev(), m.ino())
}

fn healthy(process: &mut Process, address: SocketAddr, identity: (u64, u64)) {
    let end = Instant::now() + Duration::from_secs(8);
    loop {
        assert!(
            process.0.try_wait().expect("poll child").is_none(),
            "private Operations departed"
        );
        if probe(address).is_some() {
            assert_eq!(inode(format!("/proc/{}/exe", process.0.id())), identity);
            assert!(process.0.try_wait().unwrap().is_none());
            return;
        }
        assert!(Instant::now() < end, "private Operations health timeout");
        sleep(Duration::from_millis(50));
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    assert_eq!(
        args.len(),
        5,
        "lab-dir previous previous-sha256 candidate candidate-sha256"
    );
    let root = Path::new(&args[0]);
    let m = fs::symlink_metadata(root).expect("private lab");
    assert!(root.is_absolute() && m.is_dir() && m.mode() & 0o077 == 0);
    assert!(root.read_dir().unwrap().next().is_none());
    assert_ne!(args[2], args[4]);
    let p = Path::new(&args[1]);
    let q = Path::new(&args[3]);
    assert!(p.is_absolute() && q.is_absolute() && p.is_file() && q.is_file());
    let previous = fs::read(p).unwrap();
    let candidate = fs::read(q).unwrap();
    assert_eq!(digest(&previous), args[2]);
    assert_eq!(digest(&candidate), args[4]);
    let target = root.join("operations");
    fs::write(&target, &previous).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
    let old_id = inode(&target);
    let old_at = free_port();
    let mut old = start(&target, old_at);
    healthy(&mut old, old_at, old_id);
    let mut selected = old_at;

    // Synthetic fixture signing key and semver, never a production signing identity or release.
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let public = key.verifying_key().to_bytes();
    let mut release = SignedRelease {
        version: "0.2.0".into(),
        signature: sign_release(&key, "0.2.0", &candidate),
        payload: candidate,
    };
    release.signature[0] ^= 1;
    assert_eq!(
        stage_signed_release(root, "operations", "0.1.0", &public, &release).err(),
        Some(UpgradeError::Signature)
    );
    assert_eq!(digest(&fs::read(&target).unwrap()), args[2]);
    healthy(&mut old, old_at, old_id);
    println!("TAMPER_REJECTED_BASELINE_PID_AND_BYTES_PRESERVED");

    release.signature[0] ^= 1;
    stage_signed_release(root, "operations", "0.1.0", &public, &release).unwrap();
    assert_eq!(digest(&fs::read(&target).unwrap()), args[4]);
    let new_id = inode(&target);
    assert_ne!(old_id, new_id);
    let mut blocked = start(&target, old_at);
    let end = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(status) = blocked.0.try_wait().unwrap() {
            assert!(!status.success());
            break;
        }
        assert!(
            Instant::now() < end,
            "conflicting private port unexpectedly ready"
        );
        sleep(Duration::from_millis(50));
    }
    assert_eq!(selected, old_at);
    healthy(&mut old, selected, old_id);
    println!("AUTHENTIC_UNHEALTHY_CANDIDATE_LEFT_BASELINE_AVAILABLE");

    let new_at = free_port();
    let mut new = start(&target, new_at);
    healthy(&mut new, new_at, new_id);
    healthy(&mut old, old_at, old_id);
    selected = new_at;
    assert_eq!(probe(selected), Some(()));
    println!("SIGNED_CANDIDATE_PROCESS_HEALTHY_NO_DATABASE_CLAIM");

    let rollback = SignedRelease {
        version: "0.1.0".into(),
        signature: sign_release(&key, "0.1.0", &previous),
        payload: previous,
    };
    restore_signed_release(root, "operations", "0.1.0", &public, &rollback).unwrap();
    assert_eq!(digest(&fs::read(&target).unwrap()), args[2]);
    let rollback_id = inode(&target);
    assert_ne!(rollback_id, new_id);
    let rollback_at = free_port();
    let mut rollback = start(&target, rollback_at);
    healthy(&mut rollback, rollback_at, rollback_id);
    healthy(&mut new, new_at, new_id);
    selected = rollback_at;
    drop(new);
    drop(old);
    healthy(&mut rollback, selected, rollback_id);
    println!("EXACT_PRIOR_BINARY_RESTARTED_BEFORE_CANDIDATE_RETIRED");
}
