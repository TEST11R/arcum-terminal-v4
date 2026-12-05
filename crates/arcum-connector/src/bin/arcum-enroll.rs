//! Minimal native enrollment client. Never opens an SSDB connection.
//! HTTP transport uses system curl with verified HTTPS, no redirects or proxy
//! overrides, bounded frames, no token in child command line.
use arcum_domain::{
    enrollment::{self, Claim, ClaimReceipt, Ticket, TicketState},
    generate_connector_key, parse_token, sign_connector, token_hash,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "enrollment refused or uncertain",
    )
}
fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| bad())?
        .as_secs())
}
fn uid() -> u32 {
    unsafe { libc::geteuid() }
}
fn dir(path: &Path) -> io::Result<()> {
    if !path.is_absolute() || uid() == 0 {
        return Err(bad());
    }
    if !path.exists() {
        let mut b = fs::DirBuilder::new();
        b.mode(0o700);
        b.create(path)?;
    }
    if path.canonicalize()? != path {
        return Err(bad());
    }
    for p in path.ancestors() {
        let m = fs::symlink_metadata(p)?;
        if !m.is_dir() || (m.uid() != uid() && m.uid() != 0) || m.mode() & 0o022 != 0 {
            return Err(bad());
        }
    }
    let m = fs::metadata(path)?;
    if m.uid() != uid() || m.mode() & 0o077 != 0 {
        return Err(bad());
    }
    Ok(())
}
fn read(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != uid()
        || m.mode() & 0o077 != 0
        || m.len() > max as u64
    {
        return Err(bad());
    }
    let mut b = Vec::new();
    f.take(max as u64 + 1).read_to_end(&mut b)?;
    if b.len() > max {
        return Err(bad());
    }
    Ok(b)
}
fn create(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    File::open(path.parent().ok_or_else(bad)?)?.sync_all()
}
fn key(path: &Path) -> io::Result<SigningKey> {
    let p = path.join("device.key");
    match read(&p, 32) {
        Ok(bytes) => Ok(SigningKey::from_bytes(
            &bytes.try_into().map_err(|_| bad())?,
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let k = generate_connector_key();
            create(&p, &k.to_bytes())?;
            Ok(k)
        }
        Err(e) => Err(e),
    }
}
fn origin(s: &str) -> bool {
    let Some(host) = s.strip_prefix("https://") else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}
fn post(url: &str, endpoint: &str, data: &Value) -> io::Result<Vec<u8>> {
    if !origin(url) {
        return Err(bad());
    }
    let mut c = Command::new("/usr/bin/curl")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .args([
            "--disable",
            "--proto",
            "=https",
            "--noproxy",
            "*",
            "--silent",
            "--fail",
            "--connect-timeout",
            "5",
            "--max-time",
            "20",
            "--max-filesize",
            "8192",
            "--header",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
        ])
        .arg(format!("{url}/v4/enrollment/{endpoint}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = (|| {
        let b = serde_json::to_vec(data).map_err(|_| bad())?;
        c.stdin.take().ok_or_else(bad)?.write_all(&b)?;
        let mut bytes = Vec::new();
        c.stdout
            .take()
            .ok_or_else(bad)?
            .take(8193)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 8192 || !c.wait()?.success() {
            return Err(bad());
        }
        Ok(bytes)
    })();
    if result.is_err() {
        let _ = c.kill();
        let _ = c.wait();
    }
    result
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    origin: String,
    ticket: Uuid,
    resource: Uuid,
    request: Uuid,
    generation_id: Uuid,
    connector: Uuid,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    origin: String,
    ship: Uuid,
    resource: Uuid,
    receipt: ClaimReceipt,
}
fn enroll(path: &Path, url: &str, k: &SigningKey) -> io::Result<()> {
    if !origin(url) {
        return Err(bad());
    }
    let mut token = String::new();
    io::stdin().take(103).read_to_string(&mut token)?;
    let token = token.strip_suffix('\n').unwrap_or(&token);
    let (id, secret) = parse_token(token).ok_or_else(bad)?;
    if token.len() != 101 || id.is_nil() {
        return Err(bad());
    }
    let public = k.verifying_key().to_bytes();
    let t: Ticket = serde_json::from_slice(&post(
        url,
        "ticket",
        &json!({"token":token,"public_key":public}),
    )?)
    .map_err(|_| bad())?;
    if t.id != id
        || t.device_public_key != public
        || t.token_hash != token_hash(&secret)
        || now()? >= t.expires
        || t.state == TicketState::Revoked
        || !t.ceiling.valid()
    {
        return Err(bad());
    }
    let existing: Option<Enrollment> = match read(&path.join("enrolled.json"), 4096) {
        Ok(b) => Some(serde_json::from_slice(&b).map_err(|_| bad())?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let expected = t
        .expected_generation
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(bad)?;
    if let Some(ref old) = existing {
        if old.origin != url
            || old.ship != t.ship
            || old.resource != t.resource
            || old.receipt.public_key != public
        {
            return Err(bad());
        }
        if let TicketState::Spent(ref receipt) = t.state {
            if &old.receipt == receipt {
                println!("Already enrolled generation {}", receipt.generation);
                return Ok(());
            }
        }
        if Some(old.receipt.generation) != t.expected_generation {
            return Err(bad());
        }
    } else if t.expected_generation.is_some() {
        return Err(bad());
    }
    let p = path.join(format!("pending-{id}.json"));
    let pending: Pending = match read(&p, 4096) {
        Ok(b) => serde_json::from_slice(&b).map_err(|_| bad())?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let pnd = Pending {
                origin: url.into(),
                ticket: id,
                resource: t.resource,
                request: Uuid::new_v4(),
                generation_id: Uuid::new_v4(),
                connector: Uuid::new_v4(),
            };
            create(&p, &serde_json::to_vec(&pnd).map_err(|_| bad())?)?;
            pnd
        }
        Err(e) => return Err(e),
    };
    if pending.origin != url || pending.ticket != id || pending.resource != t.resource {
        return Err(bad());
    }
    let c = Claim {
        request: pending.request,
        generation_id: pending.generation_id,
        connector: pending.connector,
        public_key: public,
        ceiling: t.ceiling.clone(),
    };
    let sig = sign_connector(k, &enrollment::signing_bytes(&t, &c));
    let receipt:ClaimReceipt=serde_json::from_slice(&post(url,"claim",&json!({"token":token,"public_key":public,
        "request":c.request,"generation_id":c.generation_id,"connector":c.connector,"signature":sig.to_vec()}))?).map_err(|_|bad())?;
    if receipt.request != c.request
        || receipt.generation_id != c.generation_id
        || receipt.connector != c.connector
        || receipt.public_key != public
        || receipt.generation != expected
        || receipt.ceiling != c.ceiling
    {
        return Err(bad());
    }
    let record = Enrollment {
        origin: url.into(),
        ship: t.ship,
        resource: t.resource,
        receipt,
    };
    let bytes = serde_json::to_vec(&record).map_err(|_| bad())?;
    let tmp = path.join(format!("receipt-{}.json", Uuid::new_v4()));
    create(&tmp, &bytes)?;
    fs::rename(&tmp, path.join("enrolled.json"))?;
    File::open(path)?.sync_all()?;
    println!(
        "Enrolled resource {} · generation {}",
        record.resource, record.receipt.generation
    );
    Ok(())
}
fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        return Err(bad());
    }
    let path = PathBuf::from(&args[1]);
    dir(&path)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path.join("enroll.lock"))?;
    use std::os::fd::AsRawFd;
    let m = lock.metadata()?;
    if !m.is_file() || m.uid() != uid() || m.nlink() != 1 || m.mode() & 0o077 != 0 {
        return Err(bad());
    }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(bad());
    }
    let k = key(&path)?;
    match args.as_slice() {
        [cmd, _] if cmd == "key" => {
            println!("{}", hex::encode(k.verifying_key().to_bytes()));
            Ok(())
        }
        [cmd, _, url] if cmd == "enroll" => enroll(&path, url, &k),
        [cmd, _] if cmd == "status" => {
            let e: Enrollment = serde_json::from_slice(&read(&path.join("enrolled.json"), 4096)?)
                .map_err(|_| bad())?;
            if e.receipt.public_key != k.verifying_key().to_bytes() {
                return Err(bad());
            }
            println!("Recorded enrollment: resource {} · generation {} · read_only={} · capabilities={:?}",e.resource,e.receipt.generation,e.receipt.ceiling.read_only,e.receipt.ceiling.capabilities);
            Ok(())
        }
        _ => Err(bad()),
    }
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("arcum-enroll: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
