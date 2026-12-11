//! Connector-side typed bounded execution. Read-only entry point is preserved.
//! Requires both a valid operation lease and an independent dispatch signature,
//! plus trusted fresh local authority. Local replay claims are durable and never
//! reopened on errors. No network listener or credential-bearing service.
use arcum_domain::{
    common_authority::{request_digest, Connection, ExecutionPolicy, Tool},
    execution_authority::{
        operation_digest, operation_hasher, verify_exact_lease, CurrentAuthority,
    },
    inventory::InventoryResource,
    typed_read::{
        DirectoryCursor, ReadDispatch, ReadRequest, ReadTool, MAX_FILE_CREATE, MAX_UPLOAD_BYTES,
    },
};
use sha2::Digest;
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::{File, Metadata, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    },
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

mod upload;

#[derive(Debug)]
pub enum ReadError {
    Denied,
    Stale,
    Replay,
    Io,
    Unsupported,
}
/// These fields come from a locally trusted current authority loader, never
/// from the request envelope. The dispatch signer is separately pinned.
pub struct ReadPin<'a> {
    pub authority: &'a CurrentAuthority,
    pub resource: &'a InventoryResource,
    pub tool: &'a Tool,
    pub qualified_tool: &'a ReadTool,
    pub connection: &'a Connection,
    pub policy: &'a ExecutionPolicy,
    pub dispatch_public_key: [u8; 32],
    pub dispatch_key_expires: u64,
    pub checked_at: u64,
    pub local_ship: Uuid,
    pub local_resource: Uuid,
    pub local_connector: Uuid,
    pub local_generation: u64,
    pub local_host_identity: [u8; 32],
}
pub struct ReadResult {
    pub job: Uuid,
    pub nonce: Uuid,
    pub bytes: Vec<u8>,
    pub digest: [u8; 32],
}
pub(crate) fn unix_now() -> Result<u64, ReadError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| ReadError::Stale)
}
pub(crate) fn root_dir(path: &Path, strict_private: bool) -> Result<File, ReadError> {
    if !path.is_absolute()
        || path == Path::new("/")
        || path.canonicalize().map_err(|_| ReadError::Io)? != path
    {
        return Err(ReadError::Denied);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ReadError::Io)?;
    let meta = file.metadata().map_err(|_| ReadError::Io)?;
    if !meta.is_dir()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & if strict_private { 0o077 } else { 0o022 } != 0
    {
        return Err(ReadError::Denied);
    }
    Ok(file)
}
/// Never re-execute a nonce, including after a crash following the durable claim.
/// The directory is dedicated per device generation and must be kept in protected
/// local custody across restarts and upgrades. No automatic pruning.
pub(crate) fn claim_nonce(dir: &File, dispatch: &ReadDispatch) -> Result<(), ReadError> {
    let name = CString::new(dispatch.lease.nonce.to_string()).map_err(|_| ReadError::Denied)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::AlreadyExists {
                ReadError::Replay
            } else {
                ReadError::Io
            },
        );
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(&operation_digest(
        &dispatch.signing_bytes().map_err(|_| ReadError::Denied)?,
    ))
    .map_err(|_| ReadError::Io)?;
    file.sync_all().map_err(|_| ReadError::Io)?;
    dir.sync_all().map_err(|_| ReadError::Io)?;
    Ok(())
}
// Linux openat2 rejects all symlinks, magic links and mount crossings,
// including bind mounts on the same filesystem. Fail closed on older kernels.
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}
fn pinned_path(root: &File, path: &str) -> Result<File, ReadError> {
    let name = CString::new(path).map_err(|_| ReadError::Denied)?;
    const RESOLVE_NO_XDEV: u64 = 0x01;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            name.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(ReadError::Denied);
    }
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}
fn pinned_file(root: &File, path: &str) -> Result<File, ReadError> {
    let pinned = pinned_path(root, path)?;
    let m = pinned.metadata().map_err(|_| ReadError::Io)?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(ReadError::Denied);
    }
    Ok(pinned)
}
/// Names only, without following entries or reading child contents. This
/// bounded preview is not a paginated or complete directory snapshot.
fn directory_list(root: &File, path: Option<&str>, max_entries: u32) -> Result<Vec<u8>, ReadError> {
    let pinned = match path {
        Some(p) => pinned_path(root, p)?,
        None => root.try_clone().map_err(|_| ReadError::Io)?,
    };
    if !pinned.metadata().map_err(|_| ReadError::Io)?.is_dir() {
        return Err(ReadError::Denied);
    }
    let iter = std::fs::read_dir(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
        .map_err(|_| ReadError::Io)?;
    let mut names = Vec::new();
    let mut entries = Vec::new();
    let mut truncated = false;
    let mut omitted = false;
    for (i, entry) in iter.enumerate() {
        if i >= 256 || names.len() >= max_entries as usize {
            truncated = true;
            break;
        }
        let entry = entry.map_err(|_| ReadError::Io)?;
        let name = entry.file_name();
        match name.to_str() {
            Some(n) if n.len() <= 255 && !n.chars().any(char::is_control) => {
                let kind = entry.file_type().map_err(|_| ReadError::Io)?;
                // Do not follow links or open entries merely to list them.
                let kind = if kind.is_symlink() {
                    "symlink"
                } else if kind.is_dir() {
                    "directory"
                } else if kind.is_file() {
                    "file"
                } else {
                    "other"
                };
                names.push(n.to_owned());
                entries.push(serde_json::json!({"name":n,"kind":kind}));
            }
            _ => omitted = true,
        }
    }
    names.sort_unstable();
    entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let output = serde_json::to_vec(
        &serde_json::json!({"names":names,"entries":entries,"truncated":truncated,"omitted_names":omitted}),
    )
    .map_err(|_| ReadError::Io)?;
    if output.len() > arcum_domain::typed_read::MAX_FILE_READ as usize {
        return Err(ReadError::Denied);
    }
    Ok(output)
}
fn directory_page(
    root: &File,
    path: Option<&str>,
    max_entries: u32,
    cursor: Option<&DirectoryCursor>,
    contains: Option<&str>,
    deadline: u64,
) -> Result<Vec<u8>, ReadError> {
    const SCAN_LIMIT: usize = 131_072;
    let pinned = match path {
        Some(path) => pinned_path(root, path)?,
        None => root.try_clone().map_err(|_| ReadError::Io)?,
    };
    let metadata = pinned.metadata().map_err(|_| ReadError::Io)?;
    if !metadata.is_dir() || !(1..=32).contains(&max_entries) {
        return Err(ReadError::Denied);
    }
    let identity_for = |metadata: &Metadata| {
        let directory = file_identity(metadata);
        match contains {
            Some(contains) => operation_digest(
                &[
                    b"arcum/directory-search/v1\0".as_slice(),
                    &directory,
                    contains.as_bytes(),
                ]
                .concat(),
            ),
            None => directory,
        }
    };
    let identity = identity_for(&metadata);
    if cursor.is_some_and(|cursor| cursor.identity != identity) {
        return Err(ReadError::Stale);
    }
    let iter = std::fs::read_dir(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
        .map_err(|_| ReadError::Io)?;
    let limit = max_entries as usize;
    let mut page = BTreeMap::<String, std::fs::DirEntry>::new();
    let mut omitted_names = false;
    for (index, entry) in iter.enumerate() {
        if index >= SCAN_LIMIT {
            return Err(ReadError::Denied);
        }
        if index % 256 == 0 && unix_now()? >= deadline {
            return Err(ReadError::Stale);
        }
        let entry = entry.map_err(|_| ReadError::Io)?;
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|name| {
            name.len() <= 255
                && path.map_or(0, |path| path.len() + 1) + name.len() <= 1024
                && !name.contains('\\')
                && !name.chars().any(char::is_control)
        }) else {
            omitted_names = true;
            continue;
        };
        if contains.is_some_and(|query| !name.contains(query))
            || cursor.is_some_and(|cursor| name <= cursor.after.as_str())
            || (page.len() > limit
                && page
                    .last_key_value()
                    .is_some_and(|(last, _)| name >= last.as_str()))
        {
            continue;
        }
        page.insert(name.to_owned(), entry);
        if page.len() > limit + 1 {
            page.pop_last();
        }
    }
    let has_more = page.len() > limit;
    if has_more {
        page.pop_last();
    }
    let next = page
        .last_key_value()
        .filter(|_| has_more)
        .map(|(name, _)| DirectoryCursor {
            after: name.clone(),
            identity,
        });
    let entries = page
        .into_iter()
        .map(|(name, entry)| {
            let kind = entry.file_type().map_err(|_| ReadError::Io)?;
            let kind = if kind.is_symlink() {
                "symlink"
            } else if kind.is_dir() {
                "directory"
            } else if kind.is_file() {
                "file"
            } else {
                "other"
            };
            Ok(serde_json::json!({"name": name, "kind": kind}))
        })
        .collect::<Result<Vec<_>, ReadError>>()?;
    if unix_now()? >= deadline
        || identity_for(&pinned.metadata().map_err(|_| ReadError::Io)?) != identity
    {
        return Err(ReadError::Stale);
    }
    let bytes = serde_json::to_vec(&serde_json::json!({
        "entries": entries,
        "identity": identity,
        "next": next,
        "omitted_names": omitted_names,
    }))
    .map_err(|_| ReadError::Io)?;
    if bytes.len() > arcum_domain::typed_read::MAX_FILE_READ as usize {
        return Err(ReadError::Denied);
    }
    Ok(bytes)
}

fn file_identity(metadata: &Metadata) -> [u8; 32] {
    let mut identity = b"arcum/file-identity/v1\0".to_vec();
    for field in [
        metadata.dev().to_be_bytes(),
        metadata.ino().to_be_bytes(),
        metadata.len().to_be_bytes(),
        metadata.mtime().to_be_bytes(),
        metadata.mtime_nsec().to_be_bytes(),
        metadata.ctime().to_be_bytes(),
        metadata.ctime_nsec().to_be_bytes(),
    ] {
        identity.extend_from_slice(&field);
    }
    operation_digest(&identity)
}

fn file_stat(root: &File, path: &str) -> Result<Vec<u8>, ReadError> {
    let pinned = pinned_file(root, path)?;
    let m = pinned.metadata().map_err(|_| ReadError::Io)?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(ReadError::Denied);
    }
    serde_json::to_vec(&serde_json::json!({
        "size_bytes": m.len(),
        "mode": m.mode() & 0o7777,
        "modified_unix_seconds": m.mtime(),
        "identity": file_identity(&m),
    }))
    .map_err(|_| ReadError::Io)
}
// Compare the pinned inode and content metadata without treating read-induced
// atime updates as a change. This is a bounded read consistency check, not a
// snapshot across independently authorized operations.
fn same_file_snapshot(a: &Metadata, b: &Metadata) -> bool {
    a.is_file()
        && b.is_file()
        && a.nlink() == 1
        && b.nlink() == 1
        && a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}
fn bounded_file(
    root: &File,
    path: &str,
    offset: u64,
    length: u32,
    expected_identity: Option<&[u8; 32]>,
) -> Result<Vec<u8>, ReadError> {
    let pinned = pinned_file(root, path)?;
    let m = pinned.metadata().map_err(|_| ReadError::Io)?;
    if !m.is_file() || m.nlink() != 1 || offset > m.len() {
        return Err(ReadError::Denied);
    }
    if let Some(identity) = expected_identity {
        if file_identity(&m) != *identity || u64::from(length) > m.len() - offset {
            return Err(ReadError::Stale);
        }
    }
    // Reopen only the pinned, already inspected regular inode, never the
    // caller's pathname. Refuse if the file was replaced or gained links.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
        .map_err(|_| ReadError::Io)?;
    let actual = file.metadata().map_err(|_| ReadError::Io)?;
    if !same_file_snapshot(&m, &actual) {
        return Err(ReadError::Stale);
    }
    let expected = u64::from(length).min(actual.len() - offset) as usize;
    let mut bytes = vec![0u8; expected];
    // A short kernel read is not itself an EOF or a complete file response.
    file.read_exact_at(&mut bytes, offset)
        .map_err(|_| ReadError::Io)?;
    if !same_file_snapshot(&actual, &file.metadata().map_err(|_| ReadError::Io)?) {
        return Err(ReadError::Stale);
    }
    Ok(bytes)
}
/// Create-only publication retains the original no-overwrite contract.
fn create_file(
    root: &File,
    path: &str,
    payload: &[u8],
    expires: u64,
) -> Result<Vec<u8>, ReadError> {
    publish_file(root, path, payload, None, expires)
}
/// Replacement is restricted to plain, private, small files in an exclusively
/// managed write root. All cooperating connector mutations share a root lock.
fn publish_file(
    root: &File,
    path: &str,
    payload: &[u8],
    expected: Option<&[u8; 32]>,
    expires: u64,
) -> Result<Vec<u8>, ReadError> {
    if payload.len() > arcum_domain::typed_read::MAX_FILE_CREATE as usize {
        return Err(ReadError::Denied);
    }
    let (dir, name) = move_parent(root, path)?;
    let original = expected
        .map(|digest| {
            verified_private_file(
                &dir,
                &name,
                digest,
                None,
                u64::from(MAX_FILE_CREATE),
                expires,
            )
        })
        .transpose()?;
    let temp =
        CString::new(format!(".arcum-create-{}", Uuid::new_v4())).map_err(|_| ReadError::Denied)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            temp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(ReadError::Io);
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let result = (|| {
        file.write_all(payload).map_err(|_| ReadError::Io)?;
        if let Some(original) = &original {
            let mode = original.metadata().map_err(|_| ReadError::Io)?.mode() & 0o7777;
            if unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0 {
                return Err(ReadError::Io);
            }
        }
        file.sync_all().map_err(|_| ReadError::Io)?;
        if unix_now()? >= expires {
            return Err(ReadError::Stale);
        }
        if let (Some(digest), Some(old)) = (expected, original.as_ref()) {
            let fresh = verified_private_file(
                &dir,
                &name,
                digest,
                None,
                u64::from(MAX_FILE_CREATE),
                expires,
            )?;
            let a = old.metadata().map_err(|_| ReadError::Io)?;
            let b = fresh.metadata().map_err(|_| ReadError::Io)?;
            if a.dev() != b.dev() || a.ino() != b.ino() {
                return Err(ReadError::Denied);
            }
        }
        if unix_now()? >= expires {
            return Err(ReadError::Stale);
        }
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir.as_raw_fd(),
                temp.as_ptr(),
                dir.as_raw_fd(),
                name.as_ptr(),
                if expected.is_some() { 0u32 } else { 1u32 },
            )
        }; // Create uses RENAME_NOREPLACE; replace requires exact old content.
        if rc != 0 {
            return Err(ReadError::Io);
        }
        Ok(())
    })();
    if result.is_err() {
        // Only our uncommitted private temporary name is removed. The target
        // is never removed or retried. Crash leftovers need operator review.
        unsafe { libc::unlinkat(dir.as_raw_fd(), temp.as_ptr(), 0) };
        return result.map(|_| Vec::new());
    }
    // Publication may have occurred even when fsync/receipt fails: UNKNOWN.
    dir.sync_all().map_err(|_| ReadError::Io)?;
    let value = if expected.is_some() {
        serde_json::json!({"replaced":true,"size_bytes":payload.len()})
    } else {
        serde_json::json!({"created":true,"size_bytes":payload.len()})
    };
    serde_json::to_vec(&value).map_err(|_| ReadError::Io)
}
/// Create exactly one directory under the separately qualified private write root.
fn create_directory(root: &File, path: &str, expires: u64) -> Result<Vec<u8>, ReadError> {
    let (parent, name) = match path.rsplit_once('/') {
        Some((p, n)) => (pinned_path(root, p)?, n),
        None => (root.try_clone().map_err(|_| ReadError::Io)?, path),
    };
    let m = parent.metadata().map_err(|_| ReadError::Io)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
        return Err(ReadError::Denied);
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", parent.as_raw_fd()))
        .map_err(|_| ReadError::Io)?;
    let a = dir.metadata().map_err(|_| ReadError::Io)?;
    if a.dev() != m.dev() || a.ino() != m.ino() || a.uid() != m.uid() || a.mode() & 0o077 != 0 {
        return Err(ReadError::Denied);
    }
    let name = CString::new(name).map_err(|_| ReadError::Denied)?;
    if unix_now()? >= expires {
        return Err(ReadError::Stale);
    }
    // mkdirat never replaces an existing entry. Uncertain fsync is not retried.
    if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(ReadError::Io);
    }
    dir.sync_all().map_err(|_| ReadError::Io)?;
    Ok(br#"{"created":true}"#.to_vec())
}
// Only private, connector-owned directory parents are writable. The adapter
// must keep this tree under exclusive mutation custody; no arbitrary host root.
fn move_parent(root: &File, path: &str) -> Result<(File, CString), ReadError> {
    let (parent, name) = match path.rsplit_once('/') {
        Some((p, n)) => (pinned_path(root, p)?, n),
        None => (root.try_clone().map_err(|_| ReadError::Io)?, path),
    };
    let m = parent.metadata().map_err(|_| ReadError::Io)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
        return Err(ReadError::Denied);
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", parent.as_raw_fd()))
        .map_err(|_| ReadError::Io)?;
    let a = dir.metadata().map_err(|_| ReadError::Io)?;
    if a.dev() != m.dev() || a.ino() != m.ino() || a.uid() != m.uid() || a.mode() & 0o077 != 0 {
        return Err(ReadError::Denied);
    }
    Ok((dir, CString::new(name).map_err(|_| ReadError::Denied)?))
}
/// Verify exact contents and reject files whose metadata would be silently
/// discarded by replacement (including extended attributes and special modes).
/// External same-UID writers are prohibited by the root custody contract.
fn verified_private_file(
    dir: &File,
    name: &CString,
    digest: &[u8; 32],
    identity: Option<&[u8; 32]>,
    limit: u64,
    expires: u64,
) -> Result<File, ReadError> {
    let pinned = pinned_file(dir, name.to_str().map_err(|_| ReadError::Denied)?)?;
    let initial = pinned.metadata().map_err(|_| ReadError::Io)?;
    if identity.is_some_and(|identity| file_identity(&initial) != *identity) {
        return Err(ReadError::Stale);
    }
    if initial.uid() != unsafe { libc::geteuid() }
        || !matches!(initial.mode() & 0o7777, 0o600 | 0o700)
        || initial.len() > limit
    {
        return Err(ReadError::Denied);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
        .map_err(|_| ReadError::Io)?;
    let same = |m: &std::fs::Metadata| {
        m.is_file()
            && m.nlink() == 1
            && m.uid() == initial.uid()
            && m.mode() == initial.mode()
            && m.dev() == initial.dev()
            && m.ino() == initial.ino()
            && m.len() == initial.len()
            && m.mtime() == initial.mtime()
            && m.mtime_nsec() == initial.mtime_nsec()
            && m.ctime() == initial.ctime()
            && m.ctime_nsec() == initial.ctime_nsec()
    };
    if !same(&file.metadata().map_err(|_| ReadError::Io)?)
        || unsafe { libc::flistxattr(file.as_raw_fd(), std::ptr::null_mut(), 0) } != 0
    {
        return Err(ReadError::Denied);
    }
    let mut hash = operation_hasher();
    let mut buffer = [0u8; 32 * 1024];
    let mut remaining = initial.len();
    while remaining != 0 {
        if unix_now()? >= expires {
            return Err(ReadError::Stale);
        }
        let count = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..count])
            .map_err(|_| ReadError::Io)?;
        hash.update(&buffer[..count]);
        remaining -= count as u64;
    }
    if <[u8; 32]>::from(hash.finalize()) != *digest
        || !same(&file.metadata().map_err(|_| ReadError::Io)?)
        || !same(
            &pinned_path(dir, name.to_str().map_err(|_| ReadError::Denied)?)?
                .metadata()
                .map_err(|_| ReadError::Io)?,
        )
    {
        return Err(ReadError::Denied);
    }
    Ok(file)
}
/// Exact file deletion. Larger files also require a pinned identity.
fn remove_file(
    root: &File,
    path: &str,
    digest: &[u8; 32],
    expected_identity: Option<&[u8; 32]>,
    expires: u64,
) -> Result<Vec<u8>, ReadError> {
    remove_file_with_limit(
        root,
        path,
        digest,
        expected_identity,
        u64::from(MAX_FILE_CREATE),
        expires,
    )
}

fn remove_empty_directory(
    root: &File,
    path: &str,
    identity: &[u8; 32],
    expires: u64,
) -> Result<Vec<u8>, ReadError> {
    let (parent, name) = move_parent(root, path)?;
    let folder = pinned_path(&parent, name.to_str().map_err(|_| ReadError::Denied)?)?;
    let metadata = folder.metadata().map_err(|_| ReadError::Io)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(ReadError::Denied);
    }
    if file_identity(&metadata) != *identity || unix_now()? >= expires {
        return Err(ReadError::Stale);
    }
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(ReadError::Io);
    }
    parent.sync_all().map_err(|_| ReadError::Io)?;
    Ok(br#"{"removed":true}"#.to_vec())
}

fn set_file_mode(
    root: &File,
    path: &str,
    identity: &[u8; 32],
    mode: u32,
    expires: u64,
) -> Result<Vec<u8>, ReadError> {
    let pinned = pinned_file(root, path)?;
    let original = pinned.metadata().map_err(|_| ReadError::Io)?;
    if original.uid() != unsafe { libc::geteuid() }
        || original.nlink() != 1
        || !matches!(original.mode() & 0o7777, 0o600 | 0o700)
        || !matches!(mode, 0o600 | 0o700)
    {
        return Err(ReadError::Denied);
    }
    if file_identity(&original) != *identity || unix_now()? >= expires {
        return Err(ReadError::Stale);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
        .map_err(|_| ReadError::Io)?;
    if !same_file_snapshot(&original, &file.metadata().map_err(|_| ReadError::Io)?)
        || unsafe { libc::flistxattr(file.as_raw_fd(), std::ptr::null_mut(), 0) } != 0
        || unix_now()? >= expires
    {
        return Err(ReadError::Denied);
    }
    if unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0 {
        return Err(ReadError::Io);
    }
    file.sync_all().map_err(|_| ReadError::Io)?;
    serde_json::to_vec(&serde_json::json!({"mode":mode})).map_err(|_| ReadError::Io)
}

fn remove_file_with_limit(
    root: &File,
    path: &str,
    digest: &[u8; 32],
    expected_identity: Option<&[u8; 32]>,
    limit: u64,
    expires: u64,
) -> Result<Vec<u8>, ReadError> {
    let (dir, name) = move_parent(root, path)?;
    let _original = verified_private_file(&dir, &name, digest, expected_identity, limit, expires)?;
    if unix_now()? >= expires {
        return Err(ReadError::Stale);
    }
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(ReadError::Io);
    }
    dir.sync_all().map_err(|_| ReadError::Io)?;
    Ok(br#"{"removed":true}"#.to_vec())
}
/// Lock the independently provisioned root, not a caller-created lockfile.
/// Nonblocking contention fails closed; no mutation is retried after claim.
fn lock_write_root(root: &File) -> Result<(), ReadError> {
    if unsafe { libc::flock(root.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(ReadError::Io);
    }
    Ok(())
}
/// Move a regular, single-link file without replacing any destination.
fn move_file(root: &File, from: &str, to: &str, expires: u64) -> Result<Vec<u8>, ReadError> {
    let (src, old) = move_parent(root, from)?;
    let (dst, new) = move_parent(root, to)?;
    let original = pinned_path(&src, old.to_str().map_err(|_| ReadError::Denied)?)?;
    let m = original.metadata().map_err(|_| ReadError::Io)?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != unsafe { libc::geteuid() } {
        return Err(ReadError::Denied);
    }
    if unix_now()? >= expires {
        return Err(ReadError::Stale);
    }
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            src.as_raw_fd(),
            old.as_ptr(),
            dst.as_raw_fd(),
            new.as_ptr(),
            1u32,
        )
    }; // RENAME_NOREPLACE
    if rc != 0 {
        return Err(ReadError::Io);
    }
    // Publication already occurred if fsync fails; do not automatically retry.
    dst.sync_all().map_err(|_| ReadError::Io)?;
    src.sync_all().map_err(|_| ReadError::Io)?;
    Ok(br#"{"moved":true}"#.to_vec())
}
fn proc_text(path: &str) -> Result<String, ReadError> {
    let mut s = String::new();
    File::open(path)
        .map_err(|_| ReadError::Io)?
        .take(32768)
        .read_to_string(&mut s)
        .map_err(|_| ReadError::Io)?;
    Ok(s)
}
fn host_facts() -> Result<Vec<u8>, ReadError> {
    let uptime = proc_text("/proc/uptime")?
        .split_whitespace()
        .next()
        .ok_or(ReadError::Io)?
        .parse::<f64>()
        .map_err(|_| ReadError::Io)?;
    if !uptime.is_finite() || uptime < 0.0 || uptime > u64::MAX as f64 {
        return Err(ReadError::Io);
    }
    let mem = proc_text("/proc/meminfo")?;
    let mut available = None;
    for line in mem.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let mut fields = rest.split_whitespace();
            let value = fields
                .next()
                .ok_or(ReadError::Io)?
                .parse::<u64>()
                .map_err(|_| ReadError::Io)?;
            if fields.next() != Some("kB") || fields.next().is_some() {
                return Err(ReadError::Io);
            }
            available = Some(value);
            break;
        }
    }
    serde_json::to_vec(&serde_json::json!({"uptime_seconds":uptime as u64,
        "memory_available_kib":available.ok_or(ReadError::Io)?}))
    .map_err(|_| ReadError::Io)
}
/// Execute a bounded typed read on this connector host. The caller must use
/// a fresh authenticated local authority loader; this is not a network API.
pub fn execute(
    dispatch: &ReadDispatch,
    lease_signature: &[u8; 64],
    dispatch_signature: &[u8; 64],
    pin: &ReadPin<'_>,
    journal: &Path,
    file_root: Option<&Path>,
) -> Result<ReadResult, ReadError> {
    if !dispatch.operation.capability().read_only() {
        return Err(ReadError::Denied);
    }
    execute_operation(
        dispatch,
        lease_signature,
        dispatch_signature,
        pin,
        journal,
        file_root,
        None,
        &[],
    )
}
/// Shared exact pin validation for the finite and streaming adapters. The
/// independently sourced current authority is not taken from the dispatch.
pub(crate) fn verify_dispatch_pin(
    dispatch: &ReadDispatch,
    lease_signature: &[u8; 64],
    dispatch_signature: &[u8; 64],
    pin: &ReadPin<'_>,
    payload: &[u8],
) -> Result<u64, ReadError> {
    dispatch
        .operation
        .validate_payload(payload)
        .map_err(|_| ReadError::Denied)?;
    let now = unix_now()?;
    if pin.checked_at > now
        || now - pin.checked_at > 5
        || dispatch.claimed_at > now
        || now >= pin.dispatch_key_expires
        || pin.dispatch_public_key == [0; 32]
        || pin.dispatch_public_key == pin.authority.issuer_public_key
    {
        return Err(ReadError::Stale);
    }
    verify_exact_lease(&dispatch.lease, lease_signature, pin.authority, now)
        .map_err(|_| ReadError::Denied)?;
    let bytes = dispatch.signing_bytes().map_err(|_| ReadError::Denied)?;
    arcum_domain::verify_execution_outcome(&pin.dispatch_public_key, &bytes, dispatch_signature)
        .map_err(|_| ReadError::Denied)?;
    let b = &dispatch.lease.binding;
    let params = dispatch
        .operation
        .canonical_bytes()
        .map_err(|_| ReadError::Denied)?;
    if pin.local_ship != b.ship
        || pin.local_resource != b.resource
        || pin.local_connector != b.connector
        || pin.local_generation != b.connector_generation
        || pin.local_host_identity != pin.connection.host_identity
        || (pin.authority.read_only && !b.capability.read_only())
        || b.capability != dispatch.operation.capability()
        || pin.resource.id != b.resource
        || pin.resource.ship_id != b.ship
        || pin.resource.revision != b.resource_revision
        || !pin
            .qualified_tool
            .matches(&pin.resource.resource_type, &dispatch.operation)
        || pin.qualified_tool.id != pin.tool.id
        || pin.qualified_tool.version != pin.tool.version
        || pin.qualified_tool.adapter != pin.tool.adapter
        || pin.qualified_tool.adapter_version != pin.tool.adapter_version
        || pin.tool.resource_type != pin.resource.resource_type
        || pin.tool.id != b.tool
        || pin.tool.version != b.tool_version
        || pin.tool.adapter != b.adapter
        || pin.tool.adapter_version != b.adapter_version
        || pin.tool.capability != b.capability
        || !pin.tool.active
        || pin.connection.ship != b.ship
        || pin.connection.resource != b.resource
        || pin.connection.connector != b.connector
        || pin.connection.generation != b.connector_generation
        || pin.connection.host_identity == [0; 32]
        || pin.connection.host_identity != pin.connection.observed_host_identity
        || !pin.connection.active
        || pin.policy.ship != b.ship
        || pin.policy.resource != b.resource
        || pin.policy.policy_revision != b.policy_revision
        || pin.policy.capability != b.capability
        || !pin.policy.active
        || request_digest(
            pin.resource,
            pin.tool,
            pin.connection,
            pin.policy,
            b.grant,
            b.job,
            &params,
        ) != b.operation_digest
    {
        return Err(ReadError::Denied);
    }
    Ok(now)
}

/// Operation entry point: mutation is available only with a qualified exact
/// FilesWrite tool, non-read-only authority and independent private root.
pub fn execute_operation(
    dispatch: &ReadDispatch,
    lease_signature: &[u8; 64],
    dispatch_signature: &[u8; 64],
    pin: &ReadPin<'_>,
    journal: &Path,
    file_root: Option<&Path>,
    write_root: Option<&Path>,
    payload: &[u8],
) -> Result<ReadResult, ReadError> {
    if matches!(dispatch.operation, ReadRequest::TerminalOpen { .. }) {
        return Err(ReadError::Unsupported);
    }
    verify_dispatch_pin(dispatch, lease_signature, dispatch_signature, pin, payload)?;
    let b = &dispatch.lease.binding;
    let journal_dir = root_dir(journal, true)?;
    let root = match &dispatch.operation {
        ReadRequest::TerminalOpen { .. } => return Err(ReadError::Unsupported),
        ReadRequest::HostFacts
        | ReadRequest::ServerMetrics
        | ReadRequest::ServerDescribe { .. }
        | ReadRequest::ServiceStatus { .. } => None,
        ReadRequest::FileUpload { .. }
        | ReadRequest::FileCreate { .. }
        | ReadRequest::DirectoryCreate { .. }
        | ReadRequest::DirectoryRemove { .. }
        | ReadRequest::FileMove { .. }
        | ReadRequest::FileReplace { .. }
        | ReadRequest::FileSetMode { .. }
        | ReadRequest::FileRemove { .. }
        | ReadRequest::FileRemovePinned { .. } => {
            let path = write_root.ok_or(ReadError::Denied)?;
            if path.starts_with(journal) || journal.starts_with(path) {
                return Err(ReadError::Denied);
            }
            Some(root_dir(path, true)?)
        }

        ReadRequest::FileRead { .. }
        | ReadRequest::FileStat { .. }
        | ReadRequest::DirectoryList { .. }
        | ReadRequest::DirectoryPage { .. } => {
            let path = file_root.ok_or(ReadError::Denied)?;
            if path.starts_with(journal) || journal.starts_with(path) {
                return Err(ReadError::Denied);
            }
            Some(root_dir(path, false)?)
        }
    };
    claim_nonce(&journal_dir, dispatch)?;
    if b.capability == arcum_domain::execution_authority::Capability::FilesWrite {
        lock_write_root(root.as_ref().ok_or(ReadError::Denied)?)?;
    }
    if unix_now()?
        >= dispatch
            .lease
            .expires_at
            .min(pin.dispatch_key_expires)
            .min(pin.authority.valid_until)
    {
        return Err(ReadError::Stale);
    }
    let output = match &dispatch.operation {
        ReadRequest::TerminalOpen { .. } => return Err(ReadError::Unsupported),
        ReadRequest::HostFacts => host_facts()?,
        ReadRequest::ServerMetrics => crate::server::metrics()?,
        ReadRequest::ServerDescribe { revision } => {
            crate::server::describe(pin, *revision, unix_now()?)?
        }
        ReadRequest::ServiceStatus { unit } => crate::server::service_status(unit)?,
        ReadRequest::FileMove { from, to } => move_file(
            root.as_ref().ok_or(ReadError::Denied)?,
            from,
            to,
            dispatch
                .lease
                .expires_at
                .min(pin.dispatch_key_expires)
                .min(pin.authority.valid_until),
        )?,
        ReadRequest::FileReplace {
            path,
            expected_digest,
            ..
        } => publish_file(
            root.as_ref().ok_or(ReadError::Denied)?,
            path,
            payload,
            Some(expected_digest),
            dispatch
                .lease
                .expires_at
                .min(pin.dispatch_key_expires)
                .min(pin.authority.valid_until),
        )?,
        ReadRequest::FileSetMode {
            path,
            expected_identity,
            mode,
        } => set_file_mode(
            root.as_ref().ok_or(ReadError::Denied)?,
            path,
            expected_identity,
            *mode,
            dispatch
                .lease
                .expires_at
                .min(pin.dispatch_key_expires)
                .min(pin.authority.valid_until),
        )?,
        ReadRequest::FileRemove {
            path,
            expected_digest,
            expected_identity,
        } => remove_file(
            root.as_ref().ok_or(ReadError::Denied)?,
            path,
            expected_digest,
            expected_identity.as_ref(),
            dispatch
                .lease
                .expires_at
                .min(pin.dispatch_key_expires)
                .min(pin.authority.valid_until),
        )?,
        ReadRequest::FileRemovePinned {
            path,
            expected_digest,
            expected_identity,
        } => remove_file_with_limit(
            root.as_ref().ok_or(ReadError::Denied)?,
            path,
            expected_digest,
            Some(expected_identity),
            MAX_UPLOAD_BYTES,
            dispatch
                .lease
                .expires_at
                .min(pin.dispatch_key_expires)
                .min(pin.authority.valid_until),
        )?,
        ReadRequest::DirectoryRemove {
            path,
            expected_identity,
        } => remove_empty_directory(
            root.as_ref().ok_or(ReadError::Denied)?,
            path,
            expected_identity,
            dispatch
                .lease
                .expires_at
                .min(pin.dispatch_key_expires)
                .min(pin.authority.valid_until),
        )?,
        ReadRequest::DirectoryCreate { path } => create_directory(
            root.as_ref().ok_or(ReadError::Denied)?,
            path,
            dispatch
                .lease
                .expires_at
                .min(pin.dispatch_key_expires)
                .min(pin.authority.valid_until),
        )?,
        ReadRequest::FileUpload { .. } => upload::execute(
            root.as_ref().ok_or(ReadError::Denied)?,
            &journal_dir,
            dispatch,
            payload,
            dispatch
                .lease
                .expires_at
                .min(pin.dispatch_key_expires)
                .min(pin.authority.valid_until),
        )?,
        ReadRequest::FileCreate { path, .. } => create_file(
            root.as_ref().ok_or(ReadError::Denied)?,
            path,
            payload,
            dispatch
                .lease
                .expires_at
                .min(pin.dispatch_key_expires)
                .min(pin.authority.valid_until),
        )?,

        ReadRequest::DirectoryPage {
            path,
            max_entries,
            cursor,
            contains,
        } => directory_page(
            root.as_ref().ok_or(ReadError::Denied)?,
            path.as_deref(),
            *max_entries,
            cursor.as_ref(),
            contains.as_deref(),
            dispatch
                .lease
                .expires_at
                .min(pin.dispatch_key_expires)
                .min(pin.authority.valid_until),
        )?,
        ReadRequest::DirectoryList { path, max_entries } => directory_list(
            root.as_ref().ok_or(ReadError::Denied)?,
            path.as_deref(),
            *max_entries,
        )?,
        ReadRequest::FileStat { path } => file_stat(root.as_ref().ok_or(ReadError::Denied)?, path)?,
        ReadRequest::FileRead {
            path,
            offset,
            length,
            expected_identity,
        } => bounded_file(
            root.as_ref().ok_or(ReadError::Denied)?,
            path,
            *offset,
            *length,
            expected_identity.as_ref(),
        )?,
    };
    if unix_now()?
        >= dispatch
            .lease
            .expires_at
            .min(pin.dispatch_key_expires)
            .min(pin.authority.valid_until)
    {
        return Err(ReadError::Stale);
    }
    let digest = operation_digest(&output);
    Ok(ReadResult {
        job: b.job,
        nonce: dispatch.lease.nonce,
        bytes: output,
        digest,
    })
}

#[cfg(test)]
mod file_operation_tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    #[test]
    fn directory_pages_are_ordered_and_reject_stale_cursors() {
        let temp = std::env::temp_dir().join(format!("arcum-page-test-{}", Uuid::new_v4()));
        std::fs::create_dir(&temp).unwrap();
        for i in (0..70).rev() {
            std::fs::write(temp.join(format!("entry-{i:02}")), []).unwrap();
        }
        std::os::unix::fs::symlink("/outside", temp.join("z-link")).unwrap();
        let dir = File::open(&temp).unwrap();
        let deadline = unix_now().unwrap() + 30;
        let mut cursor = None;
        let mut names = Vec::new();
        for expected_len in [32, 32, 7] {
            let bytes = directory_page(&dir, None, 32, cursor.as_ref(), None, deadline).unwrap();
            let page: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let entries = page["entries"].as_array().unwrap();
            assert_eq!(entries.len(), expected_len);
            names.extend(
                entries
                    .iter()
                    .map(|entry| entry["name"].as_str().unwrap().to_owned()),
            );
            if expected_len == 7 {
                assert_eq!(entries.last().unwrap()["kind"], "symlink");
                assert!(page["next"].is_null());
            } else {
                cursor = Some(serde_json::from_value(page["next"].clone()).unwrap());
            }
        }
        let expected: Vec<_> = (0..70)
            .map(|i| format!("entry-{i:02}"))
            .chain(std::iter::once("z-link".to_owned()))
            .collect();
        assert_eq!(names, expected);
        let filtered = directory_page(&dir, None, 2, None, Some("entry-6"), deadline).unwrap();
        let page: serde_json::Value = serde_json::from_slice(&filtered).unwrap();
        assert_eq!(page["entries"][0]["name"], "entry-60");
        let search_cursor = serde_json::from_value(page["next"].clone()).unwrap();
        assert!(matches!(
            directory_page(
                &dir,
                None,
                2,
                Some(&search_cursor),
                Some("entry-0"),
                deadline
            ),
            Err(ReadError::Stale)
        ));
        let filtered = directory_page(
            &dir,
            None,
            2,
            Some(&search_cursor),
            Some("entry-6"),
            deadline,
        )
        .unwrap();
        let page: serde_json::Value = serde_json::from_slice(&filtered).unwrap();
        assert_eq!(page["entries"][0]["name"], "entry-62");
        std::fs::write(temp.join("changed"), []).unwrap();
        let stale = directory_page(&dir, None, 32, cursor.as_ref(), None, deadline);
        std::fs::remove_dir_all(temp).unwrap();
        assert!(matches!(stale, Err(ReadError::Stale)));
    }

    #[test]
    fn actual_directory_and_file_operations() {
        let path = std::env::temp_dir().join(format!("arcum-file-test-{}", Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());
        let dir = root_dir(&path, true).unwrap();
        let expires = unix_now().unwrap() + 30;
        create_directory(&dir, "docs", expires).unwrap();
        assert!(create_directory(&dir, "docs", expires).is_err());
        create_directory(&dir, "remove-me", expires).unwrap();
        let folder = path.join("remove-me");
        let initial = file_identity(&std::fs::metadata(&folder).unwrap());
        std::fs::write(folder.join(".hidden"), []).unwrap();
        assert!(matches!(
            remove_empty_directory(&dir, "remove-me", &initial, expires),
            Err(ReadError::Stale)
        ));
        let occupied = file_identity(&std::fs::metadata(&folder).unwrap());
        assert!(remove_empty_directory(&dir, "remove-me", &occupied, expires).is_err());
        assert!(folder.join(".hidden").exists());
        std::fs::remove_file(folder.join(".hidden")).unwrap();
        let empty = file_identity(&std::fs::metadata(&folder).unwrap());
        remove_empty_directory(&dir, "remove-me", &empty, expires).unwrap();
        assert!(!folder.exists());
        let data = b"real filesystem fixture\n";
        create_file(&dir, "docs/report.txt", data, expires).unwrap();
        assert!(create_file(&dir, "docs/report.txt", b"replace", expires).is_err());
        assert_eq!(
            bounded_file(&dir, "docs/report.txt", 0, 1024, None).unwrap(),
            data
        );
        let range_path = "docs/range.bin";
        let range_len = arcum_domain::typed_read::MAX_FILE_READ;
        let mut range_data = vec![7; range_len as usize];
        range_data.extend_from_slice(b"last bytes");
        std::fs::write(path.join(range_path), &range_data).unwrap();
        let stat: serde_json::Value =
            serde_json::from_slice(&file_stat(&dir, range_path).unwrap()).unwrap();
        let identity: [u8; 32] = serde_json::from_value(stat["identity"].clone()).unwrap();
        let first = bounded_file(&dir, range_path, 0, range_len, Some(&identity)).unwrap();
        assert_eq!(first, range_data[..range_len as usize]);
        let offset = u64::from(range_len);
        assert_eq!(
            bounded_file(&dir, range_path, offset, 10, Some(&identity)).unwrap(),
            b"last bytes"
        );
        assert!(matches!(
            bounded_file(&dir, range_path, offset, 11, Some(&identity)),
            Err(ReadError::Stale)
        ));
        let replacement_path = path.join("docs/range.replacement");
        range_data[0] ^= 1;
        std::fs::write(&replacement_path, &range_data).unwrap();
        std::fs::rename(replacement_path, path.join(range_path)).unwrap();
        assert!(matches!(
            bounded_file(&dir, range_path, offset, 10, Some(&identity)),
            Err(ReadError::Stale)
        ));
        std::fs::remove_file(path.join(range_path)).unwrap();

        // The root lock is shared by independently opened connector workers.
        lock_write_root(&dir).unwrap();
        let other_root = root_dir(&path, true).unwrap();
        assert!(lock_write_root(&other_root).is_err());
        let old = operation_digest(data);
        let replacement = b"edited exact file";
        assert!(publish_file(
            &dir,
            "docs/report.txt",
            replacement,
            Some(&operation_digest(b"stale")),
            expires
        )
        .is_err());
        assert!(publish_file(&dir, "docs/report.txt", replacement, Some(&old), 0).is_err());
        assert_eq!(
            bounded_file(&dir, "docs/report.txt", 0, 1024, None).unwrap(),
            data
        );
        publish_file(&dir, "docs/report.txt", replacement, Some(&old), expires).unwrap();
        assert_eq!(
            bounded_file(&dir, "docs/report.txt", 0, 1024, None).unwrap(),
            replacement
        );
        assert!(remove_file(&dir, "docs/report.txt", &old, None, expires).is_err());
        let meta = std::fs::metadata(path.join("docs/report.txt")).unwrap();
        let before_mode = file_identity(&meta);
        assert!(set_file_mode(&dir, "docs/report.txt", &before_mode, 0o777, expires).is_err());
        set_file_mode(&dir, "docs/report.txt", &before_mode, 0o700, expires).unwrap();
        assert!(matches!(
            set_file_mode(&dir, "docs/report.txt", &before_mode, 0o600, expires),
            Err(ReadError::Stale)
        ));
        publish_file(
            &dir,
            "docs/report.txt",
            replacement,
            Some(&operation_digest(replacement)),
            expires,
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(path.join("docs/report.txt"))
                .unwrap()
                .mode()
                & 0o7777,
            0o700
        );
        let changed = operation_digest(replacement);
        assert!(remove_file(&dir, "docs/report.txt", &changed, None, 0).is_err());
        remove_file(&dir, "docs/report.txt", &changed, None, expires).unwrap();
        assert!(bounded_file(&dir, "docs/report.txt", 0, 1024, None).is_err());
        create_file(&dir, "docs/report.txt", data, expires).unwrap();
        create_file(&dir, "docs/large", &vec![0; 2048], expires).unwrap();
        std::fs::write(path.join("docs/large"), vec![0; 2049]).unwrap();
        assert!(remove_file(
            &dir,
            "docs/large",
            &operation_digest(&vec![0; 2049]),
            None,
            expires
        )
        .is_err());
        let large_digest = operation_digest(&vec![0; 2049]);
        let identity = file_identity(&std::fs::metadata(path.join("docs/large")).unwrap());
        assert!(remove_file(&dir, "docs/large", &large_digest, Some(&identity), expires).is_err());
        let remove_large = |digest: &[u8; 32], deadline| {
            remove_file_with_limit(
                &dir,
                "docs/large",
                digest,
                Some(&identity),
                MAX_UPLOAD_BYTES,
                deadline,
            )
        };
        assert!(remove_large(&[0xff; 32], expires).is_err());
        assert!(matches!(
            remove_large(&large_digest, 0),
            Err(ReadError::Stale)
        ));
        remove_large(&large_digest, expires).unwrap();
        assert!(!path.join("docs/large").exists());
        let stat: serde_json::Value =
            serde_json::from_slice(&file_stat(&dir, "docs/report.txt").unwrap()).unwrap();
        assert_eq!(stat["size_bytes"], data.len());
        let identity: [u8; 32] = serde_json::from_value(stat["identity"].clone()).unwrap();
        std::fs::rename(path.join("docs/report.txt"), path.join("docs/original.txt")).unwrap();
        create_file(&dir, "docs/report.txt", data, expires).unwrap();
        assert!(matches!(
            remove_file(&dir, "docs/report.txt", &old, Some(&identity), expires),
            Err(ReadError::Stale)
        ));
        assert_eq!(
            bounded_file(&dir, "docs/report.txt", 0, 1024, None).unwrap(),
            data
        );
        assert_eq!(
            bounded_file(&dir, "docs/report.txt", data.len() as u64, 32, None).unwrap(),
            b""
        );
        assert_eq!(
            bounded_file(&dir, "docs/report.txt", 1, 2, None).unwrap(),
            &data[1..3]
        );
        assert!(bounded_file(&dir, "docs/report.txt", data.len() as u64 + 1, 1, None).is_err());
        let before = std::fs::metadata(path.join("docs/report.txt")).unwrap();
        assert!(same_file_snapshot(&before, &before));
        std::fs::write(
            path.join("docs/report.txt"),
            b"different length for consistency",
        )
        .unwrap();
        let after = std::fs::metadata(path.join("docs/report.txt")).unwrap();
        assert!(!same_file_snapshot(&before, &after));
        std::fs::write(path.join("docs/report.txt"), data).unwrap();
        create_directory(&dir, "other", expires).unwrap();
        create_file(&dir, "other/existing", b"keep", expires).unwrap();
        assert!(move_file(&dir, "docs/report.txt", "other/existing", expires).is_err());
        assert!(move_file(&dir, "docs/report.txt", "other/late", 0).is_err());
        move_file(&dir, "docs/report.txt", "other/renamed", expires).unwrap();
        assert_eq!(
            bounded_file(&dir, "other/renamed", 0, 1024, None).unwrap(),
            data
        );
        assert!(bounded_file(&dir, "docs/report.txt", 0, 1024, None).is_err());
        move_file(&dir, "other/renamed", "docs/report.txt", expires).unwrap();
        std::fs::hard_link(path.join("docs/report.txt"), path.join("other/hard")).unwrap();
        assert!(move_file(&dir, "other/hard", "other/nope", expires).is_err());
        assert!(remove_file(&dir, "other/hard", &old, None, expires).is_err());
        assert!(publish_file(&dir, "other/hard", replacement, Some(&old), expires).is_err());
        std::fs::remove_file(path.join("other/hard")).unwrap();
        std::fs::remove_file(path.join("other/existing")).unwrap();
        std::fs::remove_dir(path.join("other")).unwrap();
        symlink("docs/report.txt", path.join("link")).unwrap();
        assert!(bounded_file(&dir, "link", 0, 10, None).is_err());
        assert!(move_file(&dir, "link", "renamed-link", expires).is_err());
        assert!(remove_file(&dir, "link", &old, None, expires).is_err());
        assert!(publish_file(&dir, "link", replacement, Some(&old), expires).is_err());
        assert!(remove_file(&dir, "docs", &old, None, expires).is_err());
        assert!(move_file(&dir, "docs", "renamed-dir", expires).is_err());
        assert!(create_directory(&dir, "link/child", expires).is_err());
        assert!(create_directory(&dir, "late", 0).is_err());
        let v: serde_json::Value =
            serde_json::from_slice(&directory_list(&dir, None, 32).unwrap()).unwrap();
        assert_eq!(
            v["entries"],
            serde_json::json!([{"name":"docs","kind":"directory"},{"name":"link","kind":"symlink"}])
        );
        assert_eq!(
            bounded_file(&dir, "docs/original.txt", 0, 1024, None).unwrap(),
            data
        );
        let v: serde_json::Value =
            serde_json::from_slice(&directory_list(&dir, Some("docs"), 32).unwrap()).unwrap();
        assert_eq!(
            v["entries"],
            serde_json::json!([{"name":"original.txt","kind":"file"},{"name":"report.txt","kind":"file"}])
        );
    }
}
