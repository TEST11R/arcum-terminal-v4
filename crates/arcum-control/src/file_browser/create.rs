//! Create-only operations for the opt-in tenant lab browser.
use super::*;

use rustix::fs::{flock, linkat, mkdirat, statat, AtFlags, FlockOperation};
use rustix::io::Errno;
use std::io::Write;

const MAX_ENTRIES: usize = 256;
const MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DEPTH: usize = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateBody {
    path: String,
    content_hex: String,
}

pub(crate) async fn create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateBody>,
) -> Reply {
    mutate(state, headers, body.path, Some(body.content_hex)).await
}

pub(crate) async fn mkdir(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<BrowseBody>,
) -> Reply {
    mutate(state, headers, body.path, None).await
}

async fn mutate(
    state: Arc<AppState>,
    headers: HeaderMap,
    path: String,
    hex: Option<String>,
) -> Reply {
    if state.panel != Panel::Operations {
        return forbidden("panel.boundary");
    }
    let Some(store) = state.store.clone() else {
        return unavailable();
    };
    let actor = match load_actor(&store, &headers).await {
        Ok(actor) => actor,
        Err(reply) => return reply,
    };
    let Some(tenant) = actor
        .tenant_id
        .filter(|id| !id.is_nil() && actor.role == Role::TenantOwner)
    else {
        return forbidden("tenant.owner");
    };
    let Some(base) = state
        .file_browser_root
        .clone()
        .filter(|_| state.file_browser_write_enabled)
    else {
        return denied(BrowserError::Disabled);
    };
    block(move || {
        validate_path(&path).map_err(problem)?;
        let payload = hex.as_deref().map(decode).transpose().map_err(problem)?;
        let bytes = payload.as_ref().map_or(0, Vec::len);
        let root = tenant_root(&base, tenant).map_err(denied)?;
        let intent = Uuid::new_v4();
        let (prepare, done) = if payload.is_some() {
            ("file-browser.create.intent", "file-browser.create.complete")
        } else {
            ("file-browser.mkdir.intent", "file-browser.mkdir.complete")
        };
        let audit_id = create_in(&root, &path, payload.as_deref(), intent, |phase| {
            let action = match phase {
                Phase::Intent => prepare,
                Phase::Complete => done,
            };
            let record = audit_record(Some(tenant), actor.id, action, &intent.to_string());
            store.put(&record).map(|_| record.id).map_err(|_| ())
        })
        .map_err(problem)?;
        Ok(json!({"created": true, "bytes": bytes, "audit_id": audit_id}))
    })
    .await
}

#[derive(Debug, PartialEq, Eq)]
enum CreateError {
    Browser(BrowserError),
    Content,
    Exists,
    Quota,
    Busy,
    Audit,
    Uncertain(Uuid),
}

fn problem(err: CreateError) -> Reply {
    let (status, error) = match err {
        CreateError::Browser(reason) => return denied(reason),
        CreateError::Content => (StatusCode::BAD_REQUEST, "sandbox-content-hex"),
        CreateError::Exists => (StatusCode::CONFLICT, "sandbox-entry-exists"),
        CreateError::Quota => (StatusCode::INSUFFICIENT_STORAGE, "sandbox-tenant-quota"),
        CreateError::Busy => (StatusCode::SERVICE_UNAVAILABLE, "sandbox-create-busy"),
        CreateError::Audit => (StatusCode::SERVICE_UNAVAILABLE, "sandbox-audit-unavailable"),
        CreateError::Uncertain(intent) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error": "sandbox-create-uncertain", "intent_id": intent})),
            )
        }
    };
    (status, Json(json!({"error": error})))
}

fn validate_path(path: &str) -> Result<(), CreateError> {
    relative(path, false).map_err(CreateError::Browser)?;
    if path.split('/').count() > MAX_DEPTH {
        return Err(CreateError::Browser(BrowserError::Path));
    }
    Ok(())
}

fn decode(hex: &str) -> Result<Vec<u8>, CreateError> {
    if hex.len() > READ_LIMIT * 2 {
        return Err(CreateError::Browser(BrowserError::TooLarge));
    }
    if !hex
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CreateError::Content);
    }
    hex::decode(hex).map_err(|_| CreateError::Content)
}

fn entry(_: impl std::fmt::Debug) -> CreateError {
    CreateError::Browser(BrowserError::Entry)
}

fn publish_error(error: Errno) -> CreateError {
    if error == Errno::EXIST {
        CreateError::Exists
    } else {
        entry(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Intent,
    Complete,
}

#[derive(Default)]
struct Usage {
    entries: usize,
    bytes: u64,
}

fn scan(dir: &File, depth: usize, usage: &mut Usage) -> Result<(), CreateError> {
    let mut iter = Dir::read_from(dir).map_err(entry)?;
    while let Some(item) = iter.read().transpose().map_err(entry)? {
        let name = item.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        usage.entries += 1;
        if usage.entries >= MAX_ENTRIES || depth >= MAX_DEPTH {
            return Err(CreateError::Quota);
        }
        // Inspect opaque names without converting to UTF-8. Even hidden and
        // foreign entries count; refusing a link/mount is safer than ignoring
        // an unknown subtree and undercounting usage.
        let f = openat2(
            dir,
            name,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH
                | ResolveFlags::NO_SYMLINKS
                | ResolveFlags::NO_MAGICLINKS
                | ResolveFlags::NO_XDEV,
        )
        .map(File::from)
        .map_err(entry)?;
        let stat = f.metadata().map_err(entry)?;
        if stat.is_dir() {
            let child = openat2(
                &f,
                ".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH
                    | ResolveFlags::NO_SYMLINKS
                    | ResolveFlags::NO_MAGICLINKS
                    | ResolveFlags::NO_XDEV,
            )
            .map(File::from)
            .map_err(entry)?;
            private_directory(&child).map_err(CreateError::Browser)?;
            scan(&child, depth + 1, usage)?;
        } else if stat.is_file() && stat.nlink() == 1 {
            usage.bytes = usage
                .bytes
                .checked_add(stat.len())
                .ok_or(CreateError::Quota)?;
            if usage.bytes > MAX_BYTES {
                return Err(CreateError::Quota);
            }
        } else {
            return Err(CreateError::Browser(BrowserError::Entry));
        }
    }
    Ok(())
}

fn create_in(
    root: &File,
    path: &str,
    payload: Option<&[u8]>,
    intent: Uuid,
    mut audit: impl FnMut(Phase) -> Result<Uuid, ()>,
) -> Result<Uuid, CreateError> {
    validate_path(path)?;
    let size = payload.map_or(0, <[u8]>::len);
    if size > READ_LIMIT {
        return Err(CreateError::Browser(BrowserError::TooLarge));
    }
    // Hold the tenant inode lock from quota check through completion audit.
    // It coordinates only this API, not an out-of-band privileged writer.
    flock(root, FlockOperation::NonBlockingLockExclusive).map_err(|_| CreateError::Busy)?;
    let result = create_locked(root, path, payload, size, intent, &mut audit);
    let _ = flock(root, FlockOperation::Unlock);
    result
}

fn create_locked(
    root: &File,
    path: &str,
    payload: Option<&[u8]>,
    size: usize,
    intent: Uuid,
    audit: &mut impl FnMut(Phase) -> Result<Uuid, ()>,
) -> Result<Uuid, CreateError> {
    let (parent, name) = path.rsplit_once('/').unwrap_or((".", path));
    let parent =
        beneath(root, parent, OFlags::RDONLY | OFlags::DIRECTORY).map_err(CreateError::Browser)?;
    private_directory(&parent).map_err(CreateError::Browser)?;
    match statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => return Err(CreateError::Exists),
        Err(Errno::NOENT) => {}
        Err(error) => return Err(entry(error)),
    }
    let mut usage = Usage::default();
    scan(root, 0, &mut usage)?;
    if usage
        .bytes
        .checked_add(size as u64)
        .is_none_or(|sum| sum > MAX_BYTES)
    {
        return Err(CreateError::Quota);
    }

    let staged = payload
        .map(|bytes| anonymous_file(&parent, bytes))
        .transpose()?;
    audit(Phase::Intent).map_err(|()| CreateError::Audit)?;

    if let Some(file) = staged {
        // O_TMPFILE creates a private unnamed inode. O_EXCL with O_TMPFILE
        // explicitly disables later linking; linkat itself fails on existence.
        // This sole allowed magic link is generated from our held kernel fd.
        let procfd = format!("/proc/self/fd/{}", file.as_raw_fd());
        linkat(CWD, procfd, &parent, name, AtFlags::SYMLINK_FOLLOW).map_err(publish_error)?;
        file.sync_all()
            .map_err(|_| CreateError::Uncertain(intent))?;
    } else {
        mkdirat(&parent, name, Mode::RWXU).map_err(publish_error)?;
        let created = beneath(&parent, name, OFlags::RDONLY | OFlags::DIRECTORY)
            .map_err(|_| CreateError::Uncertain(intent))?;
        created
            .sync_all()
            .map_err(|_| CreateError::Uncertain(intent))?;
    }
    parent
        .sync_all()
        .map_err(|_| CreateError::Uncertain(intent))?;
    audit(Phase::Complete).map_err(|()| CreateError::Uncertain(intent))
}

fn anonymous_file(parent: &File, bytes: &[u8]) -> Result<File, CreateError> {
    let mut file = openat2(
        parent,
        ".",
        OFlags::WRONLY | OFlags::TMPFILE | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )
    .map(File::from)
    .map_err(entry)?;
    file.write_all(bytes).map_err(entry)?;
    file.sync_all().map_err(entry)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, DirBuilder};
    use std::os::unix::fs::{symlink, DirBuilderExt};

    struct Sandbox(std::path::PathBuf, File);

    impl Sandbox {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("arcum-create-{}", Uuid::new_v4()));
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            let fd = File::open(&path).unwrap();
            Self(path, fd)
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn create_is_durable_bounded_and_does_not_replace() {
        let root = Sandbox::new();
        let id = Uuid::new_v4();
        let mut phases = Vec::new();
        let created = create_in(&root.1, "subdir", None, id, |phase| {
            phases.push(phase);
            Ok(id)
        });
        assert_eq!(created, Ok(id));
        assert_eq!(phases, [Phase::Intent, Phase::Complete]);
        assert_eq!(
            fs::metadata(root.0.join("subdir")).unwrap().mode() & 0o777,
            0o700
        );
        phases.clear();
        let content = vec![7; READ_LIMIT];
        let target = root.0.join("subdir/candidate");
        create_in(&root.1, "subdir/candidate", Some(&content), id, |phase| {
            phases.push(phase);
            if phase == Phase::Intent {
                assert!(!target.exists());
                assert_eq!(fs::read_dir(root.0.join("subdir")).unwrap().count(), 0);
            }
            Ok(id)
        })
        .unwrap();
        assert_eq!(phases, [Phase::Intent, Phase::Complete]);
        assert_eq!(fs::read(&target).unwrap(), content);
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            create_in(&root.1, "subdir/candidate", Some(b"x"), id, |_| panic!(
                "no audit"
            )),
            Err(CreateError::Exists)
        );
        assert_eq!(fs::read(&target).unwrap(), content);
        assert_eq!(
            decode(&"00".repeat(READ_LIMIT + 1)),
            Err(CreateError::Browser(BrowserError::TooLarge))
        );
        for invalid in ["a", "AA", "0g", "0 0"] {
            assert_eq!(decode(invalid), Err(CreateError::Content));
        }
    }

    #[test]
    fn audit_failure_is_fail_closed_or_explicitly_uncertain() {
        let root = Sandbox::new();
        let id = Uuid::new_v4();
        assert_eq!(
            create_in(
                &root.1,
                "cancelled",
                Some(b"never visible"),
                id,
                |_| Err(())
            ),
            Err(CreateError::Audit)
        );
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 0);
        assert_eq!(
            create_in(&root.1, "committed", Some(b"visible"), id, |p| {
                if p == Phase::Intent {
                    Ok(id)
                } else {
                    Err(())
                }
            }),
            Err(CreateError::Uncertain(id))
        );
        assert_eq!(fs::read(root.0.join("committed")).unwrap(), b"visible");
        assert_eq!(
            create_in(&root.1, "committed", Some(b"no replace"), id, |_| panic!(
                "no audit"
            )),
            Err(CreateError::Exists)
        );
    }

    #[test]
    fn confines_parent_paths_and_preserves_existing_links() {
        let root = Sandbox::new();
        let outside = Sandbox::new();
        symlink(&outside.0, root.0.join("outside")).unwrap();
        let id = Uuid::new_v4();
        for path in [
            "../foreign",
            "/absolute",
            "a/../foreign",
            "a//file",
            ".hidden",
        ] {
            assert_eq!(
                create_in(&root.1, path, Some(b"no"), id, |_| panic!("no audit")),
                Err(CreateError::Browser(BrowserError::Path))
            );
        }
        assert_eq!(
            create_in(&root.1, "outside/canary", None, id, |_| panic!("no audit")),
            Err(CreateError::Browser(BrowserError::Entry))
        );
        assert_eq!(
            create_in(&root.1, "outside", Some(b"no"), id, |_| panic!("no audit")),
            Err(CreateError::Exists)
        );
        assert_eq!(fs::read_dir(&outside.0).unwrap().count(), 0);
    }

    #[test]
    fn bounded_entry_quota_is_checked_under_exclusive_lock() {
        let root = Sandbox::new();
        let id = Uuid::new_v4();
        for index in 0..MAX_ENTRIES {
            fs::write(root.0.join(format!("entry-{index}")), []).unwrap();
        }
        assert_eq!(
            create_in(&root.1, "over-limit", None, id, |_| panic!("no audit")),
            Err(CreateError::Quota)
        );
        let separate = File::open(&root.0).unwrap();
        flock(&separate, FlockOperation::NonBlockingLockExclusive).unwrap();
        assert_eq!(
            create_in(&root.1, "another-writer", None, id, |_| panic!("no audit")),
            Err(CreateError::Busy)
        );
    }

    #[test]
    fn logical_byte_quota_covers_existing_subdirectories() {
        let root = Sandbox::new();
        let intent = Uuid::new_v4();
        create_in(&root.1, "nested", None, intent, |_| Ok(intent)).unwrap();
        let old = File::create(root.0.join("nested/preexisting")).unwrap();
        old.set_len(MAX_BYTES).unwrap();
        assert_eq!(
            create_in(&root.1, "new", Some(b"1"), intent, |_| panic!("no audit")),
            Err(CreateError::Quota)
        );
        assert!(!root.0.join("new").exists());
    }

    #[test]
    fn kernel_publication_will_not_replace_a_concurrent_creation() {
        let root = Sandbox::new();
        let intent = Uuid::new_v4();
        let target = root.0.join("raced");
        assert_eq!(
            create_in(&root.1, "raced", Some(b"candidate"), intent, |phase| {
                assert_eq!(phase, Phase::Intent);
                // Model a coincidental trusted local creation just before publish.
                fs::write(&target, b"existing").unwrap();
                Ok(intent)
            }),
            Err(CreateError::Exists)
        );
        assert_eq!(fs::read(&target).unwrap(), b"existing");
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn writes_default_off_and_no_store_denies_access() {
        let app = AppState::bare(Panel::Operations);
        assert!(!app.file_browser_write_enabled);
        let response = mkdir(
            State(Arc::new(app)),
            HeaderMap::new(),
            Json(BrowseBody {
                path: "folder".to_owned(),
            }),
        )
        .await;
        assert_eq!(response.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.1 .0["error"], "ssdb-unavailable");
    }
}
