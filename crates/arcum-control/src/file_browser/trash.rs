//! Reversible tenant-local file moves. No deletion, purge, or remote filesystem.
use super::*;

use rustix::fs::{flock, renameat_with, FlockOperation, RenameFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

const TRASH: &str = ".arcum-trash";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TrashReceipt {
    id: Uuid,
    path: String,
}

impl TrashReceipt {
    fn slot(&self, tenant: Uuid) -> String {
        let mut hash = Sha256::new();
        hash.update(b"arcum-terminal-trash-v1\0");
        hash.update(tenant.as_bytes());
        hash.update(self.path.as_bytes());
        format!("{}-{}", self.id, hex::encode(hash.finalize()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RestoreBody {
    receipt: TrashReceipt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Movement {
    Trash,
    Restore,
}

#[derive(PartialEq, Eq, Debug)]
enum MoveError {
    Browser(BrowserError),
    Exists,
    Busy,
    Audit,
    Uncertain,
}

impl From<BrowserError> for MoveError {
    fn from(error: BrowserError) -> Self {
        Self::Browser(error)
    }
}

fn problem(error: MoveError, intent: Uuid, receipt: &TrashReceipt) -> Reply {
    let (status, code) = match error {
        MoveError::Browser(e) => return denied(e),
        MoveError::Exists => (StatusCode::CONFLICT, "sandbox-entry-exists"),
        MoveError::Busy => (StatusCode::SERVICE_UNAVAILABLE, "sandbox-create-busy"),
        MoveError::Audit => (StatusCode::SERVICE_UNAVAILABLE, "sandbox-audit-unavailable"),
        MoveError::Uncertain => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(
                    json!({"error": "sandbox-trash-uncertain", "intent_id": intent, "receipt": receipt}),
                ),
            )
        }
    };
    (status, Json(json!({"error": code})))
}

pub(crate) async fn trash(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<BrowseBody>,
) -> Reply {
    let receipt = TrashReceipt {
        id: Uuid::new_v4(),
        path: body.path,
    };
    move_entry(state, headers, receipt, Movement::Trash).await
}

pub(crate) async fn restore(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<RestoreBody>,
) -> Reply {
    move_entry(state, headers, body.receipt, Movement::Restore).await
}

async fn move_entry(
    state: Arc<AppState>,
    headers: HeaderMap,
    receipt: TrashReceipt,
    movement: Movement,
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
    let Some(tenant) = actor.tenant_id.filter(|_| actor.role == Role::TenantOwner) else {
        return forbidden("tenant.owner");
    };
    let Some(base) = state
        .file_browser_root
        .clone()
        .filter(|_| state.file_browser_trash_enabled)
    else {
        return denied(BrowserError::Disabled);
    };
    block(move || {
        let root = tenant_root(&base, tenant).map_err(denied)?;
        let intent = Uuid::new_v4();
        let target = format!("{intent}:{}", receipt.id);
        let audit_id = move_in(&root, tenant, &receipt, movement, |complete| {
            let action = match (movement, complete) {
                (Movement::Trash, false) => "file-browser.trash.intent",
                (Movement::Trash, true) => "file-browser.trash.complete",
                (Movement::Restore, false) => "file-browser.restore.intent",
                (Movement::Restore, true) => "file-browser.restore.complete",
            };
            let record = audit_record(Some(tenant), actor.id, action, &target);
            store.put(&record).map(|_| record.id).map_err(|_| ())
        })
        .map_err(|error| problem(error, intent, &receipt))?;
        let result = match movement {
            Movement::Trash => json!({"trashed": true, "receipt": receipt, "audit_id": audit_id}),
            Movement::Restore => json!({"restored": true, "audit_id": audit_id}),
        };
        Ok(result)
    })
    .await
}

fn move_in(
    root: &File,
    tenant: Uuid,
    receipt: &TrashReceipt,
    movement: Movement,
    mut audit: impl FnMut(bool) -> Result<Uuid, ()>,
) -> Result<Uuid, MoveError> {
    let path = relative(&receipt.path, false)?;
    if receipt.id.is_nil() {
        return Err(BrowserError::Path.into());
    }
    // Same kernel inode lock as create; an out-of-band privileged writer is
    // outside the service-private sandbox contract.
    flock(root, FlockOperation::NonBlockingLockExclusive).map_err(|_| MoveError::Busy)?;
    let result = move_locked(root, path, &receipt.slot(tenant), movement, &mut audit);
    let _ = flock(root, FlockOperation::Unlock);
    result
}

fn move_locked(
    root: &File,
    path: &str,
    slot: &str,
    movement: Movement,
    audit: &mut impl FnMut(bool) -> Result<Uuid, ()>,
) -> Result<Uuid, MoveError> {
    let trash = beneath(root, TRASH, OFlags::RDONLY | OFlags::DIRECTORY)
        .map_err(|_| BrowserError::Disabled)?;
    private_directory(&trash).map_err(|_| BrowserError::Disabled)?;
    let (parent, leaf) = path.rsplit_once('/').unwrap_or((".", path));
    let parent = beneath(root, parent, OFlags::RDONLY | OFlags::DIRECTORY)?;
    private_directory(&parent)?;
    let (source, name, dest, new_name) = match movement {
        Movement::Trash => (&parent, leaf, &trash, slot),
        Movement::Restore => (&trash, slot, &parent, leaf),
    };
    let pinned = beneath(source, name, OFlags::PATH)?;
    let stat = pinned.metadata().map_err(|_| BrowserError::Entry)?;
    let source_stat = source.metadata().map_err(|_| BrowserError::Entry)?;
    let dest_stat = dest.metadata().map_err(|_| BrowserError::Entry)?;
    if !stat.is_file()
        || stat.nlink() != 1
        || stat.uid() != rustix::process::geteuid().as_raw()
        || stat.dev() != source_stat.dev()
        || stat.dev() != dest_stat.dev()
    {
        return Err(BrowserError::Entry.into());
    }

    // A reversible rename keeps one allocated inode and the same logical byte
    // count in the tenant; the pre-provisioned trash is counted by create.
    audit(false).map_err(|()| MoveError::Audit)?;
    renameat_with(source, name, dest, new_name, RenameFlags::NOREPLACE).map_err(|error| {
        if error == Errno::EXIST {
            MoveError::Exists
        } else {
            BrowserError::Entry.into()
        }
    })?;

    // Sync destination before source. Attempt both even if the first fails.
    let dest_sync = dest.sync_all();
    let source_sync = source.sync_all();
    if dest_sync.is_err() || source_sync.is_err() {
        return Err(MoveError::Uncertain);
    }
    audit(true).map_err(|()| MoveError::Uncertain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, DirBuilder};
    use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
    use std::path::PathBuf;

    struct Fixture(PathBuf, File);

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("arcum-trash-{}", Uuid::new_v4()));
            DirBuilder::new().mode(0o700).create(&root).unwrap();
            DirBuilder::new()
                .mode(0o700)
                .create(root.join(TRASH))
                .unwrap();
            let fd = File::open(&root).unwrap();
            Self(root, fd)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn receipt(path: &str) -> TrashReceipt {
        TrashReceipt {
            id: Uuid::new_v4(),
            path: path.to_owned(),
        }
    }

    #[test]
    fn reversible_move_keeps_bytes_and_matches_exact_path_once() {
        let f = Fixture::new();
        let tenant = Uuid::new_v4();
        let r = receipt("note");
        fs::write(f.0.join("note"), b"original").unwrap();
        let mut audit = Vec::new();
        assert_eq!(
            move_in(&f.1, tenant, &r, Movement::Trash, |phase| {
                audit.push(phase);
                Ok(r.id)
            }),
            Ok(r.id)
        );
        assert_eq!(audit, [false, true]);
        assert!(!f.0.join("note").exists());
        assert_eq!(listing(&f.1, ".").unwrap()["entries"], json!([]));
        let changed = TrashReceipt {
            id: r.id,
            path: "different".to_owned(),
        };
        assert_eq!(
            move_in(&f.1, tenant, &changed, Movement::Restore, |_| panic!(
                "no audit"
            )),
            Err(BrowserError::Entry.into())
        );
        assert_eq!(
            move_in(&f.1, Uuid::new_v4(), &r, Movement::Restore, |_| panic!(
                "no audit"
            )),
            Err(BrowserError::Entry.into())
        );
        assert_eq!(
            move_in(&f.1, tenant, &r, Movement::Restore, |_| Ok(r.id)),
            Ok(r.id)
        );
        assert_eq!(fs::read(f.0.join("note")).unwrap(), b"original");
        assert_eq!(
            move_in(&f.1, tenant, &r, Movement::Restore, |_| panic!("no audit")),
            Err(BrowserError::Entry.into())
        );
    }

    #[test]
    fn restore_does_not_replace_even_if_name_reappears_during_audit() {
        let f = Fixture::new();
        let tenant = Uuid::new_v4();
        let r = receipt("note");
        let path = f.0.join("note");
        fs::write(&path, b"old").unwrap();
        move_in(&f.1, tenant, &r, Movement::Trash, |_| Ok(r.id)).unwrap();
        assert_eq!(
            move_in(&f.1, tenant, &r, Movement::Restore, |complete| {
                assert!(!complete);
                fs::write(&path, b"new").unwrap();
                Ok(r.id)
            }),
            Err(MoveError::Exists)
        );
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(
            fs::read(f.0.join(TRASH).join(r.slot(tenant))).unwrap(),
            b"old"
        );
    }

    #[test]
    fn rejects_unapproved_paths_links_dirs_and_trash_modes() {
        let f = Fixture::new();
        let outside = Fixture::new();
        let tenant = Uuid::new_v4();
        fs::write(outside.0.join("test"), b"synthetic").unwrap();
        symlink(outside.0.join("test"), f.0.join("symlink")).unwrap();
        fs::hard_link(outside.0.join("test"), f.0.join("hardlink")).unwrap();
        fs::create_dir(f.0.join("directory")).unwrap();
        for name in ["symlink", "hardlink", "directory"] {
            assert_eq!(
                move_in(&f.1, tenant, &receipt(name), Movement::Trash, |_| panic!(
                    "no audit"
                )),
                Err(BrowserError::Entry.into())
            );
        }
        assert_eq!(
            move_in(
                &f.1,
                tenant,
                &receipt("../foreign"),
                Movement::Trash,
                |_| panic!("no audit")
            ),
            Err(BrowserError::Path.into())
        );
        fs::write(f.0.join("local"), b"private").unwrap();
        fs::set_permissions(f.0.join(TRASH), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            move_in(
                &f.1,
                tenant,
                &receipt("local"),
                Movement::Trash,
                |_| panic!("no audit")
            ),
            Err(BrowserError::Disabled.into())
        );
        fs::remove_dir(f.0.join(TRASH)).unwrap();
        symlink(outside.0.join(TRASH), f.0.join(TRASH)).unwrap();
        assert_eq!(
            move_in(
                &f.1,
                tenant,
                &receipt("local"),
                Movement::Trash,
                |_| panic!("no audit")
            ),
            Err(BrowserError::Disabled.into())
        );
        assert_eq!(fs::read(f.0.join("local")).unwrap(), b"private");
    }

    #[test]
    fn fail_closed_before_audit_and_recoverable_after_audit_failure() {
        let f = Fixture::new();
        let tenant = Uuid::new_v4();
        let r = receipt("note");
        fs::write(f.0.join("note"), b"data").unwrap();
        assert_eq!(
            move_in(&f.1, tenant, &r, Movement::Trash, |_| Err(())),
            Err(MoveError::Audit)
        );
        assert!(f.0.join("note").exists());
        assert_eq!(
            move_in(&f.1, tenant, &r, Movement::Trash, |done| if done {
                Err(())
            } else {
                Ok(r.id)
            }),
            Err(MoveError::Uncertain)
        );
        assert!(!f.0.join("note").exists());
        assert_eq!(
            fs::read(f.0.join(TRASH).join(r.slot(tenant))).unwrap(),
            b"data"
        );
        move_in(&f.1, tenant, &r, Movement::Restore, |_| Ok(r.id)).unwrap();
        assert_eq!(fs::read(f.0.join("note")).unwrap(), b"data");
    }

    #[tokio::test]
    async fn default_off_and_no_store_denies_access() {
        let app = AppState::bare(Panel::Operations);
        assert!(!app.file_browser_trash_enabled);
        let reply = trash(
            State(Arc::new(app)),
            HeaderMap::new(),
            Json(BrowseBody {
                path: "note".to_owned(),
            }),
        )
        .await;
        assert_eq!(reply.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reply.1 .0["error"], "ssdb-unavailable");
    }
}
