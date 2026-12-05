//! Read-only Operations browser for a dedicated, service-owned lab filesystem.
use std::fs::File;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

use arcum_domain::{Panel, Role};
use axum::extract::{rejection::JsonRejection, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rustix::fs::{open, openat2, Dir, Mode, OFlags, ResolveFlags, CWD};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::api::{
    audit_record, bad, block, forbidden, load_actor, store_status, unavailable, Reply,
};
use crate::AppState;

pub(crate) mod create;
pub(crate) mod trash;

pub(crate) async fn no_store_response(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

const READ_LIMIT: usize = 64 * 1024;
const ENTRY_LIMIT: usize = 128;
const SCAN_LIMIT: usize = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrowseBody {
    path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BrowserError {
    Path,
    Entry,
    TooLarge,
    Disabled,
}

fn denied(error: BrowserError) -> Reply {
    match error {
        BrowserError::Path => bad("sandbox-relative-path"),
        BrowserError::Entry => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "sandbox-entry-unavailable"})),
        ),
        BrowserError::TooLarge => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"error": "sandbox-read-limit"})),
        ),
        BrowserError::Disabled => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "file-browser-unavailable"})),
        ),
    }
}

#[derive(Clone, Copy)]
enum Action {
    List,
    Read,
}

pub(crate) async fn list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Result<Json<BrowseBody>, JsonRejection>,
) -> Response {
    respond(state, headers, body, Action::List).await
}

pub(crate) async fn read(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Result<Json<BrowseBody>, JsonRejection>,
) -> Response {
    respond(state, headers, body, Action::Read).await
}

async fn respond(
    state: Arc<AppState>,
    headers: HeaderMap,
    body: Result<Json<BrowseBody>, JsonRejection>,
    action: Action,
) -> Response {
    let mut response = match body {
        Ok(Json(body)) => browse(state, headers, body, action).await.into_response(),
        Err(error) => error.status().into_response(),
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn browse(
    state: Arc<AppState>,
    headers: HeaderMap,
    body: BrowseBody,
    action: Action,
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
    let Some(base) = state.file_browser_root.clone() else {
        return denied(BrowserError::Disabled);
    };

    block(move || {
        let path = relative(&body.path, matches!(action, Action::List)).map_err(denied)?;
        let root = tenant_root(&base, tenant).map_err(denied)?;
        let (mut result, kind) = match action {
            Action::List => (listing(&root, path).map_err(denied)?, "file-browser.list"),
            Action::Read => (reading(&root, path).map_err(denied)?, "file-browser.read"),
        };
        let record = audit_record(Some(tenant), actor.id, kind, &Uuid::new_v4().to_string());
        let audit_id = record.id;
        store.put(&record).map_err(store_status)?;
        result["audit_id"] = json!(audit_id);
        Ok(result)
    })
    .await
}

fn segment(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}

fn relative(path: &str, allow_root: bool) -> Result<&str, BrowserError> {
    if path.is_empty() && allow_root {
        Ok(".")
    } else if path.len() <= 1024 && path.split('/').all(segment) {
        Ok(path)
    } else {
        Err(BrowserError::Path)
    }
}

fn beneath(dir: &File, path: &str, flags: OFlags) -> Result<File, BrowserError> {
    openat2(
        dir,
        path,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )
    .map(File::from)
    .map_err(|_| BrowserError::Entry)
}

fn tenant_root(base: &Path, tenant: Uuid) -> Result<File, BrowserError> {
    if !base.is_absolute() || base == Path::new("/") {
        return Err(BrowserError::Disabled);
    }
    // The configured base and all its ancestors must be normal physical
    // directories. The service owns the private base and per-tenant subtree;
    // an administrator must not reassign tenant directories behind this service.
    let base = openat2(
        CWD,
        base,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map(File::from)
    .map_err(|_| BrowserError::Disabled)?;
    private_directory(&base).map_err(|_| BrowserError::Disabled)?;
    let name = tenant.hyphenated().to_string();
    let root = beneath(&base, &name, OFlags::RDONLY | OFlags::DIRECTORY)?;
    private_directory(&root)?;
    Ok(root)
}

fn private_directory(file: &File) -> Result<(), BrowserError> {
    let stat = file.metadata().map_err(|_| BrowserError::Entry)?;
    if !stat.is_dir()
        || stat.uid() != rustix::process::geteuid().as_raw()
        || stat.mode() & 0o077 != 0
    {
        return Err(BrowserError::Entry);
    }
    Ok(())
}

#[derive(Serialize)]
struct Entry {
    name: String,
    kind: &'static str,
}

fn listing(root: &File, path: &str) -> Result<Value, BrowserError> {
    let fd = beneath(root, path, OFlags::RDONLY | OFlags::DIRECTORY)?;
    let mut dir = Dir::read_from(&fd).map_err(|_| BrowserError::Entry)?;
    let mut entries = Vec::new();
    let mut limited = false;
    for scanned in 0..=SCAN_LIMIT {
        let Some(entry) = dir.read().transpose().map_err(|_| BrowserError::Entry)? else {
            break;
        };
        if scanned == SCAN_LIMIT {
            limited = true;
            break;
        }
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if !segment(name) {
            continue;
        }
        let Ok(target) = beneath(&fd, name, OFlags::PATH) else {
            continue;
        };
        let stat = target.metadata().map_err(|_| BrowserError::Entry)?;
        let kind = if stat.is_dir() {
            "directory"
        } else if stat.is_file() && stat.nlink() == 1 {
            "file"
        } else {
            continue;
        };
        if entries.len() == ENTRY_LIMIT {
            limited = true;
            break;
        }
        entries.push(Entry {
            name: name.to_owned(),
            kind,
        });
    }
    entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(json!({"entries": entries, "limited": limited}))
}

fn reading(root: &File, path: &str) -> Result<Value, BrowserError> {
    read_pinned(beneath(root, path, OFlags::PATH)?)
}

fn read_pinned(pinned: File) -> Result<Value, BrowserError> {
    let stat = pinned.metadata().map_err(|_| BrowserError::Entry)?;
    if !stat.is_file() || stat.nlink() != 1 {
        return Err(BrowserError::Entry);
    }
    if stat.len() > READ_LIMIT as u64 {
        return Err(BrowserError::TooLarge);
    }
    // The numeric procfd reference is generated from the held kernel descriptor,
    // never from the request. Reopening the pinned inode avoids both filename
    // races and opening special files for data before checking their type.
    let procfd = format!("/proc/self/fd/{}", pinned.as_raw_fd());
    let file = open(
        procfd,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|_| BrowserError::Entry)?;
    let reopened = file.metadata().map_err(|_| BrowserError::Entry)?;
    if !reopened.is_file()
        || reopened.nlink() != 1
        || (reopened.dev(), reopened.ino()) != (stat.dev(), stat.ino())
    {
        return Err(BrowserError::Entry);
    }
    drop(pinned);
    let mut bytes = Vec::new();
    file.take(READ_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| BrowserError::Entry)?;
    if bytes.len() > READ_LIMIT {
        return Err(BrowserError::TooLarge);
    }
    Ok(json!({"bytes": bytes.len(), "content_hex": hex::encode(bytes)}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, DirBuilder};
    use std::os::unix::fs::{symlink, DirBuilderExt};

    struct Fixture(std::path::PathBuf);

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(Uuid::new_v4().to_string());
            private(&root);
            Self(root)
        }

        fn tenant(&self, id: Uuid) -> std::path::PathBuf {
            let path = self.0.join(id.hyphenated().to_string());
            private(&path);
            path
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn private(path: &Path) {
        DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    #[test]
    fn tenants_have_separate_namespaces() {
        let sandbox = Fixture::new();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        fs::write(sandbox.tenant(a).join("log"), "alpha").unwrap();
        fs::write(sandbox.tenant(b).join("log"), "beta").unwrap();
        let a_root = tenant_root(&sandbox.0, a).unwrap();
        assert_eq!(
            reading(&a_root, "log").unwrap()["content_hex"],
            "616c706861"
        );
        assert_eq!(
            reading(&tenant_root(&sandbox.0, b).unwrap(), "log").unwrap()["content_hex"],
            "62657461"
        );
        let across = format!("../{b}/log");
        assert_eq!(relative(&across, false), Err(BrowserError::Path));
        assert_eq!(reading(&a_root, &across), Err(BrowserError::Entry));
        assert!(
            serde_json::from_value::<BrowseBody>(json!({"path": "log", "tenant_id": b})).is_err()
        );
    }

    #[test]
    fn refuses_outside_links_and_hidden_entries() {
        let sandbox = Fixture::new();
        let outside = Fixture::new();
        let id = Uuid::new_v4();
        let tenant = sandbox.tenant(id);
        let secret = outside.0.join("synthetic-canary");
        fs::write(&secret, "not in the sandbox").unwrap();
        symlink(&secret, tenant.join("link")).unwrap();
        symlink(&outside.0, tenant.join("dir-link")).unwrap();
        fs::hard_link(&secret, tenant.join("hard-link")).unwrap();
        fs::write(tenant.join(".hidden"), "synthetic").unwrap();
        fs::write(tenant.join("visible"), "synthetic").unwrap();
        let root = tenant_root(&sandbox.0, id).unwrap();
        for name in ["link", "dir-link/synthetic-canary", "hard-link"] {
            assert_eq!(reading(&root, name), Err(BrowserError::Entry));
        }
        assert_eq!(relative(".hidden", false), Err(BrowserError::Path));
        assert_eq!(
            listing(&root, ".").unwrap()["entries"],
            json!([{"name":"visible", "kind":"file"}])
        );
        let spoofed_id = Uuid::new_v4();
        symlink(&outside.0, sandbox.0.join(spoofed_id.to_string())).unwrap();
        assert!(matches!(
            tenant_root(&sandbox.0, spoofed_id),
            Err(BrowserError::Entry)
        ));
    }

    #[test]
    fn a_path_replaced_after_pin_cannot_redirect_the_read() {
        let sandbox = Fixture::new();
        let outside = Fixture::new();
        let id = Uuid::new_v4();
        let tenant = sandbox.tenant(id);
        let source = tenant.join("original");
        let canary = outside.0.join("synthetic-canary");
        fs::write(&source, "inside").unwrap();
        fs::write(&canary, "outside").unwrap();
        let root = tenant_root(&sandbox.0, id).unwrap();
        let pinned = beneath(&root, "original", OFlags::PATH).unwrap();
        fs::rename(&source, tenant.join("previous")).unwrap();
        symlink(&canary, &source).unwrap();
        assert_eq!(read_pinned(pinned).unwrap()["content_hex"], "696e73696465");
        assert_eq!(reading(&root, "original"), Err(BrowserError::Entry));
    }

    #[test]
    fn bounds_file_and_directory_results() {
        let sandbox = Fixture::new();
        let id = Uuid::new_v4();
        let tenant = sandbox.tenant(id);
        fs::write(tenant.join("large"), vec![0; READ_LIMIT + 1]).unwrap();
        fs::write(tenant.join("fits"), vec![0; READ_LIMIT]).unwrap();
        for i in 0..ENTRY_LIMIT {
            fs::write(tenant.join(format!("item{i}")), []).unwrap();
        }
        let root = tenant_root(&sandbox.0, id).unwrap();
        assert_eq!(reading(&root, "large"), Err(BrowserError::TooLarge));
        assert_eq!(reading(&root, "fits").unwrap()["bytes"], READ_LIMIT);
        assert_eq!(reading(&root, "."), Err(BrowserError::Entry));
        let entries = listing(&root, ".").unwrap();
        assert_eq!(entries["entries"].as_array().unwrap().len(), ENTRY_LIMIT);
        assert_eq!(entries["limited"], true);
    }

    #[tokio::test]
    async fn no_store_is_fail_closed_before_accessing_files() {
        let mut app = AppState::bare(Panel::Operations);
        app.file_browser_root = Some(std::path::PathBuf::from("/"));
        let response = list(
            State(Arc::new(app)),
            HeaderMap::new(),
            Ok(Json(BrowseBody {
                path: String::new(),
            })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let reply: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(reply["error"], "ssdb-unavailable");
    }
}
