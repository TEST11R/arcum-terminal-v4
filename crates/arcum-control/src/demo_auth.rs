//! Opt-in, viewer-only demo login. The file is an operator-managed secret.

use std::{
    fs::{self, File, Metadata},
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use arcum_domain::{parse_token, same_hash, token_hash, Panel, Role};
use arcum_store::CLASS_PRINCIPAL;
use axum::{
    extract::State,
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::{
    api::{
        audit_record, block, map_session, session_principal, store_status, unauthorized,
        unavailable,
    },
    AppState,
};

const MAX_FILE: u64 = 2048;
const MAX_ATTEMPTS: u8 = 10;
const WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct DemoAuth {
    settings: Arc<Settings>,
    attempt_window: Arc<Mutex<AttemptWindow>>,
}

struct Settings {
    username: String,
    password_hash: [u8; 32],
    tenant: Uuid,
    bearer: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    username: String,
    password_sha256: String,
    tenant_id: Uuid,
    viewer_token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Login {
    username: String,
    password: String,
}

struct AttemptWindow {
    start: Instant,
    attempts: u8,
}

impl AttemptWindow {
    fn take(&mut self, now: Instant) -> bool {
        if now.duration_since(self.start) >= WINDOW {
            self.start = now;
            self.attempts = 0;
        }
        if self.attempts >= MAX_ATTEMPTS {
            return false;
        }
        self.attempts += 1;
        true
    }
}

impl DemoAuth {
    pub(crate) fn protects_session(&self, id: Uuid) -> bool {
        parse_token(&self.settings.bearer).is_some_and(|(shared, _)| shared == id)
    }

    pub fn from_env() -> io::Result<Option<Self>> {
        std::env::var_os("ARCUM_DEMO_CREDENTIAL_FILE")
            .map(|path| Self::load(Path::new(&path)))
            .transpose()
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "invalid demo credential file");
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(bad)?;
        if !path.is_absolute() || fs::metadata(parent)?.mode() & 0o022 != 0 {
            return Err(bad());
        }
        let before = fs::symlink_metadata(path)?;
        if !private_file(&before) {
            return Err(bad());
        }
        let file = File::open(path)?;
        let after = file.metadata()?;
        if !private_file(&after) || before.dev() != after.dev() || before.ino() != after.ino() {
            return Err(bad());
        }
        let mut data = Vec::new();
        file.take(MAX_FILE + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_FILE {
            return Err(bad());
        }
        let cfg: Config = serde_json::from_slice(&data).map_err(|_| bad())?;
        let mut hash = [0; 32];
        if !valid_username(&cfg.username)
            || cfg.tenant_id.is_nil()
            || parse_token(&cfg.viewer_token).is_none()
            || cfg.password_sha256.bytes().any(|i| i.is_ascii_uppercase())
            || hex::decode_to_slice(cfg.password_sha256, &mut hash).is_err()
            || hash == [0; 32]
        {
            return Err(bad());
        }
        Ok(Self {
            settings: Arc::new(Settings {
                username: cfg.username,
                password_hash: hash,
                tenant: cfg.tenant_id,
                bearer: cfg.viewer_token,
            }),
            attempt_window: Arc::new(Mutex::new(AttemptWindow {
                start: Instant::now(),
                attempts: 0,
            })),
        })
    }
}

fn private_file(m: &Metadata) -> bool {
    m.is_file() && matches!(m.mode() & 0o7777, 0o400 | 0o600) && m.nlink() == 1
}

fn valid_username(username: &str) -> bool {
    (1..=32).contains(&username.len())
        && username
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Settings {
    fn matches(&self, login: &Login) -> bool {
        (24..=256).contains(&login.password.len())
            && same_hash(&token_hash(login.password.as_bytes()), &self.password_hash)
            && login.username == self.username
    }
}

pub(crate) async fn login(State(state): State<Arc<AppState>>, Json(form): Json<Login>) -> Response {
    let Some(demo) = state
        .demo_auth
        .as_ref()
        .filter(|_| state.panel == Panel::Operations)
    else {
        return no_store(StatusCode::NOT_FOUND);
    };
    {
        let Ok(mut attempts) = demo.attempt_window.lock() else {
            return no_store(unavailable());
        };
        if !attempts.take(Instant::now()) {
            let mut response = no_store(StatusCode::TOO_MANY_REQUESTS);
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
            return response;
        }
    }

    if !demo.settings.matches(&form) {
        return no_store(unauthorized());
    }
    let Some(store) = state.store.clone() else {
        return no_store(unavailable());
    };
    let settings = Arc::clone(&demo.settings);
    let reply = block(move || {
        let actor = session_principal(&store, &settings.bearer).map_err(map_session)?;
        if actor.role != Role::TenantViewer || actor.tenant_id != Some(settings.tenant) {
            return Err(unauthorized());
        }
        let current = store
            .get(CLASS_PRINCIPAL, actor.id, Some(settings.tenant))
            .map_err(store_status)?
            .ok_or_else(unauthorized)?;
        if current.body.get("role").and_then(|v| v.as_str()) != Some("TenantViewer")
            || current.body.get("revoked").and_then(|v| v.as_bool()) == Some(true)
        {
            return Err(unauthorized());
        }
        store
            .put_many(&[audit_record(
                Some(settings.tenant),
                actor.id,
                "demo.login",
                "operations",
            )])
            .map_err(store_status)?;
        Ok(json!({"token": settings.bearer}))
    })
    .await;
    no_store(reply)
}

fn no_store(reply: impl IntoResponse) -> Response {
    let mut response = reply.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{symlink, PermissionsExt},
        path::PathBuf,
    };

    struct TestDir(PathBuf);
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn only_private_regular_credentials_and_correct_password_are_usable() {
        let dir = TestDir(std::env::temp_dir().join(format!("arcum-demo-{}", Uuid::new_v4())));
        fs::create_dir(&dir.0).unwrap();
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
        let cfg = dir.0.join("credentials.json");
        let password = "lab-test-only-value-enough-for-parser";
        let body = json!({
            "username": "demo",
            "password_sha256": hex::encode(token_hash(password.as_bytes())),
            "tenant_id": Uuid::new_v4(),
            "viewer_token": arcum_domain::format_token(Uuid::new_v4(), &[5; 32]),
        });
        fs::write(&cfg, body.to_string()).unwrap();
        fs::set_permissions(&cfg, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(DemoAuth::load(&cfg).is_err());
        fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap();
        let view = DemoAuth::load(&cfg).unwrap();
        assert!(view.settings.matches(&Login {
            username: "demo".into(),
            password: password.into()
        }));
        assert!(!view.settings.matches(&Login {
            username: "admin".into(),
            password: password.into()
        }));
        assert!(!view.settings.matches(&Login {
            username: "demo".into(),
            password: "different secret, sufficient length".into()
        }));
        let alias = dir.0.join("alias");
        symlink(&cfg, &alias).unwrap();
        assert!(DemoAuth::load(&alias).is_err());
    }

    #[tokio::test]
    async fn router_enforces_operations_only_opt_in_and_cache_control() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;

        let form = |password: &str| {
            Request::post("/v1/demo/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username": "demo", "password": password}).to_string(),
                ))
                .unwrap()
        };
        let password = "lab-only-password-for-http-coverage";
        let config = DemoAuth {
            settings: Arc::new(Settings {
                username: "demo".into(),
                password_hash: token_hash(password.as_bytes()),
                tenant: Uuid::new_v4(),
                bearer: arcum_domain::format_token(Uuid::new_v4(), &[9; 32]),
            }),
            attempt_window: Arc::new(Mutex::new(AttemptWindow {
                start: Instant::now(),
                attempts: 0,
            })),
        };

        let disabled = crate::router(AppState::bare(Panel::Operations))
            .oneshot(form(password))
            .await
            .unwrap();
        assert_eq!(disabled.status(), StatusCode::NOT_FOUND);

        let platform = crate::router(AppState {
            demo_auth: Some(config.clone()),
            ..AppState::bare(Panel::Platform)
        })
        .oneshot(form(password))
        .await
        .unwrap();
        assert_eq!(platform.status(), StatusCode::NOT_FOUND);

        let operations = crate::router(AppState {
            demo_auth: Some(config),
            ..AppState::bare(Panel::Operations)
        });
        let missing_db = operations.clone().oneshot(form(password)).await.unwrap();
        assert_eq!(missing_db.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(missing_db.headers()[header::CACHE_CONTROL], "no-store");

        for _ in 1..MAX_ATTEMPTS {
            let denied = operations.clone().oneshot(form("wrong")).await.unwrap();
            assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(denied.headers()[header::CACHE_CONTROL], "no-store");
        }
        let throttled = operations.oneshot(form(password)).await.unwrap();
        assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(throttled.headers()[header::RETRY_AFTER], "60");
    }

    #[test]
    fn attempts_are_bounded_and_reset_after_window() {
        let start = Instant::now();
        let mut window = AttemptWindow { start, attempts: 0 };
        for _ in 0..MAX_ATTEMPTS {
            assert!(window.take(start));
        }
        assert!(!window.take(start + WINDOW - Duration::from_secs(1)));
        assert!(window.take(start + WINDOW));
    }
}
