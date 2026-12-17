//! Private control-plane HTTP surface.
//! Operations and Platform Administration are separate listeners.

mod api;
mod billing;
mod demo_auth;
mod demo_ui;
mod file_browser;
mod mcp;
pub mod mcp_stdio;
#[cfg(test)]
mod oidc_transaction;
mod user_jobs;
mod user_server;
mod work;

use arcum_domain::{authorize, Panel, Principal, Role};
use arcum_store::Directory;
use axum::routing::{get, post};
use axum::{extract::State, Json, Router};
use serde::Serialize;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use uuid::Uuid;

pub use demo_auth::DemoAuth;
pub use mcp::mcp_call;

#[derive(Clone)]
pub struct AppState {
    pub panel: Panel,
    pub bind: SocketAddr,
    pub store: Option<Directory>,
    /// Presented once at login. Never written to SSDB. Absent means login is closed.
    pub platform_token: Option<String>,
    /// Connector file root. Absent means file routes return 503.
    pub files_root: Option<PathBuf>,
    /// Private read-only tenant browser; separate from the legacy file root.
    pub file_browser_root: Option<PathBuf>,
    pub file_browser_write_enabled: bool,
    pub file_browser_trash_enabled: bool,
    /// Release verify key. Absent means upgrade returns 503.
    pub release_public: Option<[u8; 32]>,
    pub installed: String,
    pub demo_auth: Option<DemoAuth>,
}

impl AppState {
    pub fn bare(panel: Panel) -> Self {
        Self {
            panel,
            bind: "127.0.0.1:0".parse().expect("bind"),
            store: None,
            platform_token: None,
            files_root: None,
            file_browser_root: None,
            file_browser_write_enabled: false,
            file_browser_trash_enabled: false,
            release_public: None,
            installed: env!("CARGO_PKG_VERSION").into(),
            demo_auth: None,
        }
    }
}

#[derive(Serialize)]
struct Health {
    product_version: &'static str,
    component: &'static str,
    panel: &'static str,
    database: &'static str,
    ready: bool,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(demo_ui::index))
        .route("/demo.js", get(demo_ui::script))
        .route("/demo.css", get(demo_ui::style))
        .route(
            "/v1/demo/login",
            post(demo_auth::login).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route("/health", get(health))
        .route("/v1/session", get(api::tenant_session))
        .route("/v1/user/jobs", get(user_jobs::history))
        .route(
            "/v1/user/file-browser/create",
            post(file_browser::create::create)
                .layer(axum::extract::DefaultBodyLimit::max(136 * 1024))
                .layer(axum::middleware::map_response(
                    file_browser::no_store_response,
                )),
        )
        .route(
            "/v1/user/file-browser/mkdir",
            post(file_browser::create::mkdir)
                .layer(axum::extract::DefaultBodyLimit::max(4096))
                .layer(axum::middleware::map_response(
                    file_browser::no_store_response,
                )),
        )
        .route("/v1/user/invoices", get(billing::list))
        .route(
            "/v1/user/file-browser/trash",
            post(file_browser::trash::trash)
                .layer(axum::extract::DefaultBodyLimit::max(4096))
                .layer(axum::middleware::map_response(
                    file_browser::no_store_response,
                )),
        )
        .route(
            "/v1/user/file-browser/restore",
            post(file_browser::trash::restore)
                .layer(axum::extract::DefaultBodyLimit::max(4096))
                .layer(axum::middleware::map_response(
                    file_browser::no_store_response,
                )),
        )
        .route(
            "/v1/user/session/revoke",
            post(api::tenant_revoke_session).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route("/v1/user/servers/{id}/health", get(user_server::health))
        .route(
            "/v1/user/servers/revoke",
            post(user_server::revoke).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route(
            "/v1/user/file-browser/list",
            post(file_browser::list).layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route(
            "/v1/user/file-browser/read",
            post(file_browser::read).layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route(
            "/v1/user/enrollment",
            post(user_server::enroll).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route("/v1/user/audit", get(api::tenant_audit))
        .route(
            "/v1/user/servers",
            post(api::tenant_create_server).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route("/v1/login", post(api::login))
        .route(
            "/v1/tenants",
            get(api::list_tenants).post(api::create_tenant),
        )
        .route(
            "/v1/servers",
            get(api::list_servers).post(api::create_server),
        )
        .route("/v1/servers/revoke", post(work::revoke_server))
        .route("/v1/servers/key", post(work::rotate_key))
        .route("/v1/users", post(work::create_user))
        .route("/v1/enrollments", post(work::issue_connector))
        .route("/v1/terminals", post(work::open_terminal_route))
        .route("/v1/terminals/touch", post(work::touch_terminal))
        .route("/v1/files/read", post(work::read_path))
        .route("/v1/files/write", post(work::write_path))
        .route("/v1/scripts", post(work::create_script))
        .route("/v1/deployments", post(work::create_deployment))
        .route("/v1/modules", post(work::install_module))
        .route("/v1/modules/uninstall", post(work::uninstall_module))
        .route("/v1/monitoring", post(work::create_monitor))
        .route("/v1/monitoring/range", post(work::monitor_range))
        .route("/v1/pages", post(work::project_class))
        .route("/v1/fleet", post(work::create_fleet))
        .route("/v1/fleet/approve", post(work::approve_fleet))
        .route("/v1/mcp", post(work::mcp))
        .route("/v1/audit", get(work::list_audit))
        .route("/v1/artifacts", post(work::create_artifact))
        .route("/v1/subscriptions", post(work::create_subscription))
        .route("/v1/invoices", post(work::create_invoice))
        .route("/v1/invoices/capture", post(work::capture_invoice))
        .route("/v1/invoices/void", post(work::void_invoice))
        .route("/v1/stages", post(work::stage_release))
        .route("/v1/stages/restore", post(work::restore_stage))
        .route("/v1/upgrades", post(work::upgrade))
        .route("/v1/upgrades/rollback", post(work::rollback))
        .with_state(Arc::new(state))
}

async fn health(State(state): State<Arc<AppState>>) -> Json<Health> {
    Json(Health {
        product_version: env!("CARGO_PKG_VERSION"),
        component: "arcum-control",
        panel: match state.panel {
            Panel::Operations => "operations",
            Panel::Platform => "platform",
        },
        database: "ssdb-grid",
        ready: state.store.is_some(),
    })
}

pub async fn serve(state: AppState) -> Result<(), std::io::Error> {
    let bind = state.bind;
    let app = router(state);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, app).await
}

pub fn open_store() -> Option<Directory> {
    let Ok(path) = std::env::var("ARCUM_SSDB_CONNECTION") else {
        return None;
    };
    let mode = std::env::var_os("ARCUM_SSDB_NATIVE_SCHEMA_READY");
    let result = match mode.as_deref().and_then(std::ffi::OsStr::to_str) {
        None if mode.is_none() => Directory::open(path),
        Some("0") => Directory::open(path),
        Some("1") => Directory::open_read_only(path),
        _ => panic!("ARCUM_SSDB_NATIVE_SCHEMA_READY must be 0 or 1"),
    };
    Some(result.expect("ARCUM_SSDB_CONNECTION"))
}

/// Fixed development identities. Not credentials; the panels do not share them.
pub fn dev_actor(panel: Panel) -> Principal {
    match panel {
        Panel::Operations => Principal {
            id: Uuid::nil(),
            tenant_id: Some(Uuid::nil()),
            role: Role::TenantOwner,
        },
        Panel::Platform => Principal {
            id: Uuid::from_u128(1),
            tenant_id: None,
            role: Role::PlatformAdmin,
        },
    }
}

pub fn dev_boundary_ok(panel: Panel) -> bool {
    let actor = dev_actor(panel);
    authorize(&actor, panel, Uuid::nil(), false).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    #[test]
    fn development_actors_stay_on_their_panel() {
        assert!(dev_boundary_ok(Panel::Operations));
        assert!(dev_boundary_ok(Panel::Platform));
    }

    #[tokio::test]
    async fn regular_operations_routes_are_not_anonymous_or_platform_routes() {
        for (method, path) in [
            ("GET", "/v1/session"),
            ("GET", "/v1/user/audit"),
            ("POST", "/v1/user/servers"),
        ] {
            for (panel, token, expected) in [
                (Panel::Operations, None, StatusCode::UNAUTHORIZED),
                (
                    Panel::Platform,
                    Some("not-a-session"),
                    StatusCode::FORBIDDEN,
                ),
            ] {
                let mut request = Request::builder()
                    .method(method)
                    .uri(path)
                    .header("content-type", "application/json");
                if let Some(token) = token {
                    request = request.header("authorization", format!("Bearer {token}"));
                }
                let response = router(AppState::bare(panel))
                    .oneshot(request.body(Body::from(r#"{"name":"inventory"}"#)).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected, "{method} {path}");
                assert_eq!(
                    response.headers()[axum::http::header::CACHE_CONTROL],
                    "no-store"
                );
            }
        }
    }

    #[tokio::test]
    async fn health_names_ssdb() {
        let app = router(AppState {
            panel: Panel::Operations,
            ..AppState::bare(Panel::Operations)
        });
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["database"], "ssdb-grid");
        assert_eq!(v["panel"], "operations");
        assert_eq!(v["ready"], false);
    }

    #[tokio::test]
    async fn mutations_without_ssdb_are_unavailable() {
        let app = router(AppState {
            panel: Panel::Platform,
            platform_token: Some("not-stored".into()),
            ..AppState::bare(Panel::Platform)
        });
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/tenants")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"name":"alpha"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}

pub mod native_bridge;

pub mod native_delivery;

mod arcum_auth_identity;
#[cfg(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client", feature = "v2-app-registration-review"))]
pub mod v2_lab_app_admin;
pub mod native_runtime;

pub mod native_admin;

pub mod native_enrollment;

mod native_observation;

pub mod native_files;
#[cfg(feature = "mini-horizon-v2-client")]
pub mod native_v2;
#[cfg(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client"))]
mod native_v2_installed;
pub mod native_terminal;
#[cfg(target_os = "linux")]
pub mod native_terminal_unix;

#[cfg(target_os = "linux")]
pub mod native_peer_channel;
#[cfg(target_os = "linux")]
pub mod native_supervisor;
#[cfg(all(feature = "horizon-lab", target_os = "linux"))]
pub mod native_provision;

#[cfg(all(feature = "lab-ready-transition-review", target_os = "linux"))]
pub mod native_lab_ready;
