use crate::AppState;
use arcum_domain::Panel;
use axum::extract::State;
use axum::http::{header, HeaderName};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;

const INDEX: &str = include_str!("demo_assets/index.html");
const DEMO_LOGIN: &str = include_str!("demo_assets/demo-login.html");
const OPERATIONS_TOOLS: &str = include_str!("demo_assets/operations.html");
const SCRIPT: &str = include_str!("demo_assets/panel.js");
const STYLE: &str = include_str!("demo_assets/panel.css");

fn response(content_type: &'static str, body: impl IntoResponse) -> Response {
    let mut output = body.into_response();
    let headers = output.headers_mut();
    for (key, value) in [
        (header::CONTENT_TYPE, content_type),
        (header::CACHE_CONTROL, "no-store"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (HeaderName::from_static("x-frame-options"), "DENY"),
    ] {
        headers.insert(key, value.parse().expect("static panel header"));
    }
    output
}

fn render(panel: Panel) -> String {
    let (mode, title, heading, detail, demo, tools) = match panel {
        Panel::Operations => (
            "operations",
            "Operations",
            "Registered servers",
            "Sign in to your tenant account to work with your servers.",
            DEMO_LOGIN,
            OPERATIONS_TOOLS,
        ),
        Panel::Platform => (
            "administration",
            "Administration",
            "Platform tenants",
            "View tenant records with a platform session.",
            "",
            "",
        ),
    };
    INDEX
        .replace("{{PANEL}}", mode)
        .replace("{{TITLE}}", title)
        .replace("{{HEADING}}", heading)
        .replace("{{DETAIL}}", detail)
        .replace("{{DEMO_LOGIN}}", demo)
        .replace("{{OPERATIONS_TOOLS}}", tools)
}

pub async fn index(State(state): State<Arc<AppState>>) -> Response {
    response("text/html; charset=utf-8", render(state.panel))
}

pub async fn script() -> Response {
    response("text/javascript; charset=utf-8", SCRIPT)
}

pub async fn style() -> Response {
    response("text/css; charset=utf-8", STYLE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_password_form_is_tenant_only() {
        let ops = render(Panel::Operations);
        let admin = render(Panel::Platform);
        assert!(ops.contains(r#"data-panel="operations""#));
        assert!(ops.contains(r#"id="demo-login""#));
        assert!(admin.contains(r#"data-panel="administration""#));
        assert!(!admin.contains(r#"id="demo-login""#));
        for id in [
            "register-server",
            "health-check",
            "issue-enrollment",
            "open-files",
            "tenant-audit",
        ] {
            let marker = format!(r#"id="{id}""#);
            assert!(ops.contains(&marker));
            assert!(!admin.contains(&marker));
        }
        assert!(!ops.contains("{{"));
        assert!(!admin.contains("{{"));
    }

    #[tokio::test]
    async fn panel_assets_restrict_active_content() {
        let page = index(State(Arc::new(AppState::bare(Panel::Platform)))).await;
        assert_eq!(page.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(page.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        let policy = page.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(policy.contains("frame-ancestors 'none'"));
        assert!(policy.contains("form-action 'none'"));
        assert!(!policy.contains("unsafe-inline"));
        assert_eq!(
            script().await.headers()[header::CONTENT_TYPE],
            "text/javascript; charset=utf-8"
        );
        assert_eq!(
            style().await.headers()[header::CONTENT_TYPE],
            "text/css; charset=utf-8"
        );
    }
}
