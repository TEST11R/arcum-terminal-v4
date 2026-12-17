//! Deserialize-only regression derived from the reviewed stock b459 lane.
use super::*;
use serde_json::{Value, json};

const INERT: &str = include_str!("enrollment_only_fixture.json");

fn template() -> Value {
    serde_json::from_str(INERT).unwrap()
}

#[test]
fn exact_enrollment_fixture_has_no_provider_or_session_fallback() {
    let cfg: Config = serde_json::from_str(INERT).unwrap();
    assert!(cfg.bind.ip().is_loopback() && cfg.bind.port() != 0);
    assert!(valid_origin(&cfg.https_origin));
    assert!(cfg.sessions.is_none());
    assert!(
        cfg.arcum_auth
            .as_ref()
            .is_some_and(|a| a.has_oauth_client())
    );
    assert_eq!(cfg.route.scope.purpose, Purpose::TenantAuthority);
    assert_eq!(cfg.route.scope.policy_revision, 2);
    assert!(
        cfg.connection
            .starts_with("/nonexistent/enrollment-regression")
    );
    assert_eq!(
        cfg.types.as_slice(),
        [ResourceType {
            id: "server".into(),
            version: 1
        }]
    );
    assert!(cfg.relations.is_empty());
    assert!(cfg.tools.is_empty());
    assert!(cfg.issuers.is_empty());
    assert!(cfg.commercial.is_none());
    assert!(cfg.observation_master.is_none());
    assert!(cfg.terminal_limits.valid() && cfg.file_limits.valid_file());
    // This is the exact no-runtime startup option used by serve_native.
    // Resolve selects no file or console provider; it never opens a service.
    let (files, console) = RuntimeStartup::Attached((None, None))
        .resolve(None, &cfg.required_runtimes)
        .unwrap();
    assert!(files.is_none() && console.is_none());
}

#[test]
fn rejects_injected_runtime_or_legacy_fallback_config() {
    for key in [
        "backend",
        "native_runtime",
        "v2_installed",
        "legacy_provider",
        "fallback",
    ] {
        let mut cfg = template();
        cfg[key] = json!("legacy");
        assert!(serde_json::from_value::<Config>(cfg).is_err(), "{key}");
    }
    let mut nested = template();
    nested["required_runtimes"]["fallback"] = json!(true);
    assert!(serde_json::from_value::<Config>(nested).is_err());
}

#[test]
fn refuses_required_file_console_and_combined_when_provider_is_absent() {
    for (files, console) in [(true, false), (false, true), (true, true)] {
        let mut cfg = template();
        cfg["required_runtimes"] = json!({"files": files, "console": console});
        let cfg: Config = serde_json::from_value(cfg).unwrap();
        let refusal = RuntimeStartup::Attached((None, None))
            .resolve(None, &cfg.required_runtimes)
            .err()
            .expect("must fail before any listener opens");
        assert_eq!(refusal.kind(), io::ErrorKind::InvalidInput);
        assert!(
            refusal
                .to_string()
                .starts_with("required native Bridge runtime not attached:")
        );
    }
}
