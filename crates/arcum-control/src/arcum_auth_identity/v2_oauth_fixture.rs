//! Exercising the relocated Store proof through real pinned loopback TLS.
use crate::native_runtime::now;
use arcum_store::ship_authority::v2_application_link::{
    oauth_proof::{PinnedV2OAuthAuthority, ProtectedDirectoryConfig, VerifiedV2OAuthAssociation},
    V2ApplicationPin,
};
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    num::{NonZeroU32, NonZeroU64},
    sync::Arc,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio_rustls::rustls::{
    self,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};
use uuid::Uuid;

const TENANT: &str = "tenant";
const CLIENT: &str = "cli_terminal";
const SUBJECT: &str = "admin";

fn expected() -> V2ApplicationPin {
    V2ApplicationPin {
        tenant: TENANT.into(),
        client: "v4.terminal".into(),
        publisher: "arcum.publisher".into(),
        oauth_client: CLIENT.into(),
        manifest_version: (NonZeroU32::MIN, 0, 0),
        manifest_fingerprint: [1; 32],
        release_manifest_sha256: [2; 32],
        deployment_revision: NonZeroU64::MIN,
    }
}

fn admin_claim() -> Value {
    let present = now().unwrap();
    json!({
        "active":true, "principal_class":"human", "principal_grade":"live",
        "credential_kind":"access", "sender_constrained":false, "invocation":false,
        "tenant":TENANT, "scope":"admin delegate", "iat":present-1, "exp":present+90,
        "principal_id":SUBJECT, "jti":"recent-admin-token"
    })
}

/// Product HTTP client over isolated loopback TLS. The test authority is
/// inert: no live app or grant is written or issued by this transcript.
async fn isolated(
    responses: Vec<(&'static str, &'static str, Value)>,
) -> (
    PinnedV2OAuthAuthority,
    Uuid,
    Uuid,
    String,
    tokio::task::JoinHandle<()>,
) {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let root = reqwest::Certificate::from_der(certificate.cert.der()).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certificate.key_pair.serialize_der(),
    ));
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate.cert.der().clone()], key)
    .unwrap();
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://localhost:{}", socket.local_addr().unwrap().port());
    let service = format!("at_{}", "a".repeat(64));
    let bearer = format!("at_{}", "b".repeat(64));
    let admin = Uuid::new_v4();
    let ship = Uuid::new_v4();
    let auth = PinnedV2OAuthAuthority::from_protected_config(ProtectedDirectoryConfig {
        origin: &origin,
        ship,
        tenant: TENANT,
        oauth_client: CLIENT,
        accounts: &HashMap::from([(SUBJECT.into(), admin)]),
        service_token: &service,
        certificate: Some(root),
    })
    .unwrap();
    let fixture_bearer = bearer.clone();
    let test = tokio::spawn(async move {
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        for (route, status, data) in responses {
            let (socket, _) = socket.accept().await.unwrap();
            let mut stream = BufReader::new(tls.accept(socket).await.unwrap());
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert_eq!(line.trim_end(), route);
            let mut authorized = false;
            let mut count = 0;
            loop {
                line.clear();
                assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                let (name, value) = line.trim_end().split_once(':').unwrap();
                if name.eq_ignore_ascii_case("authorization") {
                    let token = if route.starts_with("GET") {
                        &fixture_bearer
                    } else {
                        &service
                    };
                    authorized = value.trim().strip_prefix("Bearer ") == Some(token.as_str());
                }
                if name.eq_ignore_ascii_case("content-length") {
                    count = value.trim().parse::<usize>().unwrap();
                }
            }
            assert!(
                authorized,
                "fixture received the wrong credential for its route"
            );
            if route.starts_with("POST") {
                assert!(count <= 1024);
                let mut body = vec![0; count];
                stream.read_exact(&mut body).await.unwrap();
                let parsed = serde_json::from_slice::<Value>(&body).unwrap();
                assert!(parsed["token"].as_str() == Some(fixture_bearer.as_str()));
            } else {
                assert_eq!(count, 0);
            }
            let data = data.to_string();
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
                data.len()
            );
            stream
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
            stream.get_mut().shutdown().await.unwrap();
        }
    });
    (auth, ship, admin, bearer, test)
}

const INTRO: &str = "POST /v1/oauth/introspect HTTP/1.1";
const DIRECTORY: &str = "GET /v1/oauth/clients HTTP/1.1";
const OK: &str = "200 OK";

pub(crate) async fn joined_review_fixture() -> (
    VerifiedV2OAuthAssociation,
    V2ApplicationPin,
    Uuid,
    Uuid,
    u64,
) {
    let claim = admin_claim();
    let (auth, ship, admin, token, serving) = isolated(vec![
        (INTRO, OK, claim.clone()),
        (DIRECTORY, OK, json!({"clients":[{"client_id":CLIENT}]})),
        (INTRO, OK, claim),
    ])
    .await;
    let expected = expected();
    let proof = auth
        .verify_v2_oauth_association(&token, &expected)
        .await
        .unwrap();
    serving.await.unwrap();
    let observed_at = now().unwrap();
    (proof, expected, ship, admin, observed_at)
}

#[tokio::test]
async fn live_oauth_lookup_requires_current_admin_and_binds_exact_ship_client() {
    let claim = admin_claim();
    let (auth, ship, admin, token, serving) = isolated(vec![
        (INTRO, OK, claim.clone()),
        (DIRECTORY, OK, json!({"clients":[{"client_id":CLIENT}]})),
        (INTRO, OK, claim),
    ])
    .await;
    let pin = expected();
    let proof = auth
        .verify_v2_oauth_association(&token, &pin)
        .await
        .unwrap();
    serving.await.unwrap();
    let observed_at = now().unwrap();
    assert!(proof.authorizes(ship, admin, &pin, observed_at));
    assert!(!proof.authorizes(Uuid::new_v4(), admin, &pin, observed_at));
    assert!(!proof.authorizes(ship, Uuid::new_v4(), &pin, observed_at));
    let mut other = pin.clone();
    other.oauth_client = "cli_other".into();
    assert!(!proof.authorizes(ship, admin, &other, observed_at));
    assert!(!proof.authorizes(ship, admin, &pin, observed_at + 10));
}

#[tokio::test]
async fn live_oauth_lookup_refuses_wrong_scope_missing_client_and_revoked_admin() {
    let claim = admin_claim();
    let mut admin_wrong_tenant = claim.clone();
    admin_wrong_tenant["tenant"] = json!("other");
    let mut app_bearer = claim.clone();
    app_bearer["client_id"] = json!(CLIENT);
    let mut changed_admin = claim.clone();
    changed_admin["jti"] = json!("different-admin-token");
    for responses in [
        vec![(INTRO, OK, admin_wrong_tenant)],
        vec![(INTRO, OK, app_bearer)],
        vec![
            (INTRO, OK, claim.clone()),
            (DIRECTORY, OK, json!({"clients":[]})),
        ],
        vec![
            (INTRO, OK, claim.clone()),
            (DIRECTORY, "403 Forbidden", json!({})),
        ],
        vec![
            (INTRO, OK, claim.clone()),
            (DIRECTORY, OK, json!({"clients":[{"client_id":CLIENT}]})),
            (INTRO, OK, json!({"active":false})),
        ],
        vec![
            (INTRO, OK, claim.clone()),
            (DIRECTORY, OK, json!({"clients":[{"client_id":CLIENT}]})),
            (INTRO, OK, changed_admin),
        ],
    ] {
        let (auth, _, _, token, serving) = isolated(responses).await;
        assert!(matches!(
            auth.verify_v2_oauth_association(&token, &expected()).await,
            Err(StatusCode::FORBIDDEN)
        ));
        serving.await.unwrap();
    }
}
