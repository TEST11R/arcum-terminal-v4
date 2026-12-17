//! Optional native Bridge account authentication against an operator-pinned Arcum Auth origin.
use crate::{
    native_bridge::VerifiedAccount,
    native_runtime::{now, origin_matches, read_private},
};
use axum::{
    extract::{Request, State},
    http::{header, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    io,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use uuid::Uuid;

#[cfg(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client",
          feature = "v2-app-registration-review"))]
pub(crate) mod v2_app_install_preflight;

#[cfg(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client",
          feature = "v2-app-registration-review"))]
pub(crate) mod v2_app_install_commit;

#[cfg(all(test, target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client",
          feature = "v2-app-registration-review"))]
mod v2_oauth_fixture;

#[cfg(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client",
          feature = "v2-app-registration-review"))]
use arcum_store::ship_authority::v2_application_link::oauth_proof::{
    PinnedV2OAuthAuthority, ProtectedDirectoryConfig,
};

const MAX_REPLY_BYTES: usize = 8192;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    origin: String,
    tenant: String,
    ship: Uuid,
    audience: String,
    scope: String,
    oauth_client: Option<String>,
    credential_file: PathBuf,
    ca_certificate_file: Option<PathBuf>,
    accounts: Vec<Binding>,
}

impl Config {
    #[cfg(all(feature = "lab-ready-transition-review", target_os = "linux"))]
    pub(crate) fn lab_ready_loopback(&self) -> bool {
        is_lab_ready_origin(&self.origin)
    }

    pub(crate) fn has_oauth_client(&self) -> bool {
        self.oauth_client.as_deref().is_some_and(|id| label(id, 128))
    }

    #[cfg(all(target_os = "linux", any(
        all(feature = "horizon-lab", feature = "mini-horizon-v2-client"),
        feature = "lab-ready-transition-review",
    )))]
    pub(crate) fn matches_oauth_client(&self, expected: &str) -> bool {
        self.has_oauth_client() && self.oauth_client.as_deref() == Some(expected)
    }
    #[cfg(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client",
              feature = "v2-app-registration-review"))]
    pub(crate) fn matches_reviewed_lab(
        &self,
        ship: Uuid,
        expected_origin: &str,
        expected_tenant: &str,
        expected_oauth_client: &str,
    ) -> bool {
        self.ship == ship
            && self.origin == expected_origin
            && self.tenant == expected_tenant
            && self.matches_oauth_client(expected_oauth_client)
            && self.ca_certificate_file.is_some()
            && https_url(expected_origin).is_some_and(|url| {
                url.path() == "/" && url.query().is_none() && url.port().is_some()
                    && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))
            })
    }

}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    principal: String,
    account: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    access_token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustAnchor {
    certificate_pem: String,
}

#[derive(Deserialize)]
struct Introspection {
    active: bool,
    client_id: Option<String>,
    invocation: Option<bool>,
    iat: Option<u64>,
    jti: Option<String>,
    credential_kind: Option<String>,
    sender_constrained: Option<bool>,
    principal_class: Option<String>,
    principal_grade: Option<String>,
    tenant: Option<String>,
    principal_id: Option<String>,
    scope: Option<String>,
    exp: Option<u64>,
    aud: Option<Vec<String>>,
}

struct AccountPolicy {
    oauth_client: Option<String>,
    tenant: String,
    audience: String,
    scope: String,
    accounts: HashMap<String, Uuid>,
}

impl AccountPolicy {
    fn account(&self, v: Introspection, pin: [u8; 32], checked_at: u64) -> Option<VerifiedAccount> {
        if !v.active
            || v.credential_kind.as_deref() != Some("access")
            || v.sender_constrained != Some(false)
            || v.principal_class.as_deref() != Some("human")
            || v.principal_grade.as_deref() != Some("live")
            || v.tenant.as_deref() != Some(self.tenant.as_str())
            || !v
                .scope
                .as_deref()?
                .split_ascii_whitespace()
                .any(|s| s == self.scope)
            || !v.aud.as_deref()?.iter().any(|a| a == &self.audience)
        {
            return None;
        }
        let expires = v.exp.filter(|expires| *expires > checked_at)?;
        if let Some(expected) = &self.oauth_client {
            // This is a browser account-to-OAuth-client check. It is not a
            // V2 deployment enrollment or an operation grant.
            if v.client_id.as_ref() != Some(expected)
                || v.invocation != Some(false)
                || !v.iat.is_some_and(|at| at > 0 && at <= checked_at && at < expires)
                || !v.jti.as_deref().is_some_and(|id| label(id, 128))
            {
                return None;
            }
        }
        let account = *self.accounts.get(v.principal_id.as_deref()?)?;
        VerifiedAccount::from_authenticated_account(account, expires)
            .map(|account| account.with_session_pin(pin))
    }
}

pub(crate) struct ArcumAuth {
    client: reqwest::Client,
    endpoint: reqwest::Url,
    authorization: HeaderValue,
    service_pin: [u8; 32],
    #[cfg(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client", feature = "v2-app-registration-review"))]
    v2_directory: Option<PinnedV2OAuthAuthority>,
    policy: AccountPolicy,
    slots: tokio::sync::Semaphore,
    pub(crate) browser_origin: String,
}

fn pin(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn access_token(token: &str) -> bool {
    token.strip_prefix("at_").is_some_and(|value| {
        value.len() == 64
            && value
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

fn label(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && value.bytes().all(|b| b.is_ascii_graphic())
}

fn https_url(raw: &str) -> Option<reqwest::Url> {
    let url = reqwest::Url::parse(raw).ok()?;
    (url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none())
    .then_some(url)
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid native Arcum Auth configuration",
    )
}

fn transport(certificate: Option<reqwest::Certificate>) -> io::Result<reqwest::Client> {
    let mut client = reqwest::Client::builder()
        .https_only(true)
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5));
    if let Some(certificate) = certificate {
        client = client
            .tls_built_in_root_certs(false)
            .add_root_certificate(certificate);
    }
    client.build().map_err(|_| invalid())
}

#[cfg(all(feature = "lab-ready-transition-review", target_os = "linux"))]
fn is_lab_ready_origin(origin: &str) -> bool {
    https_url(origin).is_some_and(|url| url.port().is_some()
        && url.host_str().is_some_and(|host| host.trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback()))
        && url.path() == "/" && url.query().is_none())
}

#[cfg(all(test, feature = "lab-ready-transition-review", target_os = "linux"))]
#[test]
fn ready_endpoint_is_an_explicit_local_tls_origin() {
    assert!(is_lab_ready_origin("https://127.0.0.1:18443"));
    assert!(is_lab_ready_origin("https://[::1]:18443"));
    assert!(!is_lab_ready_origin("https://localhost:18443"));
    assert!(!is_lab_ready_origin("https://example.test:18443"));
    assert!(!is_lab_ready_origin("https://127.0.0.1"));
    assert!(!is_lab_ready_origin("http://127.0.0.1:18443"));
    assert!(!is_lab_ready_origin("https://127.0.0.1:18443/fallback"));
}

impl ArcumAuth {
    pub(crate) fn configured(
        config: Config,
        ship: Uuid,
        browser_origin: String,
    ) -> io::Result<Arc<Self>> {
        Self::configured_with_trust(config, ship, browser_origin, None)
    }

    #[cfg(all(feature = "lab-ready-transition-review", target_os = "linux"))]
    pub(crate) fn configured_lab_ready(
        config: Config, ship: Uuid, exact_ca: Option<[u8;32]>,
    ) -> io::Result<Arc<Self>> {
        Self::configured_with_trust(config, ship, String::new(), Some(exact_ca))
    }

    fn configured_with_trust(
        config: Config, ship: Uuid, browser_origin: String,
        required_ca: Option<Option<[u8;32]>>,
    ) -> io::Result<Arc<Self>> {
        let mut endpoint = https_url(&config.origin)
            .filter(|url| url.path() == "/" && url.query().is_none())
            .ok_or_else(invalid)?;
        endpoint.set_path("/v1/oauth/introspect");
        if ship.is_nil()
            || config.ship != ship
            || !label(&config.tenant, 128)
            || !label(&config.scope, 128)
            || !label(&config.audience, 2048)
            || https_url(&config.audience).is_none()
            || (config.oauth_client.is_some() && !config.has_oauth_client())
            || config.accounts.is_empty()
            || config.accounts.len() > 1024
        {
            return Err(invalid());
        }
        let mut accounts = HashMap::new();
        let mut uuids = HashSet::new();
        for binding in config.accounts {
            if !label(&binding.principal, 128)
                || binding.account.is_nil()
                || !uuids.insert(binding.account)
                || accounts
                    .insert(binding.principal, binding.account)
                    .is_some()
            {
                return Err(invalid());
            }
        }
        let credential: Credential = read_private(&config.credential_file, 1024)?;
        if !access_token(&credential.access_token) {
            return Err(invalid());
        }
        let mut authorization =
            HeaderValue::from_str(&format!("Bearer {}", credential.access_token))
                .map_err(|_| invalid())?;
        authorization.set_sensitive(true);
        let certificate = config
            .ca_certificate_file
            .as_ref()
            .map(|path| {
                let anchor: TrustAnchor = read_private(path, 32768)?;
                let hash = pin(&anchor.certificate_pem);
                let certificate = reqwest::Certificate::from_pem(anchor.certificate_pem.as_bytes())
                    .map_err(|_| invalid())?;
                Ok::<_, io::Error>((certificate, hash))
            })
            .transpose()?;
        if required_ca.is_some_and(|expected| expected != certificate.as_ref().map(|(_, hash)| *hash)) {
            return Err(invalid());
        }
        let certificate = certificate.map(|(certificate, _)| certificate);
        #[cfg(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client", feature = "v2-app-registration-review"))]
        let v2_directory = config.oauth_client.as_ref().map(|oauth_client| {
            PinnedV2OAuthAuthority::from_protected_config(ProtectedDirectoryConfig {
                origin: &config.origin,
                ship,
                tenant: &config.tenant,
                oauth_client,
                accounts: &accounts,
                service_token: &credential.access_token,
                certificate: certificate.clone(),
            }).map_err(|_| invalid())
        }).transpose()?;
        let client = transport(certificate)?;
        Ok(Arc::new(Self {
            client,
            endpoint,
            authorization,
            service_pin: pin(&credential.access_token),
            #[cfg(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client", feature = "v2-app-registration-review"))]
            v2_directory,
            policy: AccountPolicy {
                oauth_client: config.oauth_client,
                tenant: config.tenant,
                audience: config.audience,
                scope: config.scope,
                accounts,
            },
            slots: tokio::sync::Semaphore::new(16),
            browser_origin,
        }))
    }

    pub(crate) async fn authenticate(&self, token: &str) -> Result<VerifiedAccount, StatusCode> {
        if !access_token(token) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let candidate = pin(token);
        if arcum_domain::same_hash(&self.service_pin, &candidate) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let _slot = self
            .slots
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let metadata = self.introspect(token).await?;
        self.policy
            .account(
                metadata,
                candidate,
                now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?,
            )
            .ok_or(StatusCode::UNAUTHORIZED)
    }

    async fn introspect(&self, token: &str) -> Result<Introspection, StatusCode> {
        let unavailable = |_| StatusCode::SERVICE_UNAVAILABLE;
        let mut reply = self
            .client
            .post(self.endpoint.clone())
            .header(header::AUTHORIZATION, self.authorization.clone())
            .json(&serde_json::json!({"token":token}))
            .send()
            .await
            .map_err(unavailable)?;
        if reply.status() != StatusCode::OK
            || reply
                .content_length()
                .is_some_and(|bytes| bytes > MAX_REPLY_BYTES as u64)
        {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let mut body = Vec::new();
        while let Some(chunk) = reply.chunk().await.map_err(unavailable)? {
            if chunk.len() > MAX_REPLY_BYTES - body.len() {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }
}

pub(crate) async fn authenticate(
    State(auth): State<Arc<ArcumAuth>>,
    mut request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let mut credentials = headers.get_all(header::AUTHORIZATION).iter();
    let mut token = credentials
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    if credentials.next().is_some()
        || (headers.contains_key(header::AUTHORIZATION) && token.is_none())
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut browser = false;
    for raw in headers.get_all(header::COOKIE) {
        let Ok(raw) = raw.to_str() else {
            return StatusCode::UNAUTHORIZED.into_response();
        };
        for cookie in raw.split(';') {
            if let Some(("__Host-arcum-v4", value)) = cookie.trim().split_once('=') {
                if token.is_some() {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                token = Some(value);
                browser = true;
            }
        }
    }
    let Some(token) = token else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if browser
        && !matches!(
            *request.method(),
            Method::GET | Method::HEAD | Method::OPTIONS
        )
        && !origin_matches(headers, &auth.browser_origin)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    match auth.authenticate(token).await {
        Ok(account) => {
            request.extensions_mut().insert(account);
            let mut response = next.run(request).await;
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            );
            response
        }
        Err(status) => status.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{middleware, routing::get, Router};
    use serde_json::{json, Value};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio_rustls::rustls::{
        self,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    };
    use tower::ServiceExt;

    const AUDIENCE: &str = "https://bridge.example";
    const SUBJECT: &str = "human_account";

    fn policy(account: Uuid) -> AccountPolicy {
        AccountPolicy {
            oauth_client: None,
            tenant: "tenant-a".into(),
            audience: AUDIENCE.into(),
            scope: "delegate".into(),
            accounts: HashMap::from([(SUBJECT.into(), account)]),
        }
    }

    fn active(expires: u64) -> Value {
        json!({
            "active": true,
            "credential_kind": "access",
            "sender_constrained": false,
            "principal_class": "human",
            "principal_grade": "live",
            "tenant": "tenant-a",
            "principal_id": SUBJECT,
            "scope": "delegate",
            "exp": expires,
            "aud": [AUDIENCE]
        })
    }

    #[test]
    fn account_mapping_fails_closed_on_incomplete_or_wrong_authority() {
        let user = Uuid::new_v4();
        let p = policy(user);
        let verify = |reply| p.account(serde_json::from_value(reply).unwrap(), [1; 32], 100);
        assert_eq!(verify(active(101)).unwrap().user(), user);
        for (field, wrong) in [
            ("active", json!(false)),
            ("credential_kind", json!("refresh")),
            ("sender_constrained", json!(true)),
            ("sender_constrained", Value::Null),
            ("principal_class", json!("agent")),
            ("principal_grade", json!("paused")),
            ("tenant", json!("tenant-b")),
            ("principal_id", json!("unknown")),
            ("scope", json!("delegate.other")),
            ("aud", json!(["https://bridge.example.other"])),
            ("aud", Value::Null),
            ("exp", json!(100)),
        ] {
            let mut reply = active(101);
            reply[field] = wrong;
            assert!(verify(reply).is_none(), "{field}");
        }
    }

    #[test]
    fn native_v2_account_requires_the_exact_registered_oauth_client() {
        let user = Uuid::new_v4();
        let mut p = policy(user);
        p.oauth_client = Some("review-client".into());
        let verify = |reply| p.account(serde_json::from_value(reply).unwrap(), [1; 32], 100);
        assert!(verify(active(101)).is_none());
        let mut valid = active(101);
        valid["client_id"] = json!("review-client");
        valid["invocation"] = json!(false);
        valid["iat"] = json!(99);
        valid["jti"] = json!("issued-token-id");
        assert_eq!(verify(valid.clone()).unwrap().user(), user);
        for (field, denied) in [
            ("client_id", json!("other-client")),
            ("invocation", json!(true)),
            ("iat", json!(101)),
            ("jti", Value::Null),
            ("active", json!(false)),
        ] {
            let mut reply = valid.clone();
            reply[field] = denied;
            assert!(verify(reply).is_none(), "{field}");
        }
    }

    #[tokio::test]
    async fn native_bridge_bearer_checks_live_introspection_over_tls() {
        let service = format!("at_{}", "a".repeat(64));
        let user_token = format!("at_{}", "b".repeat(64));
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let client_cert = reqwest::Certificate::from_der(cert.cert.der()).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let tls = rustls::ServerConfig::builder_with_provider(
            Arc::new(rustls::crypto::ring::default_provider()),
        )
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let auth = Arc::new(ArcumAuth {
            client: transport(Some(client_cert)).unwrap(),
            endpoint: reqwest::Url::parse(&format!("https://localhost:{port}/v1/oauth/introspect"))
                .unwrap(),
            authorization: HeaderValue::from_str(&format!("Bearer {service}")).unwrap(),
            service_pin: pin(&service),
            #[cfg(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client", feature = "v2-app-registration-review"))]
            v2_directory: None,
            policy: policy(Uuid::new_v4()),
            slots: tokio::sync::Semaphore::new(1),
            browser_origin: AUDIENCE.into(),
        });
        let app = Router::new()
            .route(
                "/",
                get(|_: axum::Extension<VerifiedAccount>| async { StatusCode::NO_CONTENT }),
            )
            .layer(middleware::from_fn_with_state(auth, authenticate));
        let send = |token: &str| {
            app.clone().oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
        };
        assert_eq!(
            send(&service).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        let client_token = user_token.clone();
        let authority = tokio::spawn(async move {
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
            for (status, reply) in [
                ("200 OK", active(now().unwrap() + 60)),
                ("200 OK", json!({"active":false})),
                ("503 Service Unavailable", json!({})),
            ] {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(acceptor.accept(socket).await.unwrap());
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert_eq!(line, "POST /v1/oauth/introspect HTTP/1.1\r\n");
                let mut auth = None;
                let mut length = None;
                loop {
                    line.clear();
                    assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    let (name, value) = line.trim_end().split_once(':').unwrap();
                    match name.to_ascii_lowercase().as_str() {
                        "authorization" => auth = Some(value.trim().to_owned()),
                        "content-length" => length = Some(value.trim().parse::<usize>().unwrap()),
                        _ => {}
                    }
                }
                assert_eq!(auth.unwrap(), format!("Bearer {service}"));
                let mut body = vec![0; length.unwrap()];
                stream.read_exact(&mut body).await.unwrap();
                assert_eq!(
                    serde_json::from_slice::<Value>(&body).unwrap(),
                    json!({"token":client_token})
                );
                let body = reply.to_string();
                let wire = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.get_mut().write_all(wire.as_bytes()).await.unwrap();
                stream.get_mut().shutdown().await.unwrap();
            }
        });
        for expected in [
            StatusCode::NO_CONTENT,
            StatusCode::UNAUTHORIZED,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert_eq!(send(&user_token).await.unwrap().status(), expected);
        }
        authority.await.unwrap();
    }
}
