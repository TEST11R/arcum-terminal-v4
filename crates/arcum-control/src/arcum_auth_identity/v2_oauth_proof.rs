//! Authenticated, short-lived Arcum Auth evidence for V2 app association.
//! This is neither a signed release nor a Ship role/resource grant.

use super::{access_token, label, now, pin, ArcumAuth, Introspection};
use arcum_store::ship_authority::v2_application_link::V2ApplicationPin;
use axum::http::{header, HeaderValue, StatusCode};
use serde::Deserialize;
use std::collections::HashSet;
use uuid::Uuid;

const MAX_CLIENT_LIST_BYTES: usize = 65_536;
const MAX_CLIENTS: usize = 1024;
const MAX_PROOF_SECONDS: u64 = 10;

/// Only a successful live lookup on the protected Arcum Auth origin creates
/// this type. Do not deserialize, make public constructors, or persist it.
pub(crate) struct VerifiedV2OAuthAssociation {
    ship: Uuid,
    account: Uuid,
    tenant: String,
    client: String,
    observed_at: u64,
    expires_at: u64,
}

impl VerifiedV2OAuthAssociation {
    /// A writer must additionally check the same current Ship Master and the
    /// separately verified signed V2 release before committing an association.
    pub(crate) fn authorizes(
        &self,
        ship: Uuid,
        account: Uuid,
        expected: &V2ApplicationPin,
        checked_at: u64,
    ) -> bool {
        ship == self.ship
            && account == self.account
            && expected.tenant == self.tenant
            && expected.oauth_client == self.client
            && self.observed_at <= checked_at
            && checked_at < self.expires_at
    }
}

#[derive(Deserialize)]
struct Clients {
    clients: Vec<Client>,
}

#[derive(Deserialize)]
struct Client {
    client_id: String,
}

impl Clients {
    fn contains_once(&self, expected: &str) -> bool {
        if self.clients.len() > MAX_CLIENTS {
            return false;
        }
        let mut present = false;
        let mut seen = HashSet::new();
        for client in &self.clients {
            if !label(&client.client_id, 128) || !seen.insert(client.client_id.as_str()) {
                return false;
            }
            present |= client.client_id == expected;
        }
        present
    }
}

struct CurrentAdmin {
    account: Uuid,
    token_id: String,
    expires_at: u64,
}

impl ArcumAuth {
    fn association_admin(
        &self,
        reply: Introspection,
        checked_at: u64,
    ) -> Result<CurrentAdmin, StatusCode> {
        let denied = StatusCode::FORBIDDEN;
        if !reply.active
            || reply.tenant.as_deref() != Some(self.policy.tenant.as_str())
            || reply.principal_class.as_deref() != Some("human")
            || reply.principal_grade.as_deref() != Some("live")
            || reply.credential_kind.as_deref() != Some("access")
            || reply.sender_constrained != Some(false)
            || reply.invocation != Some(false)
            // Use a first-party Arcum Auth admin login credential, not a
            // Terminal/browser OAuth token presented to a different audience.
            || reply.client_id.is_some()
            || reply.aud.is_some()
            || !reply.scope.as_deref().is_some_and(|scope| {
                scope.split_ascii_whitespace().any(|scope| scope == "admin")
            })
        {
            return Err(denied);
        }
        let expires_at = reply.exp.filter(|at| *at > checked_at).ok_or(denied)?;
        if !reply
            .iat
            .is_some_and(|at| (1..=checked_at).contains(&at) && at < expires_at)
        {
            return Err(denied);
        }
        let token_id = reply.jti.filter(|id| label(id, 128)).ok_or(denied)?;
        let account = *self
            .policy
            .accounts
            .get(reply.principal_id.as_deref().ok_or(denied)?)
            .ok_or(denied)?;
        Ok(CurrentAdmin {
            account,
            token_id,
            expires_at,
        })
    }

    pub(crate) async fn verify_v2_oauth_association(
        &self,
        admin_token: &str,
        expected: &V2ApplicationPin,
    ) -> Result<VerifiedV2OAuthAssociation, StatusCode> {
        let denied = StatusCode::FORBIDDEN;
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        if !access_token(admin_token)
            || arcum_domain::same_hash(&self.service_pin, &pin(admin_token))
            || self.ship.is_nil()
            || self.policy.tenant != expected.tenant
            || self.policy.oauth_client.as_deref() != Some(expected.oauth_client.as_str())
        {
            return Err(denied);
        }
        let _slot = self.slots.try_acquire().map_err(|_| unavailable)?;
        let before = self.association_admin(
            self.introspect(admin_token).await?,
            now().ok_or(unavailable)?,
        )?;

        let mut endpoint = self.endpoint.clone();
        endpoint.set_path("/v1/oauth/clients");
        let mut authorization =
            HeaderValue::from_str(&format!("Bearer {admin_token}")).map_err(|_| denied)?;
        authorization.set_sensitive(true);
        let mut response = self
            .client
            .get(endpoint)
            .header(header::AUTHORIZATION, authorization)
            .header(header::CACHE_CONTROL, "no-cache, no-store")
            .send()
            .await
            .map_err(|_| unavailable)?;
        match response.status() {
            StatusCode::OK => (),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => return Err(denied),
            _ => return Err(unavailable),
        }
        if response
            .content_length()
            .is_some_and(|bytes| bytes > MAX_CLIENT_LIST_BYTES as u64)
        {
            return Err(unavailable);
        }
        let mut data = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| unavailable)? {
            if chunk.len() > MAX_CLIENT_LIST_BYTES - data.len() {
                return Err(unavailable);
            }
            data.extend_from_slice(&chunk);
        }
        let clients: Clients = serde_json::from_slice(&data).map_err(|_| unavailable)?;
        if !clients.contains_once(&expected.oauth_client) {
            return Err(denied);
        }

        // Require the same live tenant admin after the directory lookup;
        // the bearer itself never enters the evidence or a Ship SSDB record.
        let observed_at = now().ok_or(unavailable)?;
        let current = self.introspect(admin_token).await?;
        let checked_at = now().ok_or(unavailable)?;
        let after = self.association_admin(current, checked_at)?;
        let expires_at = after
            .expires_at
            .min(observed_at.saturating_add(MAX_PROOF_SECONDS));
        if before.account != after.account
            || before.token_id != after.token_id
            || before.expires_at != after.expires_at
            || checked_at < observed_at
            || checked_at >= expires_at
        {
            return Err(denied);
        }
        Ok(VerifiedV2OAuthAssociation {
            ship: self.ship,
            account: after.account,
            tenant: expected.tenant.clone(),
            client: expected.oauth_client.clone(),
            observed_at,
            expires_at,
        })
    }
}

#[cfg(test)]
pub(super) use tests::joined_review_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arcum_auth_identity::{transport, AccountPolicy};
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

    const TENANT: &str = "tenant";
    const CLIENT: &str = "cli_terminal";
    const SUBJECT: &str = "admin";
    const AUDIENCE: &str = "https://bridge.example";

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

    #[test]
    fn oauth_directory_requires_one_unambiguous_exact_client() {
        for (value, accepted) in [
            (
                json!({"clients":[{"client_id":CLIENT,"name":"Terminal"}]}),
                true,
            ),
            (json!({"clients":[{"client_id":"cli_terminal_old"}]}), false),
            (
                json!({"clients":[{"client_id":CLIENT},{"client_id":CLIENT}]}),
                false,
            ),
            (
                json!({"clients":[{"client_id":CLIENT},{"client_id":" " }]}),
                false,
            ),
        ] {
            let clients: Clients = serde_json::from_value(value).unwrap();
            assert_eq!(clients.contains_once(CLIENT), accepted);
        }
    }

    /// Product HTTP client over isolated loopback TLS. The test authority is
    /// inert: no live app or grant is written or issued by this transcript.
    async fn isolated(
        responses: Vec<(&'static str, &'static str, Value)>,
    ) -> (ArcumAuth, Uuid, String, tokio::task::JoinHandle<()>) {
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
        let endpoint = reqwest::Url::parse(&format!(
            "https://localhost:{}/v1/oauth/introspect",
            socket.local_addr().unwrap().port()
        ))
        .unwrap();
        let service = format!("at_{}", "a".repeat(64));
        let bearer = format!("at_{}", "b".repeat(64));
        let admin = Uuid::new_v4();
        let auth = ArcumAuth {
            client: transport(Some(root)).unwrap(),
            endpoint,
            authorization: HeaderValue::from_str(&format!("Bearer {service}")).unwrap(),
            service_pin: pin(&service),
            ship: Uuid::new_v4(),
            policy: AccountPolicy {
                oauth_client: Some(CLIENT.into()),
                tenant: TENANT.into(),
                audience: AUDIENCE.into(),
                scope: "delegate".into(),
                accounts: HashMap::from([(SUBJECT.into(), admin)]),
            },
            slots: tokio::sync::Semaphore::new(1),
            browser_origin: AUDIENCE.into(),
        };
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
        (auth, admin, bearer, test)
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
        let (auth, admin, token, serving) = isolated(vec![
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
        let observed_at = proof.observed_at;
        (proof, expected, auth.ship, admin, observed_at)
    }

    #[tokio::test]
    async fn live_oauth_lookup_requires_current_admin_and_binds_exact_ship_client() {
        let claim = admin_claim();
        let (auth, admin, token, serving) = isolated(vec![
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
        assert!(proof.authorizes(auth.ship, admin, &pin, proof.observed_at));
        assert!(!proof.authorizes(Uuid::new_v4(), admin, &pin, proof.observed_at));
        assert!(!proof.authorizes(auth.ship, Uuid::new_v4(), &pin, proof.observed_at));
        let mut other = pin.clone();
        other.oauth_client = "cli_other".into();
        assert!(!proof.authorizes(auth.ship, admin, &other, proof.observed_at));
        assert!(!proof.authorizes(auth.ship, admin, &pin, proof.expires_at));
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
            let (auth, _, token, serving) = isolated(responses).await;
            assert!(matches!(
                auth.verify_v2_oauth_association(&token, &expected()).await,
                Err(StatusCode::FORBIDDEN)
            ));
            serving.await.unwrap();
        }
    }
}
