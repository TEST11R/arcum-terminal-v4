//! Authenticated, short-lived Arcum Auth evidence for V2 app association.
//! This is neither a signed release nor a Ship role/resource grant.

use super::V2ApplicationPin;
use arcum_domain::{same_hash, token_hash};
use reqwest::{header, header::HeaderValue, StatusCode};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const MAX_CLIENT_LIST_BYTES: usize = 65_536;
const MAX_CLIENTS: usize = 1024;
const MAX_PROOF_SECONDS: u64 = 10;

/// Only a successful live lookup on the protected Arcum Auth origin creates
/// this type. Do not deserialize, make public constructors, or persist it.
pub struct VerifiedV2OAuthAssociation {
    ship: Uuid,
    account: Uuid,
    tenant: String,
    client: String,
    observed_at: u64,
    expires_at: u64,
}

impl VerifiedV2OAuthAssociation {
    /// Resolve only the protected mapped account for this exact, still
    /// current directory proof. The Ship registry must revalidate its role.
    pub fn approved_account_for(
        &self,
        ship: Uuid,
        expected: &V2ApplicationPin,
        checked_at: u64,
    ) -> Option<Uuid> {
        self.authorizes(ship, self.account, expected, checked_at).then_some(self.account)
    }

    /// A writer must additionally check the same current Ship Master and the
    /// separately verified signed V2 release before committing an association.
    pub fn authorizes(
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

/// Operator-protected issuer settings, not browser/App input. The verifier
/// constructs its own pinned HTTPS transport; callers cannot substitute an
/// arbitrary HTTP client, introspection transcript, or issuer callback.
pub struct PinnedV2OAuthAuthority {
    client: reqwest::Client,
    endpoint: reqwest::Url,
    authorization: HeaderValue,
    service_pin: [u8; 32],
    ship: Uuid,
    tenant: String,
    oauth_client: String,
    accounts: HashMap<String, Uuid>,
    slots: tokio::sync::Semaphore,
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

pub(super) fn now() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

fn label(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && value.bytes().all(|b| b.is_ascii_graphic())
}

fn access_token(token: &str) -> bool {
    token.strip_prefix("at_").is_some_and(|value| {
        value.len() == 64
            && value
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

pub struct ProtectedDirectoryConfig<'a> {
    pub origin: &'a str,
    pub ship: Uuid,
    pub tenant: &'a str,
    pub oauth_client: &'a str,
    pub accounts: &'a HashMap<String, Uuid>,
    pub service_token: &'a str,
    pub certificate: Option<reqwest::Certificate>,
}

impl PinnedV2OAuthAuthority {
    /// Call only with independently protected deployment configuration.
    /// The reviewed Terminal composition supplies the same other inputs/CA as
    /// its existing Arcum Auth account authentication.
    pub fn from_protected_config(config: ProtectedDirectoryConfig<'_>) -> Result<Self, StatusCode> {
        let denied = StatusCode::FORBIDDEN;
        let mut endpoint = reqwest::Url::parse(config.origin).map_err(|_| denied)?;
        if endpoint.scheme() != "https"
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.path() != "/"
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || config.ship.is_nil()
            || !label(config.tenant, 128)
            || !label(config.oauth_client, 128)
            || !access_token(config.service_token)
            || config.accounts.is_empty()
            || config.accounts.len() > 1024
        {
            return Err(denied);
        }
        let mut ids = HashSet::new();
        if config
            .accounts
            .iter()
            .any(|(name, account)| !label(name, 128) || account.is_nil() || !ids.insert(*account))
        {
            return Err(denied);
        }
        endpoint.set_path("/v1/oauth/introspect");
        let mut transport = reqwest::Client::builder()
            .https_only(true)
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5));
        if let Some(certificate) = config.certificate {
            transport = transport
                .tls_built_in_root_certs(false)
                .add_root_certificate(certificate);
        }
        let client = transport
            .build()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let mut authorization = HeaderValue::from_str(&format!("Bearer {}", config.service_token))
            .map_err(|_| denied)?;
        authorization.set_sensitive(true);
        Ok(Self {
            client,
            endpoint,
            authorization,
            service_pin: token_hash(config.service_token.as_bytes()),
            ship: config.ship,
            tenant: config.tenant.into(),
            oauth_client: config.oauth_client.into(),
            accounts: config.accounts.clone(),
            slots: tokio::sync::Semaphore::new(16),
        })
    }

    async fn introspect(&self, token: &str) -> Result<Introspection, StatusCode> {
        const MAX_INTROSPECTION_BYTES: usize = 8192;
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        let mut response = self
            .client
            .post(self.endpoint.clone())
            .header(header::AUTHORIZATION, self.authorization.clone())
            .json(&serde_json::json!({"token":token}))
            .send()
            .await
            .map_err(|_| unavailable)?;
        if response.status() != StatusCode::OK
            || response
                .content_length()
                .is_some_and(|n| n > MAX_INTROSPECTION_BYTES as u64)
        {
            return Err(unavailable);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| unavailable)? {
            if chunk.len() > MAX_INTROSPECTION_BYTES - bytes.len() {
                return Err(unavailable);
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| unavailable)
    }

    fn association_admin(
        &self,
        reply: Introspection,
        checked_at: u64,
    ) -> Result<CurrentAdmin, StatusCode> {
        let denied = StatusCode::FORBIDDEN;
        if !reply.active
            || reply.tenant.as_deref() != Some(self.tenant.as_str())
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
            .accounts
            .get(reply.principal_id.as_deref().ok_or(denied)?)
            .ok_or(denied)?;
        Ok(CurrentAdmin {
            account,
            token_id,
            expires_at,
        })
    }

    pub async fn verify_v2_oauth_association(
        &self,
        admin_token: &str,
        expected: &V2ApplicationPin,
    ) -> Result<VerifiedV2OAuthAssociation, StatusCode> {
        let denied = StatusCode::FORBIDDEN;
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        if !access_token(admin_token)
            || same_hash(&self.service_pin, &token_hash(admin_token.as_bytes()))
            || self.ship.is_nil()
            || self.tenant != expected.tenant
            || self.oauth_client != expected.oauth_client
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
