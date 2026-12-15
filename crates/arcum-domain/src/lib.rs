//! Tenant-scoped domain rules for Arcum Terminal.
//! Persistence is not implemented here. Callers pass already-loaded records.

pub mod lifecycle;
pub mod destination_grant;

pub mod inventory_telemetry;

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const ENROLLMENT_TTL_SECS: u64 = 600;
pub const COMPONENT_CONTROL: &str = "arcum-control";
pub const COMPONENT_CONNECTOR: &str = "arcum-connector";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthzError {
    #[error("tenant isolation rejected the record")]
    TenantIsolation,
    #[error("missing permission {0}")]
    Permission(&'static str),
    #[error("enrollment token is spent, expired, or unknown")]
    Enrollment,
    #[error("connector signature rejected")]
    Signature,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Panel {
    Operations,
    Platform,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    TenantOwner,
    TenantViewer,
    PlatformAdmin,
    PlatformAuditor,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub role: Role,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerRecord {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub connector_public_key: [u8; 32],
    pub capabilities: Vec<String>,
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentToken {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub token_hash: [u8; 32],
    pub expires_unix: u64,
    pub capabilities: Vec<String>,
    pub spent: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRecord {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub server_id: Uuid,
    pub kind: String,
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub actor: Uuid,
    pub action: String,
    pub target: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleRecord {
    pub id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub class: ModuleClass,
    pub name: String,
    pub version: String,
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModuleClass {
    Administrative,
    UserLevel,
    UserNative,
}

pub const CAPABILITIES: &[&str] = &[
    "terminal.open",
    "files.read",
    "files.write",
    "deploy.run",
    "scripts.run",
    "services.manage",
    "packages.manage",
    "containers.manage",
    "inventory.read",
];

pub fn known_capability(name: &str) -> bool {
    CAPABILITIES.contains(&name)
}

pub fn random_secret() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut OsRng, &mut bytes);
    bytes
}

pub fn format_token(id: Uuid, secret: &[u8; 32]) -> String {
    format!("{id}.{}", hex::encode(secret))
}

pub fn parse_token(token: &str) -> Option<(Uuid, [u8; 32])> {
    let (id, secret) = token.split_once('.')?;
    if secret.len() != 64 {
        return None;
    }
    let id = Uuid::parse_str(id).ok()?;
    let decoded = hex::decode(secret).ok()?;
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&decoded);
    Some((id, bytes))
}

pub fn same_hash(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub fn token_hash(secret: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(secret);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn issue_enrollment(
    tenant_id: Uuid,
    secret: &[u8],
    now: u64,
    capabilities: Vec<String>,
) -> EnrollmentToken {
    EnrollmentToken {
        id: Uuid::new_v4(),
        tenant_id,
        token_hash: token_hash(secret),
        expires_unix: now.saturating_add(ENROLLMENT_TTL_SECS),
        capabilities,
        spent: false,
    }
}

pub fn accept_enrollment(
    token: &EnrollmentToken,
    secret: &[u8],
    now: u64,
    tenant_id: Uuid,
) -> Result<(), AuthzError> {
    if token.spent
        || token.tenant_id != tenant_id
        || now > token.expires_unix
        || token.token_hash != token_hash(secret)
    {
        return Err(AuthzError::Enrollment);
    }
    Ok(())
}

pub fn generate_connector_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

pub fn verify_connector(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), AuthzError> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| AuthzError::Signature)?;
    let sig = ed25519_dalek::Signature::from_bytes(signature);
    key.verify(message, &sig).map_err(|_| AuthzError::Signature)
}

/// Strict signature verification for native execution outcome evidence.
pub fn verify_execution_outcome(public_key: &[u8; 32], message: &[u8],
    signature: &[u8; 64]) -> Result<(), AuthzError> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| AuthzError::Signature)?;
    key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(signature))
        .map_err(|_| AuthzError::Signature)
}

pub fn sign_connector(key: &SigningKey, message: &[u8]) -> [u8; 64] {
    key.sign(message).to_bytes()
}

/// Operations identities never read another tenant. Platform auditors are read-only.
pub fn authorize(
    actor: &Principal,
    panel: Panel,
    tenant_id: Uuid,
    write: bool,
) -> Result<(), AuthzError> {
    match (panel, actor.role, write) {
        (Panel::Operations, Role::TenantOwner, _) if actor.tenant_id == Some(tenant_id) => Ok(()),
        (Panel::Operations, Role::TenantViewer, false) if actor.tenant_id == Some(tenant_id) => {
            Ok(())
        }
        (Panel::Platform, Role::PlatformAdmin, _) => Ok(()),
        (Panel::Platform, Role::PlatformAuditor, false) => Ok(()),
        (Panel::Operations, _, _) if actor.tenant_id != Some(tenant_id) => {
            Err(AuthzError::TenantIsolation)
        }
        (Panel::Operations, Role::TenantViewer, true) => {
            Err(AuthzError::Permission("tenant.write"))
        }
        (Panel::Platform, Role::PlatformAuditor, true) => {
            Err(AuthzError::Permission("platform.write"))
        }
        _ => Err(AuthzError::Permission("panel.boundary")),
    }
}

pub fn same_tenant_server(actor_tenant: Uuid, server: &ServerRecord) -> Result<(), AuthzError> {
    if server.tenant_id != actor_tenant || server.revoked {
        return Err(AuthzError::TenantIsolation);
    }
    Ok(())
}

pub fn capability_allows(granted: &[String], required: &str) -> Result<(), AuthzError> {
    if granted.iter().any(|c| c == required) {
        Ok(())
    } else {
        Err(AuthzError::Permission("capability"))
    }
}

/// The enrollment is the ceiling. A request may narrow it and may not add tools.
pub fn reconcile_capabilities(
    enrolled: &[String],
    requested: &[String],
) -> Result<Vec<String>, AuthzError> {
    let allowed =
        |name: &String| enrolled.iter().any(|item| item == name) && known_capability(name);
    if requested.is_empty() {
        if enrolled.iter().all(allowed) {
            return Ok(enrolled.to_vec());
        }
        return Err(AuthzError::Permission("capability"));
    }
    if requested.iter().all(allowed) {
        Ok(requested.to_vec())
    } else {
        Err(AuthzError::Permission("capability"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(tenant: Uuid) -> Principal {
        Principal {
            id: Uuid::new_v4(),
            tenant_id: Some(tenant),
            role: Role::TenantOwner,
        }
    }

    #[test]
    fn enrollment_is_single_use_and_tenant_bound() {
        let tenant = Uuid::new_v4();
        let secret = b"one-time-secret";
        let mut token = issue_enrollment(tenant, secret, 1_000, vec!["terminal.open".into()]);
        assert!(accept_enrollment(&token, secret, 1_100, tenant).is_ok());
        assert!(accept_enrollment(&token, b"other", 1_100, tenant).is_err());
        assert!(
            accept_enrollment(&token, secret, 1_000 + ENROLLMENT_TTL_SECS + 1, tenant).is_err()
        );
        token.spent = true;
        assert_eq!(
            accept_enrollment(&token, secret, 1_100, tenant),
            Err(AuthzError::Enrollment)
        );
        assert!(accept_enrollment(
            &issue_enrollment(tenant, secret, 1_000, vec![]),
            secret,
            1_100,
            Uuid::new_v4()
        )
        .is_err());
    }

    #[test]
    fn panels_do_not_share_sessions() {
        let tenant = Uuid::new_v4();
        let other = Uuid::new_v4();
        let owner = owner(tenant);
        assert!(authorize(&owner, Panel::Operations, tenant, true).is_ok());
        assert_eq!(
            authorize(&owner, Panel::Operations, other, false),
            Err(AuthzError::TenantIsolation)
        );
        assert_eq!(
            authorize(&owner, Panel::Platform, tenant, false),
            Err(AuthzError::Permission("panel.boundary"))
        );
        let viewer = Principal {
            role: Role::TenantViewer,
            ..owner.clone()
        };
        assert!(authorize(&viewer, Panel::Operations, tenant, false).is_ok());
        assert_eq!(
            authorize(&viewer, Panel::Operations, tenant, true),
            Err(AuthzError::Permission("tenant.write"))
        );
        let auditor = Principal {
            id: Uuid::new_v4(),
            tenant_id: None,
            role: Role::PlatformAuditor,
        };
        assert!(authorize(&auditor, Panel::Platform, tenant, false).is_ok());
        assert_eq!(
            authorize(&auditor, Panel::Platform, tenant, true),
            Err(AuthzError::Permission("platform.write"))
        );
    }

    #[test]
    fn connector_signature_and_capability() {
        let key = generate_connector_key();
        let message = b"enroll-body";
        let sig = sign_connector(&key, message);
        let public = key.verifying_key().to_bytes();
        assert!(verify_connector(&public, message, &sig).is_ok());
        assert!(verify_connector(&public, b"tampered", &sig).is_err());
        let granted = vec!["files.read".into(), "terminal.open".into()];
        assert!(capability_allows(&granted, "terminal.open").is_ok());
        assert!(capability_allows(&granted, "deploy.run").is_err());
        assert_eq!(
            reconcile_capabilities(&granted, &["deploy.run".into()]).unwrap_err(),
            AuthzError::Permission("capability")
        );
        assert_eq!(
            reconcile_capabilities(&granted, &["files.read".into()]).unwrap(),
            vec!["files.read".to_string()]
        );
        assert!(known_capability("terminal.open"));
        assert!(!known_capability("shell"));
        let secret = random_secret();
        let tenant = Uuid::new_v4();
        let token = format_token(tenant, &secret);
        let (parsed, raw) = parse_token(&token).unwrap();
        assert_eq!(parsed, tenant);
        assert!(same_hash(&raw, &secret));
        assert!(parse_token("nope").is_none());
        let server = ServerRecord {
            id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            name: "a".into(),
            connector_public_key: public,
            capabilities: granted,
            revoked: false,
        };
        assert!(same_tenant_server(server.tenant_id, &server).is_ok());
        assert!(same_tenant_server(Uuid::new_v4(), &server).is_err());
    }
}

pub mod ship;
pub mod inventory;

pub mod safety;
pub mod economy;
pub mod metering;
pub mod execution_authority;

pub mod organization;

pub mod common_authority;

pub mod enrollment;

pub mod marketplace;

pub mod finance;

pub mod typed_read;

pub mod read_wire;

pub mod administration;

pub mod server;

pub mod terminal_wire;
