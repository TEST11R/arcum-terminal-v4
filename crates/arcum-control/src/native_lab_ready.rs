//! Explicit review-only local entry point; never called by normal startup,
//! an installer or a daemon. No secrets on argv and no bootstrap/fallback.
use arcum_store::{
    mapper::{RackIdentity, RackRoute},
    route_registry::RouteRegistry,
    ship_authority::{
        operating_policy::ready::{InitialReadyLab, SignedApproval},
        runtime_registry::ShipRuntimeRegistry,
    },
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    lab_root: PathBuf,
    route: RackRoute,
    connection: PathBuf,
    auth_config: PathBuf,
    oauth_client: String,
    administrator_credential: PathBuf,
    policy_approval: PathBuf,
}

/// Installed independently of the authenticated Ship Master. The invoking
/// non-root account cannot select a key or overwrite this trust registry.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyAuthorityPin {
    ship: Uuid,
    rack: RackIdentity,
    oauth_client_pin: [u8; 32],
    auth_profile_sha256: [u8; 32],
    auth_ca_pem_sha256: [u8; 32],
    approval_public_key: [u8; 32],
}

const POLICY_AUTHORITIES: &str = "/etc/arcum/terminal-v4/lab-policy-authorities";

fn trusted_policy_authority(ship: Uuid) -> io::Result<PolicyAuthorityPin> {
    if ship.is_nil() {
        return Err(denied());
    }
    let path = Path::new(POLICY_AUTHORITIES).join(format!("{ship}.json"));
    if path.canonicalize()? != path {
        return Err(denied());
    }
    for ancestor in path.parent().ok_or_else(denied)?.ancestors() {
        let m = ancestor.symlink_metadata()?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(denied());
        }
    }
    let before = path.symlink_metadata()?;
    let file = fs::File::open(&path)?;
    let current = file.metadata()?;
    if !before.is_file()
        || !current.is_file()
        || current.uid() != 0
        || current.nlink() != 1
        || current.mode() & 0o022 != 0
        || current.len() > 16_384
        || before.ino() != current.ino()
        || before.dev() != current.dev()
    {
        return Err(denied());
    }
    let mut bytes = Vec::new();
    file.take(16_385).read_to_end(&mut bytes)?;
    if bytes.len() > 16_384 {
        return Err(denied());
    }
    let pin: PolicyAuthorityPin = serde_json::from_slice(&bytes).map_err(|_| denied())?;
    if pin.ship != ship
        || pin.approval_public_key == [0; 32]
        || pin.auth_profile_sha256 == [0; 32]
        || pin.auth_ca_pem_sha256 == [0; 32]
        || pin.oauth_client_pin == [0; 32]
    {
        return Err(denied());
    }
    Ok(pin)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberCredential {
    access_token: String,
}

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

fn private_lab_root(path: &Path) -> io::Result<()> {
    let uid = rustix::process::geteuid().as_raw();
    if uid == 0 || !path.is_absolute() || path.canonicalize()? != path {
        return Err(denied());
    }
    for ancestor in path.ancestors() {
        let meta = ancestor.symlink_metadata()?;
        if !meta.is_dir() || meta.mode() & 0o022 != 0 || (meta.uid() != 0 && meta.uid() != uid) {
            return Err(denied());
        }
    }
    let m = path.symlink_metadata()?;
    if m.uid() != uid || m.mode() & 0o077 != 0 {
        return Err(denied());
    }
    Ok(())
}

/// The second argv is a confirmation of the separately signed request ID,
/// never a secret, grant flag, or independent approval itself.
pub fn confirmed(path: &Path, request: &str) -> io::Result<()> {
    let id = Uuid::parse_str(request).map_err(|_| denied())?;
    if id.is_nil() || id.to_string() != request {
        return Err(denied());
    }
    let cfg: Config = crate::native_runtime::read_private(path, 65_536)?;
    private_lab_root(&cfg.lab_root)?;
    if !path.starts_with(&cfg.lab_root) || !cfg.connection.starts_with(&cfg.lab_root) {
        return Err(denied());
    }
    let scope = cfg.route.scope;
    let pin = trusted_policy_authority(scope.tenant)?;
    if pin.rack != cfg.route.identity {
        return Err(denied());
    }
    let signed: SignedApproval = crate::native_runtime::read_private(&cfg.policy_approval, 65_536)?;
    let now = crate::native_runtime::now().ok_or_else(denied)?;
    signed
        .authenticate(&pin.approval_public_key, now)
        .map_err(|_| denied())?;
    if signed.approval.request != id
        || signed.approval.ship != scope.tenant
        || signed.approval.rack != cfg.route.identity
    {
        return Err(denied());
    }
    let mut profile = Vec::new();
    crate::native_runtime::open_private(&cfg.auth_config, 65_536)?
        .take(65_537)
        .read_to_end(&mut profile)?;
    let profile_hash: [u8; 32] = Sha256::digest(&profile).into();
    if profile.len() > 65_536 || profile_hash != pin.auth_profile_sha256 {
        return Err(denied());
    }
    let identity: crate::arcum_auth_identity::Config =
        serde_json::from_slice(&profile).map_err(|_| denied())?;
    if !identity.matches_oauth_client(&cfg.oauth_client) || !identity.lab_ready_loopback() {
        return Err(denied());
    }
    let client_pin: [u8; 32] = Sha256::digest(cfg.oauth_client.as_bytes()).into();
    if signed.approval.oauth_client_pin != client_pin || pin.oauth_client_pin != client_pin {
        return Err(denied());
    }
    let member: MemberCredential =
        crate::native_runtime::read_private(&cfg.administrator_credential, 65_536)?;
    let auth = crate::arcum_auth_identity::ArcumAuth::configured_lab_ready(
        identity,
        scope.tenant,
        Some(pin.auth_ca_pem_sha256),
    )?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()?;
    let account = rt
        .block_on(auth.authenticate(&member.access_token))
        .map_err(|_| denied())?;
    drop(member);
    crate::native_runtime::open_private(&cfg.connection, 65_536)?;
    let lab =
        InitialReadyLab::open(&cfg.lab_root, cfg.route, &cfg.connection).map_err(|_| denied())?;
    let routes = RouteRegistry::validate(vec![cfg.route]).map_err(|_| denied())?;
    let registry =
        ShipRuntimeRegistry::open(&routes, scope, &cfg.connection).map_err(|_| denied())?;
    let master = registry
        .select_member(account.user())
        .map_err(|_| denied())?;
    let receipt = lab
        .confirm(
            &master,
            &signed,
            &pin.approval_public_key,
            client_pin,
            account.expires(),
            id,
        )
        .map_err(|_| denied())?;
    println!(
        "{}",
        serde_json::json!({
            "ship":receipt.scope.tenant,"policy_revision":receipt.scope.policy_revision,
            "mode":"READY","request":receipt.request,"reason":receipt.reason,
            "actor":receipt.actor,"changed_at":receipt.changed_at,
        })
    );
    Ok(())
}
