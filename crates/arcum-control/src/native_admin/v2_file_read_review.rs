//! Local READY-aware validation and explicit grant-only commit. No operating policy writes.
use crate::{
    arcum_auth_identity::{
        v2_app_install_commit::read_local_admin_stdin, ArcumAuth, Config as AuthConfig,
    },
    native_runtime::read_private,
};
use arcum_domain::typed_read::ReadTool;
use arcum_store::{
    mapper::{Protection, Purpose, RackRoute, Visibility},
    route_registry::RouteRegistry,
    ship_authority::{
        bootstrap::ReadyLabFileReadScope,
        runtime_registry::ShipRuntimeRegistry,
        v2_application_link::{
            file_read_review::{FileReadGrantDraft, TrustedFileReadContract},
            V2ApplicationPin, V2ResourceGrantPin,
        },
    },
};
use serde::Deserialize;
use std::{
    ffi::OsString,
    io,
    num::NonZeroU64,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectedReviewConfig {
    lab_root: PathBuf,
    auth_config: PathBuf,
    expected_auth_origin: String,
    route: RackRoute,
    connection: PathBuf,
    bootstrap_reason: Uuid,
    ready_request: Uuid,
    ready_reason: Uuid,
    expected_ready_fence: NonZeroU64,
    installed_application: V2ApplicationPin,
    app_link_revision: NonZeroU64,
    candidate_grant: V2ResourceGrantPin,
    resource_revision: NonZeroU64,
    generation_id: Uuid,
    generation_revision: NonZeroU64,
    device_public_key: [u8; 32],
    expires_at: u64,
    file_read: FileReadRoute,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileReadRoute {
    capability: String,
    operation: String,
    resource_scope: String,
    tool: ReadTool,
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "local READY FileRead review refused",
    )
}

fn now() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| denied())
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Review,
    GrantCommit,
}

fn arguments(mut args: impl Iterator<Item = OsString>) -> io::Result<(PathBuf, Action)> {
    let usage = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: arcum-admin review-v2-lab-file-read CONFIG [--commit]",
        )
    };
    let path = PathBuf::from(args.next().ok_or_else(usage)?);
    if !path.is_absolute() {
        return Err(usage());
    }
    match (args.next(), args.next()) {
        (None, None) => Ok((path, Action::Review)),
        (Some(flag), None) if flag == "--commit" => Ok((path, Action::GrantCommit)),
        _ => Err(usage()),
    }
}

/// Root is explicitly refused. Only the dedicated, protected, same-UID lab
/// rack, private non-terminal Auth stdin and reviewed loopback TLS are used.
pub async fn run(args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let (path, action) = arguments(args)?;
    let uid = rustix::process::geteuid().as_raw();
    if uid == 0 {
        return Err(denied());
    }
    let cfg: ProtectedReviewConfig = read_private(&path, 65_536).map_err(|_| denied())?;
    let scope = cfg.route.scope;
    if scope.tenant.is_nil()
        || scope.purpose != Purpose::TenantAuthority
        || cfg.route.visibility != Visibility::Private
        || cfg.route.protection != Protection::Protected
    {
        return Err(denied());
    }
    let auth_cfg: AuthConfig = read_private(&cfg.auth_config, 65_536).map_err(|_| denied())?;
    if !auth_cfg.matches_reviewed_lab(
        scope.tenant,
        &cfg.expected_auth_origin,
        &cfg.installed_application.tenant,
        &cfg.installed_application.oauth_client,
    ) {
        return Err(denied());
    }
    let auth = ArcumAuth::configured(auth_cfg, scope.tenant, cfg.expected_auth_origin)
        .map_err(|_| denied())?;
    let routes = RouteRegistry::validate(vec![cfg.route]).map_err(|_| denied())?;
    let association = {
        let token = read_local_admin_stdin().map_err(|_| denied())?;
        auth.verify_local_lab_admin(&token, &cfg.installed_application)
            .await
            .map_err(|_| denied())?
    };
    let actor = association
        .approved_account_for(scope.tenant, &cfg.installed_application, now()?)
        .ok_or_else(denied)?;
    let ready = ShipRuntimeRegistry::open_reviewed_ready_lab_for_file_read(
        ReadyLabFileReadScope {
            routes: &routes,
            scope,
            connection: &cfg.connection,
            lab_root: &cfg.lab_root,
            uid,
            bootstrap_reason: cfg.bootstrap_reason,
            ready_request: cfg.ready_request,
            ready_reason: cfg.ready_reason,
            fence: cfg.expected_ready_fence,
        },
        actor,
    )
    .map_err(|_| denied())?;
    let contract = TrustedFileReadContract {
        capability: &cfg.file_read.capability,
        operation: &cfg.file_read.operation,
        resource_scope: &cfg.file_read.resource_scope,
        tool: &cfg.file_read.tool,
    };
    let draft = FileReadGrantDraft {
        expected_fence: cfg.expected_ready_fence.get(),
        application: cfg.installed_application,
        app_link_revision: cfg.app_link_revision,
        resource: cfg.candidate_grant,
        resource_revision: cfg.resource_revision,
        generation_id: cfg.generation_id,
        generation_revision: cfg.generation_revision,
        device_key: cfg.device_public_key,
        expires_at: cfg.expires_at,
    };
    let reviewed = ready
        .review_file_read_grant(&contract, &draft)
        .map_err(|_| denied())?;
    let ended = now()?;
    if reviewed.check_review_age(ended).is_err()
        || !association.authorizes(scope.tenant, actor, &draft.application, ended)
    {
        return Err(denied());
    }
    if action == Action::Review {
        println!("READY lab FileRead grant prerequisites verified; no records written.");
        return Ok(());
    }
    let revision = reviewed.commit_file_read_grant(&association).map_err(|_| {
        io::Error::other("READY lab FileRead grant commit refused or uncertain; reconcile the exact grant ID before considering another attempt")
    })?;
    println!(
        "READY lab FileRead grant {} committed at revision {revision}.",
        draft.resource.grant
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_commit_is_explicit_and_mode_or_credential_flags_are_rejected() {
        let args = |s: &[&str]| arguments(s.iter().map(OsString::from));
        assert_eq!(
            args(&["/private/lab-review.json"]).unwrap().1,
            Action::Review
        );
        assert_eq!(
            args(&["/private/lab-review.json", "--commit"]).unwrap().1,
            Action::GrantCommit
        );
        assert!(args(&[]).is_err());
        assert!(args(&["relative.json", "--commit"]).is_err());
        assert!(args(&["/private/lab-review.json", "--commit", "--commit"]).is_err());
        assert!(args(&["/private/lab-review.json", "--mode", "READY"]).is_err());
        assert!(args(&["/private/lab-review.json", "ambient-token"]).is_err());
    }
}
