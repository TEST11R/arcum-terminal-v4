//! Local, non-root, opt-in installation of one app association in a LOCKED
//! disposable Ship. Read-only by default. No listener, device, or grant work.

use crate::{
    arcum_auth_identity::{
        v2_app_install_commit::read_local_admin_stdin,
        v2_app_install_preflight::InitialV2AppInstallReview, ArcumAuth, Config as AuthConfig,
    },
    native_runtime::{now, open_private, read_private, valid_origin},
};
use arcum_store::{
    mapper::{Purpose, RackRoute},
    route_registry::RouteRegistry,
    ship_authority::{
        runtime_registry::ShipRuntimeRegistry, v2_application_link::V2ApplicationPin,
    },
    v2_release_evidence::{verify_v2_release, TrustedV2Release, VerifiedV2Release},
    StoreError,
};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    num::NonZeroU64,
    path::{Path, PathBuf},
};
use uuid::Uuid;

const MAX_CONFIG: u64 = 65_536;
const MAX_MANIFEST: u64 = 65_536;
const MAX_EXECUTABLE: u64 = 512 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    ship: Uuid,
    bootstrap_reason: Uuid,
    request: Uuid,
    expected_fence: NonZeroU64,
    origin: String,
    auth_origin: String,
    auth_tenant: String,
    arcum_auth: AuthConfig,
    route: RackRoute,
    lab_root: PathBuf,
    connection: PathBuf,
    approved: V2ApplicationPin,
    package: Package,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    publisher_key: [u8; 32],
    version: String,
    source_revision: String,
    engine_revision: String,
    manifest: PathBuf,
    signature: PathBuf,
    operations: PathBuf,
}

fn refused(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn validate_plan(plan: &Plan) -> io::Result<()> {
    if plan.ship.is_nil()
        || plan.bootstrap_reason.is_nil()
        || plan.request.is_nil()
        || plan.bootstrap_reason == plan.request
        || plan.route.scope.purpose != Purpose::TenantAuthority
        || plan.route.scope.tenant != plan.ship
        || plan.approved.deployment_revision != NonZeroU64::MIN
        || !valid_origin(&plan.origin)
        || plan.auth_tenant != plan.approved.tenant
        || !plan.arcum_auth.matches_reviewed_lab(
            plan.ship,
            &plan.auth_origin,
            &plan.auth_tenant,
            &plan.approved.oauth_client,
        )
    {
        return Err(refused("invalid scoped local lab plan"));
    }
    Ok(())
}

fn exact_file(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let denied = || refused("protected reviewed package file refused");
    let mut bytes = Vec::new();
    open_private(path, max)
        .map_err(|_| denied())?
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| denied())?;
    if bytes.len() as u64 > max {
        return Err(denied());
    }
    Ok(bytes)
}

fn release(plan: &Plan) -> io::Result<VerifiedV2Release> {
    let denied = || refused("signed lab package does not match the approved release");
    let p = &plan.package;
    let trusted = TrustedV2Release::reviewed_lab(
        &plan.approved,
        p.publisher_key,
        &p.version,
        &p.source_revision,
        &p.engine_revision,
    )
    .map_err(|_| denied())?;
    let manifest = exact_file(&p.manifest, MAX_MANIFEST)?;
    let signature: [u8; 64] = exact_file(&p.signature, 64)?
        .try_into()
        .map_err(|_| denied())?;
    let operations = exact_file(&p.operations, MAX_EXECUTABLE)?;
    verify_v2_release(&trusted, &manifest, &signature, &operations).map_err(|_| denied())
}

#[derive(Serialize)]
struct Receipt {
    status: &'static str,
    ship: Uuid,
    request: Uuid,
    checked_fence: NonZeroU64,
    deployment_revision: NonZeroU64,
}

pub async fn run(protected_plan: &Path, commit: bool) -> io::Result<()> {
    let uid = rustix::process::geteuid().as_raw();
    if uid == 0 || rustix::process::getuid().as_raw() != uid {
        return Err(refused(
            "local lab control requires its dedicated non-root owner",
        ));
    }
    let plan: Plan = read_private(protected_plan, MAX_CONFIG)
        .map_err(|_| refused("protected local lab plan unavailable"))?;
    validate_plan(&plan)?;
    let signed = release(&plan)?;

    // Both the canonical connection and its actual socket/key must remain in
    // this private lab; the Store independently validates its native route.
    open_private(&plan.connection, MAX_CONFIG)
        .map_err(|_| refused("protected lab connection descriptor refused"))?;
    let routes = RouteRegistry::validate(vec![plan.route])
        .map_err(|_| refused("private Ship authority route refused"))?;
    let registry = ShipRuntimeRegistry::open_reviewed_local_lab(
        &routes,
        plan.route.scope,
        &plan.connection,
        &plan.lab_root,
        uid,
    )
    .map_err(|_| refused("isolated local Ship authority refused"))?;
    let auth = ArcumAuth::configured(plan.arcum_auth, plan.ship, plan.origin)
        .map_err(|_| refused("protected Arcum Auth configuration refused"))?;
    let first_party_admin = read_local_admin_stdin()?;
    let oauth = auth
        .verify_local_lab_admin(&first_party_admin, &plan.approved)
        .await
        .map_err(|_| refused("current first-party administrator or exact OAuth client denied"))?;
    drop(first_party_admin);
    let at = now().ok_or_else(|| refused("authority clock unavailable"))?;
    let actor = oauth
        .approved_account_for(plan.ship, &plan.approved, at)
        .ok_or_else(|| refused("exact authenticated administrator no longer current"))?;
    let context = registry
        .local_lab_bootstrap_master(actor, plan.bootstrap_reason, plan.expected_fence)
        .map_err(|_| refused("exact LOCKED lab bootstrap Master or fence no longer current"))?;
    let _review = InitialV2AppInstallReview::prepare(
        &registry,
        &context,
        &oauth,
        &signed,
        &plan.approved,
        plan.expected_fence,
    )
    .map_err(|_| refused("reviewed app proof, Master, fence or unused slot refused"))?;

    let status = if commit {
        match registry.install_initial_reviewed_lab_v2_link(
            &context,
            plan.expected_fence,
            plan.request,
            &plan.approved,
            &signed,
            &oauth,
        ) {
            Ok(_) => "committed",
            Err(StoreError::Engine(_)) => {
                return Err(refused("install outcome uncertain; verify the original request and app link before retrying"));
            }
            Err(_) => return Err(refused("reviewed create-only app link refused")),
        }
    } else {
        "preflight-only"
    };
    let receipt = Receipt {
        status,
        ship: plan.ship,
        request: plan.request,
        checked_fence: plan.expected_fence,
        deployment_revision: signed.application().deployment_revision,
    };
    let receipt_failed = |_| {
        io::Error::other(if commit {
            "app link committed but receipt output failed; inspect the original request without retrying"
        } else {
            "read-only app review receipt output failed"
        })
    };
    let mut encoded = serde_json::to_vec(&receipt).map_err(|_| receipt_failed(()))?;
    encoded.push(b'\n');
    io::stdout()
        .lock()
        .write_all(&encoded)
        .map_err(|_| receipt_failed(()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use arcum_store::mapper::{Protection, RackIdentity, ScopeKey, Visibility};
    use std::num::NonZeroU32;

    fn inert_plan() -> Plan {
        let ship = Uuid::new_v4();
        let auth_origin = "https://127.0.0.1:9443";
        let tenant = "review.tenant";
        let oauth_client = "cli_fixture";
        Plan {
            ship,
            bootstrap_reason: Uuid::new_v4(),
            request: Uuid::new_v4(),
            expected_fence: NonZeroU64::MIN,
            origin: "https://bridge.invalid".into(),
            auth_origin: auth_origin.into(),
            auth_tenant: tenant.into(),
            arcum_auth: serde_json::from_value(serde_json::json!({
                "origin":auth_origin, "tenant":tenant, "ship":ship,
                "oauth_client":oauth_client, "audience":"https://bridge.invalid",
                "scope":"delegate", "credential_file":"/fixture/not-opened",
                "ca_certificate_file":"/fixture/not-opened",
                "accounts":[{"principal":"actor","account":Uuid::new_v4()}]
            }))
            .unwrap(),
            route: RackRoute {
                scope: ScopeKey {
                    tenant: ship,
                    purpose: Purpose::TenantAuthority,
                    policy_revision: 1,
                },
                identity: RackIdentity {
                    building: [1; 16],
                    flat: [2; 16],
                    principal: [3; 16],
                    epoch: 1,
                    policy_epoch: 1,
                },
                visibility: Visibility::Private,
                protection: Protection::Protected,
            },
            lab_root: "/fixture/lab".into(),
            connection: "/fixture/lab/connection".into(),
            approved: V2ApplicationPin {
                tenant: tenant.into(),
                client: "fixture.terminal".into(),
                publisher: "fixture.publisher".into(),
                oauth_client: oauth_client.into(),
                manifest_version: (NonZeroU32::MIN, 0, 0),
                manifest_fingerprint: [1; 32],
                release_manifest_sha256: [2; 32],
                deployment_revision: NonZeroU64::MIN,
            },
            package: Package {
                publisher_key: [1; 32],
                version: "4.2.3".into(),
                source_revision: "a".repeat(40),
                engine_revision: "8cf908cdb58191fc8eaae2d98c18da84b4f1ba90".into(),
                manifest: "/fixture/no-package".into(),
                signature: "/fixture/no-signature".into(),
                operations: "/fixture/no-executable".into(),
            },
        }
    }

    #[test]
    fn local_lab_origin_requires_literal_tls_loopback_and_protected_ca() {
        let ship = Uuid::new_v4();
        for (origin, pinned, accepted) in [
            ("https://127.0.0.1:9443", true, true),
            ("https://127.0.0.1:9443", false, false),
            ("https://127.0.0.1", true, false),
            ("https://outside.invalid:9443", true, false),
            ("https://localhost:9443", true, false),
            ("http://127.0.0.1:9443", true, false),
            ("https://127.0.0.1:9443/other", true, false),
        ] {
            let cfg: AuthConfig = serde_json::from_value(serde_json::json!({
                "origin":origin, "tenant":"review.tenant", "ship":ship,
                "oauth_client":"cli_fixture", "audience":"https://bridge.invalid",
                "scope":"delegate", "credential_file":"/fixture/not-opened",
                "ca_certificate_file":pinned.then_some("/fixture/not-opened"),
                "accounts":[{"principal":"actor","account":Uuid::new_v4()}]
            }))
            .unwrap();
            assert_eq!(
                cfg.matches_reviewed_lab(ship, origin, "review.tenant", "cli_fixture"),
                accepted
            );
        }
    }

    #[test]
    fn local_lab_plan_rejects_remote_or_mismatched_authority_before_opening_files() {
        assert!(validate_plan(&inert_plan()).is_ok());
        for change in [
            "origin",
            "tenant",
            "ship",
            "route",
            "client",
            "replacement",
            "ambiguous-intent",
        ] {
            let mut plan = inert_plan();
            match change {
                "origin" => plan.auth_origin = "https://outside.invalid:9443".into(),
                "tenant" => plan.auth_tenant = "other".into(),
                "ship" => plan.ship = Uuid::new_v4(),
                "route" => plan.route.scope.tenant = Uuid::new_v4(),
                "client" => plan.approved.oauth_client = "cli_other".into(),
                "replacement" => plan.approved.deployment_revision = NonZeroU64::new(2).unwrap(),
                "ambiguous-intent" => plan.request = plan.bootstrap_reason,
                _ => unreachable!(),
            }
            assert!(
                validate_plan(&plan).is_err(),
                "plan change accepted: {change}"
            );
        }
        assert!(release(&inert_plan()).is_err(), "missing package accepted");
    }
}
