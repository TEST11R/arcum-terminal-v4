//! Fleet, terminal, file, script, and deployment decisions.
//! Durable rows are written by `arcum-store` after these checks succeed.

use arcum_domain::{
    capability_allows, same_tenant_server, AuthzError, Principal, Role, ServerRecord,
};
use thiserror::Error;
use uuid::Uuid;

pub const TERMINAL_MAX_SECS: u64 = 8 * 60 * 60;
pub const TERMINAL_IDLE_SECS: u64 = 30 * 60;
pub const TERMINAL_ORG_LIMIT: usize = 32;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FleetError {
    #[error(transparent)]
    Authz(#[from] AuthzError),
    #[error("{0}")]
    Rejected(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetPreview {
    pub tenant_id: Uuid,
    pub server_ids: Vec<Uuid>,
    pub kind: String,
}

pub fn preview(
    actor: &Principal,
    servers: &[ServerRecord],
    kind: &str,
) -> Result<FleetPreview, FleetError> {
    let tenant_id = actor.tenant_id.ok_or(AuthzError::TenantIsolation)?;
    if actor.role != Role::TenantOwner {
        return Err(AuthzError::Permission("fleet.write").into());
    }
    if servers.is_empty() || kind.is_empty() {
        return Err(FleetError::Rejected("empty target set"));
    }
    let mut server_ids = Vec::with_capacity(servers.len());
    for server in servers {
        same_tenant_server(tenant_id, server)?;
        server_ids.push(server.id);
    }
    Ok(FleetPreview {
        tenant_id,
        server_ids,
        kind: kind.to_string(),
    })
}

/// Diagnostics need a second owner. The approver cannot be the requester.
pub fn approve_diagnostic(
    requester: &Principal,
    approver: &Principal,
    tenant_id: Uuid,
) -> Result<(), FleetError> {
    if requester.role != Role::TenantOwner || approver.role != Role::TenantOwner {
        return Err(AuthzError::Permission("diagnostic.approve").into());
    }
    if requester.tenant_id != Some(tenant_id) || approver.tenant_id != Some(tenant_id) {
        return Err(AuthzError::TenantIsolation.into());
    }
    if requester.id == approver.id {
        return Err(FleetError::Rejected("second owner required"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalLease {
    pub server_id: Uuid,
    pub opened_unix: u64,
    pub last_input_unix: u64,
}

pub fn open_terminal(
    server: &ServerRecord,
    open_count: usize,
    now: u64,
) -> Result<TerminalLease, FleetError> {
    capability_allows(&server.capabilities, "terminal.open")?;
    if open_count >= TERMINAL_ORG_LIMIT {
        return Err(FleetError::Rejected("terminal org limit"));
    }
    Ok(TerminalLease {
        server_id: server.id,
        opened_unix: now,
        last_input_unix: now,
    })
}

pub fn terminal_alive(lease: &TerminalLease, now: u64) -> bool {
    now.saturating_sub(lease.opened_unix) <= TERMINAL_MAX_SECS
        && now.saturating_sub(lease.last_input_unix) <= TERMINAL_IDLE_SECS
}

pub fn read_file(server: &ServerRecord, path: &str) -> Result<(), FleetError> {
    relative_file(server, path, false)
}

pub fn write_file(server: &ServerRecord, path: &str) -> Result<(), FleetError> {
    relative_file(server, path, true)
}

fn relative_file(server: &ServerRecord, path: &str, write: bool) -> Result<(), FleetError> {
    let capability = if write { "files.write" } else { "files.read" };
    capability_allows(&server.capabilities, capability)?;
    if path.is_empty()
        || path.contains('\0')
        || path.starts_with('/')
        || path.split('/').any(|part| part.is_empty() || part == "..")
    {
        return Err(FleetError::Rejected("path"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptRevision {
    pub name: String,
    pub revision: u64,
    pub body_sha256_hex: String,
}

pub fn next_script(
    previous: Option<&ScriptRevision>,
    name: &str,
    digest_hex: &str,
) -> Result<ScriptRevision, FleetError> {
    if name.is_empty() || digest_hex.len() != 64 {
        return Err(FleetError::Rejected("script"));
    }
    let revision = previous
        .map(|script| script.revision.saturating_add(1))
        .unwrap_or(1);
    Ok(ScriptRevision {
        name: name.to_string(),
        revision,
        body_sha256_hex: digest_hex.to_string(),
    })
}

pub fn deploy(server: &ServerRecord, script: &ScriptRevision) -> Result<(), FleetError> {
    capability_allows(&server.capabilities, "deploy.run")?;
    if script.revision == 0 {
        return Err(FleetError::Rejected("script revision"));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attempt {
    Run,
    Retry,
    Dead,
}

pub fn next_attempt(failures: u32, limit: u32) -> Attempt {
    if failures < limit {
        if failures == 0 {
            Attempt::Run
        } else {
            Attempt::Retry
        }
    } else {
        Attempt::Dead
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arcum_domain::Role;

    fn server(tenant: Uuid, caps: &[&str]) -> ServerRecord {
        ServerRecord {
            id: Uuid::new_v4(),
            tenant_id: tenant,
            name: "s".into(),
            connector_public_key: [7; 32],
            capabilities: caps.iter().map(|c| (*c).to_string()).collect(),
            revoked: false,
        }
    }

    fn owner(tenant: Uuid) -> Principal {
        Principal {
            id: Uuid::new_v4(),
            tenant_id: Some(tenant),
            role: Role::TenantOwner,
        }
    }

    #[test]
    fn preview_rejects_other_tenants_and_empty_sets() {
        let tenant = Uuid::new_v4();
        let actor = owner(tenant);
        let local = server(tenant, &["terminal.open"]);
        let foreign = server(Uuid::new_v4(), &["terminal.open"]);
        assert!(preview(&actor, &[local.clone()], "diagnostic").is_ok());
        assert!(preview(&actor, &[local, foreign], "diagnostic").is_err());
        assert!(preview(&actor, &[], "diagnostic").is_err());
    }

    #[test]
    fn diagnostic_needs_a_different_owner() {
        let tenant = Uuid::new_v4();
        let a = owner(tenant);
        let b = owner(tenant);
        assert!(approve_diagnostic(&a, &b, tenant).is_ok());
        assert!(approve_diagnostic(&a, &a, tenant).is_err());
        let outsider = owner(Uuid::new_v4());
        assert!(approve_diagnostic(&a, &outsider, tenant).is_err());
    }

    #[test]
    fn terminal_file_script_and_deploy_follow_the_token() {
        let tenant = Uuid::new_v4();
        let host = server(tenant, &["terminal.open", "files.read"]);
        let lease = open_terminal(&host, 0, 1_000).unwrap();
        assert!(terminal_alive(&lease, 1_000 + TERMINAL_IDLE_SECS));
        assert!(!terminal_alive(&lease, 1_000 + TERMINAL_IDLE_SECS + 1));
        assert!(open_terminal(&host, TERMINAL_ORG_LIMIT, 1_000).is_err());
        assert!(read_file(&host, "var/hostname").is_ok());
        assert!(read_file(&host, "/etc/hostname").is_err());
        assert!(read_file(&host, "../secret").is_err());
        assert!(read_file(&host, "").is_err());
        let bare = server(tenant, &[]);
        assert!(open_terminal(&bare, 0, 1).is_err());
        let script = next_script(None, "up", &"ab".repeat(32)).unwrap();
        assert_eq!(script.revision, 1);
        assert!(deploy(&host, &script).is_err());
        let deployer = server(tenant, &["deploy.run"]);
        assert!(deploy(&deployer, &script).is_ok());
        assert_eq!(next_attempt(0, 3), Attempt::Run);
        assert_eq!(next_attempt(1, 3), Attempt::Retry);
        assert_eq!(next_attempt(3, 3), Attempt::Dead);
    }
}
