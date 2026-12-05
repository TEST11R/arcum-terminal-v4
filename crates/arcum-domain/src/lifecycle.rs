use crate::{AuthzError, ModuleClass, ModuleRecord, Principal, Role};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobPhase {
    Queued,
    Leased,
    Succeeded,
    Failed,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TransitionError {
    Authz(AuthzError),
    Illegal(&'static str),
}

pub fn advance_job(phase: JobPhase, to: JobPhase) -> Result<JobPhase, TransitionError> {
    let ok = matches!(
        (phase, to),
        (JobPhase::Queued, JobPhase::Leased)
            | (JobPhase::Leased, JobPhase::Succeeded)
            | (JobPhase::Leased, JobPhase::Failed)
    );
    if ok {
        Ok(to)
    } else {
        Err(TransitionError::Illegal("job phase"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativePhase {
    Draft,
    Reviewed,
    Published,
}

/// AI output cannot skip review or enable itself.
pub fn advance_native(
    phase: NativePhase,
    to: NativePhase,
    actor_is_model: bool,
) -> Result<NativePhase, TransitionError> {
    if actor_is_model {
        return Err(TransitionError::Authz(AuthzError::Permission(
            "module.publish",
        )));
    }
    let ok = matches!(
        (phase, to),
        (NativePhase::Draft, NativePhase::Reviewed)
            | (NativePhase::Reviewed, NativePhase::Published)
    );
    if ok {
        Ok(to)
    } else {
        Err(TransitionError::Illegal("native module phase"))
    }
}

pub fn enable_module(actor: &Principal, module: &ModuleRecord) -> Result<(), AuthzError> {
    match module.class {
        ModuleClass::Administrative => {
            if actor.role != Role::PlatformAdmin {
                return Err(AuthzError::Permission("module.admin"));
            }
        }
        ModuleClass::UserLevel | ModuleClass::UserNative => {
            if actor.role != Role::TenantOwner || actor.tenant_id != module.tenant_id {
                return Err(AuthzError::TenantIsolation);
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heartbeat {
    pub seen_unix: u64,
    pub interval_secs: u64,
}

pub fn connector_live(now: u64, beat: Heartbeat) -> bool {
    now.saturating_sub(beat.seen_unix) <= beat.interval_secs.saturating_mul(3)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseId {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl ReleaseId {
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
        })
    }

    pub fn newer_than(self, installed: Self) -> bool {
        (self.major, self.minor, self.patch) > (installed.major, installed.minor, installed.patch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Principal, Role};
    use uuid::Uuid;

    #[test]
    fn jobs_cannot_skip_the_lease() {
        assert_eq!(
            advance_job(JobPhase::Queued, JobPhase::Leased),
            Ok(JobPhase::Leased)
        );
        assert!(advance_job(JobPhase::Queued, JobPhase::Succeeded).is_err());
        assert_eq!(
            advance_job(JobPhase::Leased, JobPhase::Failed),
            Ok(JobPhase::Failed)
        );
    }

    #[test]
    fn model_cannot_publish_native_modules() {
        assert!(advance_native(NativePhase::Draft, NativePhase::Published, false).is_err());
        assert!(advance_native(NativePhase::Draft, NativePhase::Reviewed, true).is_err());
        assert_eq!(
            advance_native(NativePhase::Reviewed, NativePhase::Published, false),
            Ok(NativePhase::Published)
        );
    }

    #[test]
    fn module_class_gates_the_actor() {
        let tenant = Uuid::new_v4();
        let owner = Principal {
            id: Uuid::new_v4(),
            tenant_id: Some(tenant),
            role: Role::TenantOwner,
        };
        let admin = Principal {
            id: Uuid::new_v4(),
            tenant_id: None,
            role: Role::PlatformAdmin,
        };
        let user_mod = ModuleRecord {
            id: Uuid::new_v4(),
            tenant_id: Some(tenant),
            class: ModuleClass::UserLevel,
            name: "facts".into(),
            version: "0.1.0".into(),
            enabled: false,
        };
        assert!(enable_module(&owner, &user_mod).is_ok());
        assert!(enable_module(&admin, &user_mod).is_err());
        let admin_mod = ModuleRecord {
            class: ModuleClass::Administrative,
            tenant_id: None,
            ..user_mod.clone()
        };
        assert!(enable_module(&admin, &admin_mod).is_ok());
        assert!(enable_module(&owner, &admin_mod).is_err());
    }

    #[test]
    fn heartbeat_and_release_order() {
        let beat = Heartbeat {
            seen_unix: 100,
            interval_secs: 10,
        };
        assert!(connector_live(130, beat));
        assert!(!connector_live(131, beat));
        let installed = ReleaseId::parse("0.1.0").unwrap();
        assert!(ReleaseId::parse("0.1.1").unwrap().newer_than(installed));
        assert!(!ReleaseId::parse("0.1.0").unwrap().newer_than(installed));
        assert!(ReleaseId::parse("0.1").is_none());
    }
}
