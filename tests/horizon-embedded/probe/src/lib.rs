//! Lab-only composition probe using canonical pinned upstream source.
//! It opens no sockets, handles no real credentials and cannot execute tools.
#[cfg(test)]
mod tests {
    use arcum_infra::{v1, Compatibility, RuntimePath, RuntimeUnavailable};
    use mh_contracts::{BoundedName, DeploymentMode};
    use mh_relay::{Enrollment, RelayDeny, RelayId};
    use mh_sdk::{Runtime, SdkError};
    use mh_session::SessionError;
    use std::collections::BTreeSet;

    #[test]
    fn standalone_route_without_central_is_not_execution_authority() {
        let mut horizon = Runtime::laboratory(DeploymentMode::Embedded);
        assert!(matches!(
            horizon.central.fresh_policy("terminal", 100),
            Err(mh_central::CentralError::Unavailable)
        ));
        horizon.relay.enroll(Enrollment {
            app: BoundedName::parse("terminal").unwrap(),
            tenant: BoundedName::parse("ship-lab").unwrap(),
            device: BoundedName::parse("fixture").unwrap(),
            relay: RelayId::parse("local").unwrap(),
            generation: 2,
            capabilities: BTreeSet::from(["file-list".to_owned()]),
            fresh_until_unix: 130,
            capacity: 1,
        });
        assert_eq!(
            horizon
                .relay
                .route("terminal", "terminal", "ship-lab", "fixture", "local", "local", 100)
                .unwrap()
                .generation,
            2
        );
        assert_eq!(
            horizon
                .relay
                .route("terminal", "vault", "ship-lab", "fixture", "local", "local", 100),
            Err(RelayDeny::CrossApplication)
        );
        assert_eq!(
            horizon.relay.route(
                "terminal",
                "terminal",
                "other-ship",
                "fixture",
                "local",
                "local",
                100
            ),
            Err(RelayDeny::Unknown)
        );
        assert_eq!(
            horizon
                .relay
                .route("terminal", "terminal", "ship-lab", "fixture", "local", "local", 131),
            Err(RelayDeny::Stale)
        );
        horizon.sessions.admit(2).unwrap();
        assert_eq!(
            horizon.sessions.admit(1),
            Err(SessionError::StaleGeneration)
        );
        assert_eq!(
            horizon.execute_with_permit(true),
            Err(SdkError::DestinationDenied)
        );
    }

    #[test]
    fn terminal_never_promotes_unqualified_embedded_horizon() {
        assert!(matches!(Runtime::production(), Err(SdkError::NotQualified)));
        assert!(matches!(
            Compatibility::select(RuntimePath::MiniHorizon, v1::VERSION, ()),
            Err(RuntimeUnavailable::MiniHorizonUnqualified)
        ));
        assert!(Compatibility::select(RuntimePath::V4Compatibility, v1::VERSION, ()).is_ok());
    }
}

// Discovery only. Neither a successful lookup nor a capability name is an
// operation grant. These identifiers are fixture-local, not a wire contract.
#[cfg(test)]
mod discovery {
    use arcum_infra::v1::{Capabilities, DeviceScope};
    use mh_contracts::{BoundedName, DeploymentMode};
    use mh_relay::{Enrollment, RelayDeny, RelayFabric, RelayId};
    use mh_sdk::{Runtime, SdkError};
    use std::collections::BTreeSet;

    struct Directory<'a> {
        fabric: &'a RelayFabric,
        now: u64,
    }

    #[derive(Debug, PartialEq)]
    enum Denied {
        Route(RelayDeny),
        Binding,
    }

    fn names(scope: DeviceScope) -> (String, String) {
        (
            format!("ship-{:032x}", scope.ship),
            format!(
                "resource-{:032x}:device-{:032x}",
                scope.resource, scope.device
            ),
        )
    }

    impl Capabilities for Directory<'_> {
        type Catalog = BTreeSet<String>;
        type Error = Denied;

        fn capabilities(&self, scope: DeviceScope) -> Result<Self::Catalog, Self::Error> {
            let (tenant, device) = names(scope);
            let record = self
                .fabric
                .route(
                    "terminal", "terminal", &tenant, &device, "local", "local", self.now,
                )
                .map_err(Denied::Route)?;
            if record.generation != scope.generation.get() || self.now >= record.fresh_until_unix {
                return Err(Denied::Binding);
            }
            Ok(record.capabilities.clone())
        }
    }

    fn scope() -> DeviceScope {
        DeviceScope {
            ship: u128::MAX.try_into().unwrap(),
            resource: 2u128.try_into().unwrap(),
            device: 3u128.try_into().unwrap(),
            generation: 4u64.try_into().unwrap(),
        }
    }

    fn enrollment(scope: DeviceScope) -> Enrollment {
        let (tenant, device) = names(scope);
        Enrollment {
            app: BoundedName::parse("terminal").unwrap(),
            tenant: BoundedName::parse(tenant).unwrap(),
            device: BoundedName::parse(device).unwrap(),
            relay: RelayId::parse("local").unwrap(),
            generation: scope.generation.get(),
            capabilities: BTreeSet::from(["file-list".to_owned()]),
            fresh_until_unix: 130,
            capacity: 1,
        }
    }

    #[test]
    fn discovery_is_scoped_to_the_complete_device_binding() {
        let mut runtime = Runtime::laboratory(DeploymentMode::Embedded);
        let current = scope();
        runtime.relay.enroll(enrollment(current));
        let directory = Directory {
            fabric: &runtime.relay,
            now: 129,
        };
        assert_eq!(
            directory.capabilities(current).unwrap(),
            BTreeSet::from(["file-list".to_owned()])
        );
        let other = 1u128.try_into().unwrap();
        for foreign in [
            DeviceScope {
                ship: other,
                ..current
            },
            DeviceScope {
                resource: other,
                ..current
            },
            DeviceScope {
                device: other,
                ..current
            },
        ] {
            assert_eq!(
                directory.capabilities(foreign),
                Err(Denied::Route(RelayDeny::Unknown))
            );
        }
        assert_eq!(
            runtime.execute_with_permit(true),
            Err(SdkError::DestinationDenied)
        );
    }

    #[test]
    fn discovery_rechecks_generation_expiry_and_capacity() {
        let mut fabric = RelayFabric::default();
        let old = scope();
        let next = DeviceScope {
            generation: 5u64.try_into().unwrap(),
            ..old
        };
        fabric.enroll(enrollment(old));
        assert_eq!(
            Directory {
                fabric: &fabric,
                now: 129
            }
            .capabilities(next),
            Err(Denied::Binding)
        );
        fabric.enroll(enrollment(next));
        let lookup = |now| Directory {
            fabric: &fabric,
            now,
        };
        assert_eq!(lookup(129).capabilities(old), Err(Denied::Binding));
        assert!(lookup(129).capabilities(next).is_ok());
        assert_eq!(lookup(130).capabilities(next), Err(Denied::Binding));
        assert_eq!(
            lookup(131).capabilities(next),
            Err(Denied::Route(RelayDeny::Stale))
        );
        fabric.enroll(Enrollment {
            capacity: 0,
            ..enrollment(next)
        });
        assert_eq!(
            Directory {
                fabric: &fabric,
                now: 129
            }
            .capabilities(next),
            Err(Denied::Route(RelayDeny::NoCapacity))
        );
    }
}
