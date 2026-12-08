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
        assert_eq!(horizon.relay.route("terminal", "terminal", "ship-lab", "fixture", "local", "local", 100).unwrap().generation, 2);
        assert_eq!(horizon.relay.route("terminal", "vault", "ship-lab", "fixture", "local", "local", 100), Err(RelayDeny::CrossApplication));
        assert_eq!(horizon.relay.route("terminal", "terminal", "other-ship", "fixture", "local", "local", 100), Err(RelayDeny::Unknown));
        assert_eq!(horizon.relay.route("terminal", "terminal", "ship-lab", "fixture", "local", "local", 131), Err(RelayDeny::Stale));
        horizon.sessions.admit(2).unwrap();
        assert_eq!(horizon.sessions.admit(1), Err(SessionError::StaleGeneration));
        assert_eq!(horizon.execute_with_permit(true), Err(SdkError::DestinationDenied));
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
