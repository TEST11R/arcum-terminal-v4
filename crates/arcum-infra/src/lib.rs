#![forbid(unsafe_code)]

//! Terminal's native infrastructure contracts. Ship authorization remains with Terminal.
//! Operation bindings and credential handles describe requests; they do not authorize them.

pub mod v1 {
    use std::num::{NonZeroU128, NonZeroU64};

    pub const VERSION: u16 = 1;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct DeviceScope {
        pub ship: NonZeroU128,
        pub resource: NonZeroU128,
        pub device: NonZeroU128,
        pub generation: NonZeroU64,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct OperationBinding {
        pub destination: DeviceScope,
        pub operation_digest: [u8; 32],
        pub expires_at: NonZeroU64,
    }

    /// Identity evidence is produced by the configured credential authority.
    /// Callers must separately check current Ship membership and permissions.
    pub trait Identity {
        type Evidence;
        type Subject;
        type Error;

        fn verify_identity(&self, evidence: &Self::Evidence) -> Result<Self::Subject, Self::Error>;
    }

    pub trait Enrollment {
        type SignedClaim;
        type Receipt;
        type Error;

        fn enroll(&self, claim: &Self::SignedClaim) -> Result<Self::Receipt, Self::Error>;
    }

    pub trait Capabilities {
        type Catalog;
        type Error;

        fn capabilities(&self, device: DeviceScope) -> Result<Self::Catalog, Self::Error>;
    }

    pub trait Sessions {
        type Session;
        type Error;

        fn session(&self, device: DeviceScope) -> Result<Self::Session, Self::Error>;
    }

    pub trait Streams {
        type Session;
        type Stream;
        type AuthorizedOperation;
        type Error;

        fn open_stream(
            &self,
            session: &Self::Session,
            authorization: &Self::AuthorizedOperation,
        ) -> Result<Self::Stream, Self::Error>;
    }

    pub trait Telemetry {
        type VerifiedSample;
        type Error;

        fn latest_sample(
            &self,
            device: DeviceScope,
        ) -> Result<Option<Self::VerifiedSample>, Self::Error>;
    }

    pub trait RemoteOperations {
        type AuthorizedOperation;
        type Receipt;
        type Error;

        fn dispatch(
            &self,
            binding: OperationBinding,
            authorization: &Self::AuthorizedOperation,
        ) -> Result<Self::Receipt, Self::Error>;
    }

    pub trait Workloads {
        type AuthorizedWorkload;
        type Handle;
        type Error;

        fn start(
            &self,
            authorization: &Self::AuthorizedWorkload,
        ) -> Result<Self::Handle, Self::Error>;
        fn cancel(&self, handle: &Self::Handle) -> Result<(), Self::Error>;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimePath {
    V4Compatibility,
    MiniHorizon,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeUnavailable {
    UnsupportedContract,
    MiniHorizonUnqualified,
}

/// Existing V4 provider retained behind the infrastructure boundary. This
/// wrapper cannot select a different provider after a request fails.
#[derive(Clone)]
pub struct Compatibility<T>(T);

impl<T> Compatibility<T> {
    pub fn select(
        path: RuntimePath,
        version: u16,
        provider: T,
    ) -> Result<Self, RuntimeUnavailable> {
        if version != v1::VERSION {
            return Err(RuntimeUnavailable::UnsupportedContract);
        }
        match path {
            RuntimePath::V4Compatibility => Ok(Self(provider)),
            RuntimePath::MiniHorizon => Err(RuntimeUnavailable::MiniHorizonUnqualified),
        }
    }

    pub fn provider(&self) -> &T {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatibility_keeps_the_supplied_provider() {
        let provider = std::sync::Arc::new(());
        let selection =
            Compatibility::select(RuntimePath::V4Compatibility, v1::VERSION, provider.clone())
                .unwrap();
        assert!(std::sync::Arc::ptr_eq(selection.provider(), &provider));
    }

    #[test]
    fn unqualified_mini_horizon_does_not_fall_back() {
        assert!(matches!(
            Compatibility::select(RuntimePath::MiniHorizon, v1::VERSION, ()),
            Err(RuntimeUnavailable::MiniHorizonUnqualified)
        ));
    }

    #[test]
    fn unsupported_version_cannot_select_a_provider() {
        assert!(matches!(
            Compatibility::select(RuntimePath::V4Compatibility, v1::VERSION + 1, ()),
            Err(RuntimeUnavailable::UnsupportedContract)
        ));
    }
}
