//! Authenticated handoff to the independent deployment owner. A signature
//! proves the exact envelope, not current permission or independent closure.
use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerClaim {
    pub dispatch: ReadDispatch,
    pub lease_signature: Vec<u8>,
    pub dispatch_signature: Vec<u8>,
}

impl OwnerClaim {
    /// Precheck exact enrolled pins, lifetime, and both supervisor signatures.
    /// Before scheduling, also independently authorize the current native
    /// claim with the current member, observation, registry and catalog.
    pub fn verify(&self, pin: &RoutePin, kind: AuthorityKind, checked: u64)
        -> Result<[u8;64], DeliveryError> {
        let d = &self.dispatch;
        let b = &d.lease.binding;
        if b.ship != pin.resource.ship_id || b.resource != pin.resource.id
            || b.resource_revision != pin.resource.revision
            || b.connector != pin.connector || b.connector_generation != pin.generation
            || b.actor_kind != Actor::Member || b.job.is_nil() || d.lease.nonce.is_nil()
            || !kind.permits(b.capability) || !operation_shape_valid(&d.lease, &d.operation)
            || pin.issuer_key == pin.dispatch_key || pin.issuer_key == [0;32]
            || pin.dispatch_key == [0;32] || pin.observation_key == pin.issuer_key
            || pin.observation_key == pin.dispatch_key
            || checked < d.claimed_at || checked >= d.lease.expires_at
        { return Err(DeliveryError::Signer); }
        let signature: [u8;64] = self.lease_signature.as_slice().try_into()
            .map_err(|_| DeliveryError::Signer)?;
        let dispatch_signature: [u8;64] = self.dispatch_signature.as_slice().try_into()
            .map_err(|_| DeliveryError::Signer)?;
        let bytes = d.signing_bytes().map_err(|_| DeliveryError::Signer)?;
        arcum_domain::verify_execution_outcome(&pin.issuer_key, &d.lease.signing_bytes(), &signature)
            .map_err(|_| DeliveryError::Signer)?;
        arcum_domain::verify_execution_outcome(&pin.dispatch_key, &bytes, &dispatch_signature)
            .map_err(|_| DeliveryError::Signer)?;
        Ok(signature)
    }

    /// Use the same native policy boundary as the supervisor, with the
    /// owner's independently acquired current observation and member proof.
    /// Do not schedule a destination until this succeeds.
    pub fn authorize(&self, pin: &RoutePin, kind: AuthorityKind,
        policy: &NativeMemberPolicy<'_, impl Fn(&Lease, &ReadRequest) -> Result<(ShipContext, u64), DeliveryError>>,
        observation: &HostObservation, observation_signature: &[u8;64])
        -> Result<(), DeliveryError> {
        if !std::ptr::eq(pin, policy.pin) { return Err(DeliveryError::Signer); }
        let signature = self.verify(pin, kind, now()?)?;
        policy.authorize_claim(&self.dispatch, &signature, observation, observation_signature)?;
        self.verify(pin, kind, now()?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arcum_domain::{execution_authority::Binding, inventory::ResourceType};
    use uuid::Uuid;

    #[test]
    fn claim_requires_exact_scope_and_both_signatures() {
        let issuer = SigningKey::from_bytes(&[11;32]);
        let dispatcher = SigningKey::from_bytes(&[12;32]);
        let id = Uuid::new_v4;
        let resource = InventoryResource {
            id: id(), ship_id: id(), resource_type: ResourceType { id: "server".into(), version: 1 },
            name: "fixture".into(), revision: 1,
        };
        let pin = RoutePin {
            resource, connector: id(), generation: 1, independent_host: [4;32],
            observation_key: SigningKey::from_bytes(&[13;32]).verifying_key().to_bytes(),
            issuer_key: issuer.verifying_key().to_bytes(),
            dispatch_key: dispatcher.verifying_key().to_bytes(),
            channel: UnixPeerRoute::new(PathBuf::from("/unused-owner-test"), 1000, Duration::from_secs(1)).unwrap(),
        };
        let lease = Lease {
            binding: Binding {
                ship: pin.resource.ship_id, actor_kind: Actor::Member, actor: id(),
                membership_or_delegation: id(), authority_revision: 1, grant: id(), grant_revision: 1,
                policy_revision: 1, resource: pin.resource.id, resource_revision: 1,
                connector: pin.connector, connector_generation: 1, issuer: id(), issuer_generation: 1,
                tool: id(), tool_version: 1, adapter: id(), adapter_version: 1,
                capability: Capability::FilesRead, operation_digest: [7;32], job: id(),
            },
            nonce: id(), issued_at: 100, expires_at: 130,
        };
        let dispatch = ReadDispatch { lease, operation: ReadRequest::DirectoryList { path: None, max_entries: 1 },
            request: id(), job_revision: 2, claimed_at: 101 };
        let claim = OwnerClaim {
            lease_signature: arcum_domain::sign_connector(&issuer, &dispatch.lease.signing_bytes()).to_vec(),
            dispatch_signature: arcum_domain::sign_connector(&dispatcher, &dispatch.signing_bytes().unwrap()).to_vec(),
            dispatch,
        };
        assert!(claim.verify(&pin, AuthorityKind::Files, 102).is_ok());
        assert!(claim.verify(&pin, AuthorityKind::Console, 102).is_err());
        assert!(claim.verify(&pin, AuthorityKind::Files, 100).is_err());
        assert!(claim.verify(&pin, AuthorityKind::Files, 130).is_err());
        let mut changed = claim.clone();
        changed.dispatch.operation = ReadRequest::DirectoryList { path: None, max_entries: 2 };
        assert!(changed.verify(&pin, AuthorityKind::Files, 102).is_err());
        let mut changed = claim.clone();
        changed.dispatch.lease.binding.resource = id();
        assert!(changed.verify(&pin, AuthorityKind::Files, 102).is_err());
        let mut changed = claim.clone();
        changed.lease_signature[0] ^= 1;
        assert!(changed.verify(&pin, AuthorityKind::Files, 102).is_err());
        let mut changed = claim.clone();
        changed.dispatch_signature[0] ^= 1;
        assert!(changed.verify(&pin, AuthorityKind::Files, 102).is_err());
        assert!(serde_json::from_value::<OwnerRequest>(serde_json::json!({"Bind":claim.dispatch})).is_err());
    }
}
