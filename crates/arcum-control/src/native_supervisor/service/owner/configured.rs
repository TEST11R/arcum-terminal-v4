//! Configured local owner entrypoint. The separately provisioned evidence
//! process must establish real operation custody at Bind and independently
//! observe closure. Its protected Unix socket is not a worker receipt relay.
use super::*;
use super::super::operation_approval::PinnedApprover;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approver {
    socket: PathBuf,
    uid: u32,
    pid: NonZeroU32,
    approval_key: [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    socket: PathBuf,
    bridge_uid: u32,
    supervisor_uid: u32,
    supervisor_pid: NonZeroU32,
    worker: Owner,
    evidence: Owner,
    #[serde(default)]
    closure_mode: ClosureMode,
    // Required only for an explicitly signed owner, before binding its listener.
    closure_key: Option<[u8; 32]>,
    pin: Pin,
    route: RackRoute,
    connection: PathBuf,
    types: Vec<ResourceType>,
    relations: Vec<Rule>,
    tools: Vec<ReadTool>,
    issuers: Vec<Issuer>,
    auth_config: PathBuf,
    approvals: Option<PathBuf>,
    operation_approver: Option<Approver>,
}

fn closure_configured(mode: ClosureMode, key: Option<&[u8; 32]>, other_keys: &[[u8; 32]]) -> bool {
    match (mode, key) {
        (ClosureMode::Legacy, None) => true,
        (ClosureMode::Signed, Some(key)) => closure::valid_key(key, other_keys),
        _ => false,
    }
}

fn distinct_identities(uids: &[u32], pids: &[NonZeroU32], own_pid: u32) -> bool {
    !uids.iter().any(|u| *u == 0 || *u == u32::MAX)
        && uids.iter().collect::<HashSet<_>>().len() == uids.len()
        && pids.iter().all(|p| p.get() != own_pid && i32::try_from(p.get()).is_ok())
        && pids.iter().collect::<HashSet<_>>().len() == pids.len()
}

struct PinnedEvidence {
    route: UnixPeerRoute,
    pid: NonZeroU32,
    closure_key: Option<[u8; 32]>,
    worker_key: [u8; 32],
    wire: Option<Wire>,
    fresh_resource: Option<InventoryResource>,
    bound: Option<ReadDispatch>,
}
impl PinnedEvidence {
    fn exchange(&mut self, request: &OwnerRequest) -> Result<OwnerReply, DeliveryError> {
        let result = (|| {
            let wire = self.wire.as_mut().ok_or(DeliveryError::Transport)?;
            wire.send(request)?;
            wire.receive()
        })();
        if result.is_err() { self.wire.take(); }
        result
    }
}
impl FileOwnerEvidence for PinnedEvidence {
    fn fresh(&mut self, resource: &InventoryResource) -> Result<FreshFileObservation, DeliveryError> {
        if self.wire.is_some() || self.fresh_resource.is_some() {
            return Err(DeliveryError::Signer);
        }
        self.wire = Some(Wire::new(self.route.open_pinned(Some(self.pid))?));
        let OwnerReply::Fresh { worker_pid, observation, signature } =
            self.exchange(&OwnerRequest::Fresh {
                resource: resource.clone(), kind: AuthorityKind::Files,
                // The independently configured evidence transport protocol is
                // unchanged for Fresh/Bind; the signed mode differs on Closed.
                closure_mode: ClosureMode::Legacy,
            })?
        else { return Err(DeliveryError::Signer); };
        let signature = signature.try_into().map_err(|_| DeliveryError::Signer)?;
        self.fresh_resource = Some(resource.clone());
        Ok(FreshFileObservation { worker_pid, observation, signature })
    }

    fn bind_claim(&mut self, claim: &OwnerClaim) -> bool {
        let b = &claim.dispatch.lease.binding;
        if self.bound.is_some() || !self.fresh_resource.as_ref().is_some_and(|r|
            r.id == b.resource && r.ship_id == b.ship && r.revision == b.resource_revision) {
            return false;
        }
        if !matches!(self.exchange(&OwnerRequest::Bind(claim.clone())), Ok(OwnerReply::Accepted)) {
            self.wire.take();
            return false;
        }
        self.bound = Some(claim.dispatch.clone());
        true
    }

    fn independently_closed(&mut self, dispatch: &ReadDispatch, reply: &SignedReply) -> bool {
        if self.bound.take().as_ref() != Some(dispatch) { return false; }
        let evidence = self.exchange(&OwnerRequest::Closed {
            dispatch: dispatch.clone(), reply: reply.clone(),
        });
        self.wire.take(); // single operation, no replay on uncertain outcome
        match (self.closure_key, evidence) {
            (Some(key), Ok(OwnerReply::Closure(proof))) =>
                now().is_ok_and(|checked|
                    proof.verifies(&key, &self.worker_key, dispatch, reply, checked)),
            // Only legacy owners can accept the old trusted evidence reply.
            // Signed/V2 owners never treat a bare Accepted as closure.
            (None, Ok(OwnerReply::Accepted)) => true,
            _ => false,
        }
    }
}

/// This executable does not create credentials, native enrollment, grants
/// or closure proofs. All are independently provisioned before use. The
/// listener is local; cross-host destination control is a separate carrier.
pub fn serve(path: &Path) -> io::Result<()> {
    let cfg: Config = crate::native_runtime::read_private(path, 262144)?;
    if !distinct_identities(
        &[uid(),cfg.bridge_uid,cfg.supervisor_uid,cfg.worker.uid,cfg.evidence.uid],
        &[cfg.supervisor_pid,cfg.worker.pid,cfg.evidence.pid], std::process::id())
        || cfg.socket == cfg.worker.socket || cfg.socket == cfg.evidence.socket
        || cfg.worker.socket == cfg.evidence.socket
        || cfg.route.scope.purpose != Purpose::TenantAuthority
        || cfg.types.is_empty() || cfg.types.len()>128 || cfg.relations.len()>256
        || cfg.tools.iter().count()>256 || cfg.issuers.len()>32
    { return Err(refused()); }
    let scope = cfg.route.scope;
    let pin = cfg.pin.route(scope.tenant)?;
    let keys = [pin.observation_key,pin.issuer_key,pin.dispatch_key];
    if keys.contains(&[0;32]) || keys[0]==keys[1] || keys[0]==keys[2] || keys[1]==keys[2]
        || !closure_configured(cfg.closure_mode, cfg.closure_key.as_ref(), &keys)
    {
        return Err(refused());
    }
    let types: HashSet<_> = cfg.types.into_iter().collect();
    let relations: HashSet<_> = cfg.relations.into_iter().map(|r| RelationRule {
        source:r.source,target:r.target,kind:r.kind
    }).collect();
    if !types.contains(&pin.resource.resource_type)
        || relations.iter().any(|r| !types.contains(&r.source) || !types.contains(&r.target))
        || cfg.tools.iter().any(|t| !types.contains(&t.resource_type))
        || cfg.issuers.iter().any(|i| i.ship!=scope.tenant)
    { return Err(refused()); }
    let routes = RouteRegistry::validate(vec![cfg.route]).map_err(|_| refused())?;
    let _ = crate::native_runtime::open_private(&cfg.connection,262144)?;
    let registry = ShipRuntimeRegistry::open(&routes,scope,&cfg.connection).map_err(|_| refused())?;
    pin.verify_registry(&registry,&[Capability::FilesRead,Capability::FilesWrite]).map_err(|_| refused())?;
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(1).build()?;
    // One explicit source. An unavailable or refusing approver must never
    // switch to the protected file source or ask the ordinary Bridge.
    let approvals = match (cfg.approvals, cfg.operation_approver) {
        (Some(directory), None) => ArcumAuthMemberApproval::configured(
            &cfg.auth_config, directory, scope.tenant, runtime.handle().clone())?,
        (None, Some(approver)) => {
            if !distinct_identities(
                &[uid(), cfg.bridge_uid, cfg.supervisor_uid, cfg.worker.uid,
                    cfg.evidence.uid, approver.uid],
                &[cfg.supervisor_pid, cfg.worker.pid, cfg.evidence.pid, approver.pid],
                std::process::id(),
            ) || [&cfg.socket, &cfg.worker.socket, &cfg.evidence.socket]
                .into_iter().any(|socket| socket == &approver.socket)
                || keys.contains(&approver.approval_key)
                || cfg.closure_key.as_ref() == Some(&approver.approval_key)
            {
                return Err(refused());
            }
            let provider = PinnedApprover::new(approver.socket, approver.uid, approver.pid,
                approver.approval_key)?;
            ArcumAuthMemberApproval::with_source(
                &cfg.auth_config, ApprovalSource::Pinned(provider), scope.tenant,
                runtime.handle().clone())?
        }
        _ => return Err(refused()),
    };
    let destination = DestinationGrantRoute::new(
        UnixPeerRoute::new(cfg.worker.socket,cfg.worker.uid,MAX_IO).map_err(|_| refused())?,cfg.worker.pid);
    let evidence_route = UnixPeerRoute::new(cfg.evidence.socket,cfg.evidence.uid,MAX_IO).map_err(|_| refused())?;
    let catalog = Catalog {types:&types,relations:&relations,tools:&cfg.tools,issuers:&cfg.issuers};
    let owner = FileOwner {
        pin:&pin,registry:&registry,catalog:&catalog,approvals:&approvals,
        destination:&destination,closure_mode:cfg.closure_mode,
        supervisor_uid:cfg.supervisor_uid,supervisor_pid:cfg.supervisor_pid,
    };
    let (listener,_guard) = bind(&cfg.socket)?;
    for stream in listener.incoming() {
        let mut evidence = PinnedEvidence {
            route:evidence_route.clone(),pid:cfg.evidence.pid,wire:None,fresh_resource:None,bound:None,
            closure_key:cfg.closure_key,worker_key:pin.observation_key,
        };
        if owner.serve_peer(stream?,&mut evidence).is_err() {
            eprintln!("independent file owner session refused or uncertain");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_owner_requires_a_distinct_key_but_legacy_config_is_preserved() {
        let key = SigningKey::from_bytes(&[31; 32]).verifying_key().to_bytes();
        assert!(closure_configured(ClosureMode::Legacy, None, &[]));
        assert!(!closure_configured(ClosureMode::Legacy, Some(&key), &[]));
        assert!(!closure_configured(ClosureMode::Signed, None, &[]));
        assert!(!closure_configured(ClosureMode::Signed, Some(&[0; 32]), &[]));
        assert!(!closure_configured(ClosureMode::Signed, Some(&key), &[key]));
        assert!(closure_configured(ClosureMode::Signed, Some(&key), &[]));
    }

    #[test]
    fn configured_owner_requires_distinct_nonroot_processes() {
        let p = |n| NonZeroU32::new(n).unwrap();
        assert!(distinct_identities(&[1001,1002,1003,1004,1005],&[p(2),p(3),p(4)],1));
        assert!(!distinct_identities(&[1001,1002,1003,1004,1004],&[p(2),p(3),p(4)],1));
        assert!(!distinct_identities(&[1001,0,1003,1004,1005],&[p(2),p(3),p(4)],1));
        assert!(!distinct_identities(&[1001,1002,1003,1004,1005],&[p(2),p(3),p(3)],1));
        assert!(!distinct_identities(&[1001,1002,1003,1004,1005],&[p(1),p(3),p(4)],1));
        assert!(!distinct_identities(&[1001,1002,1003,1004,u32::MAX],&[p(2),p(3),p(4)],1));
        assert!(distinct_identities(&[1001,1002,1003,1004,1005,1006],&[p(2),p(3),p(4),p(5)],1));
        assert!(!distinct_identities(&[1001,1002,1003,1004,1005,1003],&[p(2),p(3),p(4),p(5)],1));
        assert!(!distinct_identities(&[1001,1002,1003,1004,1005,1006],&[p(2),p(3),p(4),p(4)],1));
    }
}
