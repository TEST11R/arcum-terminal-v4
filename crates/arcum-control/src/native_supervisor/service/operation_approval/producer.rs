//! Optional producer for a specifically provisioned first file read. The
//! authority is a protected exact operator/policy intent and fresh Arcum Auth
//! plus native Ship SSDB checks, not the incoming owner request.
use super::*;
use arcum_domain::execution_authority::Binding;
use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};

const MAX_INTENTS: usize = 16;
const MAX_INTENT_SECONDS: u64 = 300;
const MAX_RECORD_SIZE: u64 = 65_536;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    socket: PathBuf,
    file_owner_uid: u32,
    file_owner_pid: NonZeroU32,
    pin: Pin,
    route: RackRoute,
    connection: PathBuf,
    types: Vec<ResourceType>,
    relations: Vec<Rule>,
    tools: Vec<ReadTool>,
    issuers: Vec<Issuer>,
    auth_config: PathBuf,
    approval_key: [u8; 32],
    approval_key_file: PathBuf,
    observation: PathBuf,
    intents: Vec<PathBuf>,
    intent_bindings: PathBuf,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Intent {
    id: Uuid,
    starts_at: u64,
    expires_at: u64,
    /// Complete trusted authority scope before this occurrence has a native
    /// job. The job and job-specific digest are zero here only; Ship SSDB
    /// reconstructs and checks both against the proposed complete lease.
    scope: Binding,
    connection: Uuid,
    connection_revision: u64,
    operation: ReadRequest,
    /// Provisioned by the independent operator, never part of a request.
    access_token: String,
}

impl Intent {
    fn matches(&self, request: &ApprovalRequest, checked: u64) -> bool {
        if self.id.is_nil()
            || !request.valid(checked)
            || self.starts_at > request.lease.issued_at
            || self.expires_at < request.lease.expires_at
            || self.expires_at - self.starts_at > MAX_INTENT_SECONDS
            || self.connection.is_nil()
            || self.connection_revision == 0
            || self.scope.job != Uuid::nil()
            || self.scope.operation_digest != [0; 32]
            || self.access_token.is_empty()
            || self.access_token.len() > MAX_CREDENTIAL
            || !matches!(
                &self.operation,
                ReadRequest::FileStat { .. }
                    | ReadRequest::FileRead {
                        expected_identity: Some(_),
                        ..
                    }
            )
            || matches!(&self.operation,
                ReadRequest::FileRead { expected_identity: Some(id), .. } if id == &[0;32])
        {
            return false;
        }
        let mut scope = request.lease.binding.clone();
        scope.job = Uuid::nil();
        scope.operation_digest = [0; 32];
        self.scope == scope && self.operation == request.operation
    }

    fn fingerprint(&self) -> [u8; 32] {
        // Standard fixed-scope bytes, typed operation bytes, and the secret's
        // digest only. A changed record cannot resume an earlier occurrence.
        let scope = Lease {
            binding: self.scope.clone(),
            nonce: self.id,
            issued_at: self.starts_at,
            expires_at: self.expires_at,
        };
        let mut hash = Sha256::new();
        hash.update(b"arcum-terminal-v4/file-approval-intent/v1\0");
        hash.update(scope.signing_bytes());
        hash.update(self.connection.as_bytes());
        hash.update(self.connection_revision.to_be_bytes());
        // Issuance calls this only after successful exact typed request validation.
        if let Ok(bytes) = self.operation.canonical_bytes() {
            hash.update(Sha256::digest(bytes));
        }
        hash.update(Sha256::digest(self.access_token.as_bytes()));
        hash.finalize().into()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedObservation {
    observation: HostObservation,
    signature: Vec<u8>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BoundIntent {
    fingerprint: [u8; 32],
    lease: Lease,
}

impl BoundIntent {
    fn new(intent: &Intent, lease: &Lease) -> Self {
        Self {
            fingerprint: intent.fingerprint(),
            lease: lease.clone(),
        }
    }
}

struct BindingJournal {
    directory: PathBuf,
    handle: fs::File,
}

impl BindingJournal {
    fn open(path: PathBuf) -> io::Result<Self> {
        if !path.is_absolute() || path.canonicalize()? != path {
            return Err(refused());
        }
        for dir in path.ancestors() {
            let m = fs::symlink_metadata(dir)?;
            if !m.is_dir() || m.mode() & 0o022 != 0 || (m.uid() != 0 && m.uid() != uid()) {
                return Err(refused());
            }
        }
        let m = path.symlink_metadata()?;
        if m.uid() != uid() || m.mode() & 0o077 != 0 {
            return Err(refused());
        }
        let journal = Self {
            handle: fs::File::open(&path)?,
            directory: path,
        };
        journal.check_directory().map_err(|_| refused())?;
        Ok(journal)
    }

    fn check_directory(&self) -> Result<(), DeliveryError> {
        let current = self
            .directory
            .symlink_metadata()
            .map_err(|_| DeliveryError::Signer)?;
        let opened = self.handle.metadata().map_err(|_| DeliveryError::Signer)?;
        if !current.is_dir()
            || current.uid() != uid()
            || current.mode() & 0o077 != 0
            || current.dev() != opened.dev()
            || current.ino() != opened.ino()
        {
            return Err(DeliveryError::Signer);
        }
        Ok(())
    }

    fn path(&self, id: Uuid) -> PathBuf {
        self.directory.join(format!("{id}.json"))
    }

    fn continuing(&self, id: Uuid, bound: &BoundIntent) -> Result<bool, DeliveryError> {
        self.check_directory()?;
        let path = self.path(id);
        match path.symlink_metadata() {
            Ok(_) => {
                let current: BoundIntent =
                    crate::native_runtime::read_private(&path, MAX_RECORD_SIZE)
                        .map_err(|_| DeliveryError::Signer)?;
                if current != *bound {
                    return Err(DeliveryError::Signer);
                }
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(DeliveryError::Signer),
        }
    }

    fn bind(&self, id: Uuid, bound: &BoundIntent) -> Result<(), DeliveryError> {
        if self.continuing(id, bound)? {
            // A previous writer might have failed its final fsync. Retry
            // durability without overwriting the exact bound record.
            let file = crate::native_runtime::open_private(&self.path(id), MAX_RECORD_SIZE)
                .map_err(|_| DeliveryError::Signer)?;
            file.sync_all().map_err(|_| DeliveryError::Signer)?;
        } else {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(self.path(id))
                .map_err(|_| DeliveryError::Signer)?;
            serde_json::to_writer(&mut file, bound).map_err(|_| DeliveryError::Signer)?;
            file.sync_all().map_err(|_| DeliveryError::Signer)?;
        }
        self.handle.sync_all().map_err(|_| DeliveryError::Signer)?;
        self.check_directory()
    }
}

struct Producer<'a> {
    key: Arc<SigningKey>,
    auth: Arc<crate::arcum_auth_identity::ArcumAuth>,
    runtime: tokio::runtime::Handle,
    pin: RoutePin,
    registry: &'a ShipRuntimeRegistry,
    catalog: Catalog<'a>,
    intents: Vec<PathBuf>,
    journal: BindingJournal,
    observation: PathBuf,
}

impl Producer<'_> {
    fn exact_intent(&self, request: &ApprovalRequest) -> Result<Intent, DeliveryError> {
        let mut selected = None;
        let mut ids = HashSet::new();
        let checked = now()?;
        for path in &self.intents {
            // Removal of an individually configured intent revokes it. All
            // malformed records fail closed instead of becoming defaults.
            let intent: Intent = match crate::native_runtime::read_private(path, MAX_RECORD_SIZE) {
                Ok(row) => row,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => return Err(DeliveryError::Signer),
            };
            if !ids.insert(intent.id) {
                return Err(DeliveryError::Signer);
            }
            if intent.matches(request, checked) && selected.replace(intent).is_some() {
                return Err(DeliveryError::Signer);
            }
        }
        selected.ok_or(DeliveryError::Signer)
    }

    fn issue(&self, request: &ApprovalRequest) -> Result<ApprovalReply, DeliveryError> {
        let intent = self.exact_intent(request)?;
        let lease = &request.lease;
        let bound = BoundIntent::new(&intent, lease);
        let continuing = self.journal.continuing(intent.id, &bound)?;

        // Neither the presented actor UUID nor an incoming credential is
        // used to establish identity. This real configured service also
        // validates OAuth client, audience/scope, tenant and active account.
        let account = self
            .runtime
            .block_on(self.auth.authenticate(&intent.access_token))
            .map_err(|_| DeliveryError::Signer)?;
        if account.user() != intent.scope.actor || lease.expires_at > account.expires() {
            return Err(DeliveryError::Signer);
        }
        let context = self.registry.select_member(account.user())?;
        let checked = now()?;
        let SignedObservation {
            observation,
            signature,
        } = crate::native_runtime::read_private(&self.observation, MAX_RECORD_SIZE)
            .map_err(|_| DeliveryError::Signer)?;
        let signature = signature.try_into().map_err(|_| DeliveryError::Signer)?;
        let p = &self.pin;
        if observation.id.is_nil()
            || intent.scope.ship != p.resource.ship_id
            || intent.scope.resource != p.resource.id
            || intent.scope.resource_revision != p.resource.revision
            || observation.ship != p.resource.ship_id
            || observation.resource != p.resource.id
            || observation.connector != p.connector
            || observation.generation != p.generation
            || observation.host_identity != p.independent_host
            || observation.observed_at > checked
            || checked - observation.observed_at > 5
            || lease.expires_at > observation.expires
        {
            return Err(DeliveryError::Signer);
        }
        arcum_domain::verify_execution_outcome(
            &p.observation_key,
            &observation_bytes(&observation),
            &signature,
        )
        .map_err(|_| DeliveryError::Signer)?;
        let resolved = self.registry.resolve_operation(
            &context,
            &self.catalog,
            &ReadQuery {
                resource: intent.scope.resource,
                tool: intent.scope.tool,
                grant: intent.scope.grant,
                job: lease.binding.job,
                operation: &intent.operation,
                observation: &observation,
                observation_signature: &signature,
                independent_host_identity: p.independent_host,
                allocation: None,
                now: checked,
            },
        )?;
        let authority = resolved.revalidate_member_file_approval(
            &context,
            lease,
            (intent.connection, intent.connection_revision),
            continuing,
        )?;
        if authority.issuer_public_key != p.issuer_key || self.exact_intent(request)? != intent {
            return Err(DeliveryError::Signer);
        }
        // A crash, timeout or uncertain reply never frees the intent for a
        // new job. For retries only the original lease can be endorsed.
        self.journal.bind(intent.id, &bound)?;
        if self.exact_intent(request)? != intent {
            return Err(DeliveryError::Signer);
        }
        let expires_at = lease.expires_at;
        let bytes = request.signing_bytes(expires_at, &intent.access_token, now()?)?;
        let signature = arcum_domain::sign_connector(&self.key, &bytes).to_vec();
        Ok(ApprovalReply::Allow {
            expires_at,
            access_token: intent.access_token,
            signature,
        })
    }

    fn serve(
        &self,
        stream: UnixStream,
        owner_uid: u32,
        owner_pid: NonZeroU32,
    ) -> Result<(), DeliveryError> {
        let peer =
            rustix::net::sockopt::socket_peercred(&stream).map_err(|_| DeliveryError::Transport)?;
        if peer.uid.as_raw() != owner_uid
            || u32::try_from(peer.pid.as_raw_pid()).ok() != Some(owner_pid.get())
        {
            return Err(DeliveryError::Transport);
        }
        let mut wire = Wire::new(stream);
        let request: ApprovalRequest = wire.receive()?;
        match self.issue(&request) {
            Ok(reply) => wire.send(&reply),
            Err(err) => {
                let _ = wire.send(&ApprovalReply::Refuse);
                Err(err)
            }
        }
    }
}

/// Deployment command. It cannot mint member tokens or observer evidence.
pub fn serve(path: &Path) -> io::Result<()> {
    let cfg: Config = crate::native_runtime::read_private(path, 262_144)?;
    if !independent_peer(uid(), cfg.file_owner_uid)
        || cfg.file_owner_uid == u32::MAX
        || i32::try_from(cfg.file_owner_pid.get()).is_err()
        || cfg.file_owner_pid.get() == std::process::id()
        || cfg.route.scope.purpose != Purpose::TenantAuthority
        || cfg.types.is_empty()
        || cfg.types.len() > 128
        || cfg.relations.len() > 256
        || cfg.tools.len() > 256
        || cfg.issuers.len() > 32
        || cfg.intents.is_empty()
        || cfg.intents.len() > MAX_INTENTS
        || cfg.intents.iter().collect::<HashSet<_>>().len() != cfg.intents.len()
    {
        return Err(refused());
    }
    let scope = cfg.route.scope;
    let pin = cfg.pin.route(scope.tenant)?;
    let keys = [
        pin.observation_key,
        pin.issuer_key,
        pin.dispatch_key,
        cfg.approval_key,
    ];
    if keys.contains(&[0; 32]) || keys.iter().collect::<HashSet<_>>().len() != keys.len() {
        return Err(refused());
    }
    let key = checked_key(&cfg.approval_key_file, &cfg.approval_key)?;
    let types: HashSet<_> = cfg.types.into_iter().collect();
    let relations: HashSet<_> = cfg
        .relations
        .into_iter()
        .map(|r| RelationRule {
            source: r.source,
            target: r.target,
            kind: r.kind,
        })
        .collect();
    if !types.contains(&pin.resource.resource_type)
        || relations
            .iter()
            .any(|r| !types.contains(&r.source) || !types.contains(&r.target))
        || cfg.tools.iter().any(|t| !types.contains(&t.resource_type))
        || cfg.issuers.iter().any(|i| i.ship != scope.tenant)
    {
        return Err(refused());
    }
    let journal = BindingJournal::open(cfg.intent_bindings)?;
    let routes = RouteRegistry::validate(vec![cfg.route]).map_err(|_| refused())?;
    let _ = crate::native_runtime::open_private(&cfg.connection, MAX_RECORD_SIZE)?;
    let registry =
        ShipRuntimeRegistry::open(&routes, scope, &cfg.connection).map_err(|_| refused())?;
    pin.verify_registry(&registry, &[Capability::FilesRead])
        .map_err(|_| refused())?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()?;
    let auth_config: crate::arcum_auth_identity::Config =
        crate::native_runtime::read_private(&cfg.auth_config, MAX_RECORD_SIZE)?;
    if !auth_config.has_oauth_client() {
        return Err(refused());
    }
    let auth = crate::arcum_auth_identity::ArcumAuth::configured(
        auth_config,
        scope.tenant,
        String::new(),
    )?;
    let producer = Producer {
        key,
        auth,
        runtime: runtime.handle().clone(),
        pin,
        registry: &registry,
        catalog: Catalog {
            types: &types,
            relations: &relations,
            tools: &cfg.tools,
            issuers: &cfg.issuers,
        },
        intents: cfg.intents,
        journal,
        observation: cfg.observation,
    };
    let (listener, _guard) = bind(&cfg.socket)?;
    for stream in listener.incoming() {
        if producer
            .serve(stream?, cfg.file_owner_uid, cfg.file_owner_pid)
            .is_err()
        {
            eprintln!("independent file operation approval refused");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    fn fixture() -> (Intent, ApprovalRequest) {
        let request = super::super::tests::fixture();
        let mut scope = request.lease.binding.clone();
        scope.job = Uuid::nil();
        scope.operation_digest = [0; 32];
        let intent = Intent {
            id: Uuid::new_v4(),
            starts_at: 95,
            expires_at: 125,
            scope,
            connection: Uuid::new_v4(),
            connection_revision: 1,
            operation: request.operation.clone(),
            access_token: "only-an-inert-fixture".into(),
        };
        (intent, request)
    }

    #[test]
    fn independently_provisioned_intent_is_exact_for_actor_scope_typed_bytes_and_time() {
        let (intent, mut request) = fixture();
        assert!(intent.matches(&request, 102));
        request.lease.binding.actor = Uuid::new_v4();
        assert!(!intent.matches(&request, 102));
        request.lease.binding.actor = intent.scope.actor;
        request.lease.binding.connector_generation += 1;
        assert!(!intent.matches(&request, 102));
        let (intent, mut request) = fixture();
        if let ReadRequest::FileRead {
            ref mut expected_identity,
            ..
        } = request.operation
        {
            *expected_identity = Some([8; 32]);
        }
        assert!(!intent.matches(&request, 102));
        let (mut intent, mut request) = fixture();
        assert!(!intent.matches(&request, 120));
        request.lease.expires_at = 126;
        assert!(!intent.matches(&request, 102));
        if let ReadRequest::FileRead {
            ref mut expected_identity,
            ..
        } = request.operation
        {
            *expected_identity = None;
        }
        intent.operation = request.operation.clone();
        intent.expires_at = 130;
        assert!(!intent.matches(&request, 102));
        let (_, request) = fixture();
        let mut value = serde_json::to_value(request).unwrap();
        value["access_token"] = "request-cannot-supply-a-token".into();
        assert!(serde_json::from_value::<ApprovalRequest>(value).is_err());
    }

    #[test]
    fn binding_survives_restart_and_refuses_substitution_or_partial_record() {
        struct TestDir(PathBuf);
        impl Drop for TestDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        // The production protected-file helper intentionally rejects the
        // public /tmp ancestor, so use a private local test directory.
        let working = std::env::current_dir().unwrap().canonicalize().unwrap();
        let dir = TestDir(working.join(format!(".approval-test-{}", Uuid::new_v4())));
        fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
        let (mut intent, mut request) = fixture();
        let bound = BoundIntent::new(&intent, &request.lease);
        {
            let journal = BindingJournal::open(dir.0.clone()).unwrap();
            assert!(!journal.continuing(intent.id, &bound).unwrap());
            journal.bind(intent.id, &bound).unwrap();
        }
        let reopened = BindingJournal::open(dir.0.clone()).unwrap();
        assert!(reopened.continuing(intent.id, &bound).unwrap());
        request.challenge = Uuid::new_v4();
        assert!(reopened
            .continuing(intent.id, &BoundIntent::new(&intent, &request.lease))
            .unwrap());
        request.lease.nonce = Uuid::new_v4();
        assert!(reopened
            .bind(intent.id, &BoundIntent::new(&intent, &request.lease))
            .is_err());
        intent.access_token.push('X');
        assert!(reopened
            .bind(intent.id, &BoundIntent::new(&intent, &bound.lease))
            .is_err());
        let broken = Uuid::new_v4();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(reopened.path(broken))
            .unwrap();
        assert!(reopened.bind(broken, &bound).is_err());
        let moved = TestDir(dir.0.with_extension("moved"));
        fs::rename(&dir.0, &moved.0).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
        assert!(reopened.bind(intent.id, &bound).is_err());
    }
}
