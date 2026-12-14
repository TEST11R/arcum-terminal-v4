//! One-shot connector worker on an already authenticated confidential stream.
//! The current authority loader and the device signing key remain in trusted
//! local custody. The wire can never install new authority or choose roots.
use crate::typed_read::{self, ReadError, ReadPin};
use arcum_domain::{
    common_authority::{Connection, ExecutionPolicy, Tool},
    execution_authority::CurrentAuthority,
    inventory::InventoryResource,
    read_wire::{self, Receipt, ResultState, SignedReply},
    typed_read::{ReadDispatch, ReadTool},
};
use std::{
    io::{Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

pub struct LocalAuthority {
    pub authority: CurrentAuthority,
    pub resource: InventoryResource,
    pub tool: Tool,
    pub qualified_tool: ReadTool,
    pub connection: Connection,
    pub policy: ExecutionPolicy,
    pub dispatch_public_key: [u8; 32],
    pub dispatch_key_expires: u64,
    pub checked_at: u64,
}
/// Fixed independently provisioned device pin. Never select from wire input.
pub struct Device<'a> {
    pub ship: Uuid,
    pub resource: Uuid,
    pub connector: Uuid,
    pub generation: u64,
    pub host_identity: [u8; 32],
    pub public_key: [u8; 32],
    pub journal: &'a Path,
    pub file_root: Option<&'a Path>,
    pub write_root: Option<&'a Path>,
}
pub trait AuthorityLoader {
    /// Return fresh scoped authority for this exact dispatch; fail closed if
    /// the control authority cannot be reached or a grant has changed.
    fn load(
        &mut self,
        dispatch: &ReadDispatch,
        lease_signature: &[u8; 64],
        dispatch_signature: &[u8; 64],
    ) -> Result<LocalAuthority, WorkerError>;
}
pub trait DeviceSigner {
    fn sign(&mut self, message: &[u8]) -> Result<[u8; 64], WorkerError>;
}
#[derive(Debug)]
pub enum WorkerError {
    Wire,
    Authority,
    Operation(ReadError),
    Signature,
    Clock,
}
fn now() -> Result<u64, WorkerError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| WorkerError::Clock)
}
/// One request per stream; callers configure transport deadlines. An error
/// after dispatch does not send a fabricated terminal receipt. A lost reply
/// must be treated as an uncertain result, never automatic re-execution.
pub fn serve_one(
    stream: &mut (impl Read + Write),
    device: &Device<'_>,
    loader: &mut impl AuthorityLoader,
    signer: &mut impl DeviceSigner,
) -> Result<Receipt, WorkerError> {
    let request = read_wire::receive_dispatch(stream).map_err(|_| WorkerError::Wire)?;
    let (lease_sig, dispatch_sig) = request.signatures().map_err(|_| WorkerError::Wire)?;
    let d = &request.dispatch;
    let b = &d.lease.binding;
    if b.ship != device.ship
        || b.resource != device.resource
        || b.connector != device.connector
        || b.connector_generation != device.generation
        || device.public_key == [0; 32]
    {
        return Err(WorkerError::Authority);
    }
    let local = loader.load(d, &lease_sig, &dispatch_sig)?;
    let pin = ReadPin {
        authority: &local.authority,
        resource: &local.resource,
        tool: &local.tool,
        qualified_tool: &local.qualified_tool,
        connection: &local.connection,
        policy: &local.policy,
        dispatch_public_key: local.dispatch_public_key,
        dispatch_key_expires: local.dispatch_key_expires,
        checked_at: local.checked_at,
        local_ship: device.ship,
        local_resource: device.resource,
        local_connector: device.connector,
        local_generation: device.generation,
        local_host_identity: device.host_identity,
    };
    let mut result = typed_read::execute_operation(
        d,
        &lease_sig,
        &dispatch_sig,
        &pin,
        device.journal,
        device.file_root,
        device.write_root,
        &request.payload,
    )
    .map_err(WorkerError::Operation)?;
    if matches!(
        d.operation,
        arcum_domain::typed_read::ReadRequest::ServerDescribe { .. }
    ) {
        let details: arcum_domain::server::ServerDetails = serde_json::from_slice(&result.bytes)
            .map_err(|_| WorkerError::Operation(ReadError::Io))?;
        let sig = signer.sign(&details.signing_bytes().ok_or(WorkerError::Authority)?)?;
        let evidence = arcum_domain::server::SignedServerDetails {
            details,
            signature: sig.to_vec(),
        };
        if !evidence.verify(&device.public_key) {
            return Err(WorkerError::Signature);
        }
        result.bytes = serde_json::to_vec(&evidence).map_err(|_| WorkerError::Wire)?;
        result.digest = arcum_domain::execution_authority::operation_digest(&result.bytes);
    }
    let receipt = Receipt::new(d, ResultState::Succeeded, &result.bytes, now()?)
        .map_err(|_| WorkerError::Clock)?;
    if receipt.job != result.job
        || receipt.nonce != result.nonce
        || receipt.output_digest != result.digest
    {
        return Err(WorkerError::Operation(ReadError::Denied));
    }
    let receipt_sig = signer.sign(&receipt.signing_bytes())?;
    let outcome_sig = signer.sign(&receipt.outcome_signing_bytes())?;
    let reply = SignedReply {
        receipt: receipt.clone(),
        output: result.bytes,
        receipt_signature: receipt_sig.to_vec(),
        outcome_signature: outcome_sig.to_vec(),
    };
    reply
        .verify(d, &device.public_key, now()?)
        .map_err(|_| WorkerError::Signature)?;
    read_wire::send_reply(stream, &reply).map_err(|_| WorkerError::Wire)?;
    Ok(receipt)
}
/// Separate local processes can use a protected Unix socket. Its peer UID
/// must match provisioned custody, and the listener's parent directory must
/// already be protected by the installer. This is not an Internet listener.
pub fn serve_unix(
    stream: &mut std::os::unix::net::UnixStream,
    expected_uid: u32,
    device: &Device<'_>,
    loader: &mut impl AuthorityLoader,
    signer: &mut impl DeviceSigner,
) -> Result<Receipt, WorkerError> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() || cred.uid != expected_uid {
        return Err(WorkerError::Authority);
    }
    let timeout = Some(std::time::Duration::from_secs(10));
    stream
        .set_read_timeout(timeout)
        .map_err(|_| WorkerError::Wire)?;
    stream
        .set_write_timeout(timeout)
        .map_err(|_| WorkerError::Wire)?;
    serve_one(stream, device, loader, signer)
}

#[cfg(all(test, target_os = "linux"))]
mod signed_file_fixture {
    use super::*;
    use arcum_domain::{
        common_authority::request_digest,
        execution_authority::{Actor, Binding, Capability, Lease, Mode},
        inventory::ResourceType,
        typed_read::{OperationKind, ReadRequest},
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::{
        fs,
        os::unix::{fs::DirBuilderExt, net::UnixStream},
        time::Duration,
    };

    // This operator-provisioned disposable authority never derives permission
    // from the wire. The worker must match the exact independently pinned grant.
    struct Fixed(Option<AttestedLocalAuthority>);
    impl AuthorityProofSource for Fixed {
        fn fetch_proof(
            &mut self,
            _: &ReadDispatch,
            _: &[u8; 64],
            _: &[u8; 64],
        ) -> Result<AttestedLocalAuthority, WorkerError> {
            self.0.take().ok_or(WorkerError::Authority)
        }
    }
    struct DeviceKey(SigningKey);
    impl DeviceSigner for DeviceKey {
        fn sign(&mut self, input: &[u8]) -> Result<[u8; 64], WorkerError> {
            Ok(self.0.sign(input).to_bytes())
        }
    }

    #[test]
    #[ignore = "run with the unprivileged connector account and a disposable RAM root"]
    fn lists_actual_private_directory_with_exact_signed_dispatch() {
        let uid = unsafe { libc::geteuid() };
        assert_ne!(uid, 0);
        let path = std::env::temp_dir().join(format!("arcum-read-worker-{}", Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());
        let root = path.join("files");
        let journal = path.join("journal");
        for d in [&root, &journal] {
            fs::DirBuilder::new().mode(0o700).create(d).unwrap();
        }
        fs::write(root.join("sample.txt"), b"actual lab file").unwrap();
        let id = Uuid::new_v4;
        let ship = id();
        let connector = id();
        let resource = InventoryResource {
            id: id(),
            ship_id: ship,
            revision: 2,
            name: "lab connector".into(),
            resource_type: ResourceType {
                id: "server".into(),
                version: 1,
            },
        };
        let host = [18; 32];
        let tool = Tool {
            id: id(),
            resource_type: resource.resource_type.clone(),
            version: 1,
            adapter: id(),
            adapter_version: 1,
            capability: Capability::FilesRead,
            active: true,
        };
        let qualified_tool = ReadTool {
            id: tool.id,
            resource_type: tool.resource_type.clone(),
            version: tool.version,
            adapter: tool.adapter,
            adapter_version: tool.adapter_version,
            kind: OperationKind::DirectoryList,
            active: true,
        };
        let connection = Connection {
            id: id(),
            ship,
            resource: resource.id,
            connector,
            generation: 1,
            host_identity: host,
            observed_host_identity: host,
            allocation: None,
            revision: 1,
            active: true,
        };
        let policy = ExecutionPolicy {
            ship,
            resource: resource.id,
            capability: Capability::FilesRead,
            revision: 1,
            policy_revision: 1,
            max_lease_seconds: 20,
            concurrency_limit: 1,
            maintenance_allowed: false,
            active: true,
        };
        let issuer = arcum_domain::generate_connector_key();
        let dispatcher = arcum_domain::generate_connector_key();
        let attestor = arcum_domain::generate_connector_key();
        let mut keyed = DeviceKey(arcum_domain::generate_connector_key());
        let t = now().unwrap();
        let operation = ReadRequest::DirectoryList {
            path: None,
            max_entries: 8,
        };
        let (grant, job) = (id(), id());
        let binding = Binding {
            ship,
            actor_kind: Actor::Member,
            actor: id(),
            membership_or_delegation: id(),
            authority_revision: 1,
            grant,
            grant_revision: 1,
            policy_revision: 1,
            resource: resource.id,
            resource_revision: resource.revision,
            connector,
            connector_generation: 1,
            issuer: id(),
            issuer_generation: 1,
            tool: tool.id,
            tool_version: 1,
            adapter: tool.adapter,
            adapter_version: 1,
            capability: Capability::FilesRead,
            operation_digest: request_digest(
                &resource,
                &tool,
                &connection,
                &policy,
                grant,
                job,
                &operation.canonical_bytes().unwrap(),
            ),
            job,
        };
        let lease = Lease {
            binding: binding.clone(),
            nonce: id(),
            issued_at: t,
            expires_at: t + 15,
        };
        let dispatch = ReadDispatch {
            lease,
            operation,
            request: id(),
            job_revision: 2,
            claimed_at: t,
        };
        let signed = read_wire::SignedDispatch {
            lease_signature: issuer
                .sign(&dispatch.lease.signing_bytes())
                .to_bytes()
                .to_vec(),
            dispatch_signature: dispatcher
                .sign(&dispatch.signing_bytes().unwrap())
                .to_bytes()
                .to_vec(),
            dispatch: dispatch.clone(),
            payload: Vec::new(),
        };
        let device = Device {
            ship,
            resource: resource.id,
            connector,
            generation: 1,
            host_identity: host,
            public_key: keyed.0.verifying_key().to_bytes(),
            journal: &journal,
            file_root: Some(&root),
            write_root: None,
        };
        let mk_authority = || LocalAuthority {
            authority: CurrentAuthority {
                binding: binding.clone(),
                issuer_public_key: issuer.verifying_key().to_bytes(),
                active: true,
                mode: Mode::Ready,
                read_only: true,
                maintenance_allowed: false,
                valid_until: t + 20,
                max_lease_seconds: 20,
            },
            resource: resource.clone(),
            tool: tool.clone(),
            qualified_tool: qualified_tool.clone(),
            connection: connection.clone(),
            policy: policy.clone(),
            dispatch_public_key: dispatcher.verifying_key().to_bytes(),
            dispatch_key_expires: t + 20,
            checked_at: now().unwrap(),
        };

        let run = |request: &read_wire::SignedDispatch,
                   keyed: &mut DeviceKey,
                   tamper: bool|
         -> Result<read_wire::SignedReply, WorkerError> {
            let (mut bridge, mut worker) = UnixStream::pair().unwrap();
            bridge
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            read_wire::send_dispatch(&mut bridge, request).unwrap();
            let mut p = AttestedLocalAuthority {
                material: mk_authority(),
                expires_at: now().unwrap() + 4,
                signature: [0; 64],
            };
            p.signature = attestor
                .sign(&p.signing_bytes(&dispatch).unwrap())
                .to_bytes();
            if tamper {
                // Change authenticated context without changing the lease.
                p.material.authority.read_only = false;
            }
            let mut loader = AttestedAuthorityLoader::new(
                Fixed(Some(p)),
                attestor.verifying_key().to_bytes(),
                device.public_key,
            )?;
            serve_unix(&mut worker, uid, &device, &mut loader, keyed)?;
            Ok(read_wire::receive_reply(&mut bridge).unwrap())
        };
        let mut forged = signed.clone();
        forged.dispatch_signature[0] ^= 1;
        assert!(run(&forged, &mut keyed, false).is_err());
        assert!(matches!(
            run(&signed, &mut keyed, true),
            Err(WorkerError::Signature)
        ));
        let reply = run(&signed, &mut keyed, false).unwrap();
        reply
            .verify(&dispatch, &device.public_key, now().unwrap())
            .unwrap();
        let listing: serde_json::Value = serde_json::from_slice(&reply.output).unwrap();
        assert_eq!(
            listing["entries"],
            serde_json::json!([{"name":"sample.txt","kind":"file"}])
        );
        assert!(run(&signed, &mut keyed, false).is_err());
    }
    #[cfg(feature = "horizon-lab")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires unprivileged account and isolated laboratory ANP identities"]
    async fn horizon_stream_lists_real_private_directory_with_signed_authority() {
        assert_ne!(unsafe { libc::geteuid() }, 0);
        use mh_anp::{pinned::{DraftIdentity, TlsCredentials}, ApplicationClient, ApplicationRoute, ApplicationServer};
        use std::sync::Arc;
        let dir = std::path::PathBuf::from(std::env::var_os("MH_ANP_FIXTURE").unwrap());
        let identity = |role: &str| Arc::new(DraftIdentity::open_local(
            &dir.join(role), std::fs::File::open(dir.join(format!("{role}.pass"))).unwrap()
        ).unwrap());
        let tls = |role: &str| TlsCredentials::from_private_directory(&dir.join(role).join("tls")).unwrap();
        let client_id = identity("client");
        let server_id = identity("server");
        let client_pin = client_id.pin();
        let server_pin = server_id.pin();
        let server = ApplicationServer::bind("127.0.0.1:0".parse().unwrap(), tls("server"), server_id, client_pin).unwrap();
        let client = ApplicationClient::new("127.0.0.1:0".parse().unwrap(),
            server.local_addr().unwrap(), "localhost".into(), tls("client"), client_id, server_pin).unwrap();
        let (incoming, outgoing) = tokio::join!(server.accept(), client.connect());
        let (mut incoming, mut outgoing) = (incoming.unwrap(), outgoing.unwrap());
        let path = std::env::temp_dir().join(format!("arcum-read-worker-{}", Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());
        let root = path.join("files");
        let journal = path.join("journal");
        for d in [&root, &journal] {
            fs::DirBuilder::new().mode(0o700).create(d).unwrap();
        }
        fs::write(root.join("sample.txt"), b"actual lab file").unwrap();
        let id = Uuid::new_v4;
        let ship = id();
        let connector = id();
        let resource = InventoryResource {
            id: id(),
            ship_id: ship,
            revision: 2,
            name: "lab connector".into(),
            resource_type: ResourceType {
                id: "server".into(),
                version: 1,
            },
        };
        let host = [18; 32];
        let tool = Tool {
            id: id(),
            resource_type: resource.resource_type.clone(),
            version: 1,
            adapter: id(),
            adapter_version: 1,
            capability: Capability::FilesRead,
            active: true,
        };
        let qualified_tool = ReadTool {
            id: tool.id,
            resource_type: tool.resource_type.clone(),
            version: tool.version,
            adapter: tool.adapter,
            adapter_version: tool.adapter_version,
            kind: OperationKind::DirectoryList,
            active: true,
        };
        let connection = Connection {
            id: id(),
            ship,
            resource: resource.id,
            connector,
            generation: 1,
            host_identity: host,
            observed_host_identity: host,
            allocation: None,
            revision: 1,
            active: true,
        };
        let policy = ExecutionPolicy {
            ship,
            resource: resource.id,
            capability: Capability::FilesRead,
            revision: 1,
            policy_revision: 1,
            max_lease_seconds: 20,
            concurrency_limit: 1,
            maintenance_allowed: false,
            active: true,
        };
        let issuer = arcum_domain::generate_connector_key();
        let dispatcher = arcum_domain::generate_connector_key();
        let attestor = arcum_domain::generate_connector_key();
        let keyed = DeviceKey(arcum_domain::generate_connector_key());
        let t = now().unwrap();
        let operation = ReadRequest::DirectoryList {
            path: None,
            max_entries: 8,
        };
        let (grant, job) = (id(), id());
        let binding = Binding {
            ship,
            actor_kind: Actor::Member,
            actor: id(),
            membership_or_delegation: id(),
            authority_revision: 1,
            grant,
            grant_revision: 1,
            policy_revision: 1,
            resource: resource.id,
            resource_revision: resource.revision,
            connector,
            connector_generation: 1,
            issuer: id(),
            issuer_generation: 1,
            tool: tool.id,
            tool_version: 1,
            adapter: tool.adapter,
            adapter_version: 1,
            capability: Capability::FilesRead,
            operation_digest: request_digest(
                &resource,
                &tool,
                &connection,
                &policy,
                grant,
                job,
                &operation.canonical_bytes().unwrap(),
            ),
            job,
        };
        let lease = Lease {
            binding: binding.clone(),
            nonce: id(),
            issued_at: t,
            expires_at: t + 15,
        };
        let dispatch = ReadDispatch {
            lease,
            operation,
            request: id(),
            job_revision: 2,
            claimed_at: t,
        };
        let signed = read_wire::SignedDispatch {
            lease_signature: issuer
                .sign(&dispatch.lease.signing_bytes())
                .to_bytes()
                .to_vec(),
            dispatch_signature: dispatcher
                .sign(&dispatch.signing_bytes().unwrap())
                .to_bytes()
                .to_vec(),
            dispatch: dispatch.clone(),
            payload: Vec::new(),
        };
        let device = crate::horizon_file::FileDevice {
            ship,
            resource: resource.id,
            connector,
            generation: 1,
            host_identity: host,
            public_key: keyed.0.verifying_key().to_bytes(),
            journal: journal.clone(),
            file_root: Some(root.clone()),
            write_root: None,
        };
        let mk_authority = || LocalAuthority {
            authority: CurrentAuthority {
                binding: binding.clone(),
                issuer_public_key: issuer.verifying_key().to_bytes(),
                active: true,
                mode: Mode::Ready,
                read_only: true,
                maintenance_allowed: false,
                valid_until: t + 20,
                max_lease_seconds: 20,
            },
            resource: resource.clone(),
            tool: tool.clone(),
            qualified_tool: qualified_tool.clone(),
            connection: connection.clone(),
            policy: policy.clone(),
            dispatch_public_key: dispatcher.verifying_key().to_bytes(),
            dispatch_key_expires: t + 20,
            checked_at: now().unwrap(),
        };

        let mut proof = AttestedLocalAuthority {
            material: mk_authority(),
            expires_at: now().unwrap() + 4,
            signature: [0; 64],
        };
        proof.signature = attestor.sign(&proof.signing_bytes(&dispatch).unwrap()).to_bytes();
        let loader = AttestedAuthorityLoader::new(Fixed(Some(proof)),
            attestor.verifying_key().to_bytes(), device.public_key).unwrap();
        let device_key = device.public_key;
        let nonce = dispatch.lease.nonce;
        let expires = dispatch.lease.expires_at;
        let route = ApplicationRoute::new("terminal".into(), "file".into(),
            connector.simple().to_string(), *nonce.as_bytes()).unwrap();
        let mut bytes = Vec::new();
        read_wire::send_dispatch(&mut bytes, &signed).unwrap();
        let send = async {
            let mut stream = outgoing.open_stream(&route, bytes.len(), 262144).await.unwrap();
            stream.split().0.write(&bytes).await.unwrap();
            stream.split().0.finish().unwrap();
            let mut response = Vec::new();
            let mut chunk = [0; 8192];
            while let Some(n) = stream.split().1.read(&mut chunk).await.unwrap() {
                response.extend_from_slice(&chunk[..n]);
            }
            let mut input = response.as_slice();
            let reply = read_wire::receive_reply(&mut input).unwrap();
            assert!(input.is_empty());
            reply.verify(&dispatch, &device_key, now().unwrap()).unwrap();
            stream.complete().await.unwrap();
            reply
        };
        let receive = crate::horizon_file::serve_once(&mut incoming, device, nonce, expires, loader, keyed);
        let (served, reply) = tokio::join!(receive, send);
        served.expect("authorized worker must finish");
        let listing: serde_json::Value = serde_json::from_slice(&reply.output).unwrap();
        assert_eq!(listing["entries"], serde_json::json!([{"name":"sample.txt","kind":"file"}]));
    }


}

/// Short-lived current-authority evidence received through a provisioned
/// authority service—not a field of an untrusted job or Browser request.
/// The lease signer, dispatch signer and authority attestor are different keys.
pub struct AttestedLocalAuthority {
    pub material: LocalAuthority,
    pub expires_at: u64,
    pub signature: [u8; 64],
}

impl AttestedLocalAuthority {
    /// Fixed domain and length delimiters cover the exact dispatch (including
    /// its full binding), plus all independent material the worker consumes.
    pub fn signing_bytes(&self, d: &ReadDispatch) -> Result<Vec<u8>, WorkerError> {
        let a = &self.material;
        if a.authority.binding != d.lease.binding {
            return Err(WorkerError::Authority);
        }
        let frame = d.signing_bytes().map_err(|_| WorkerError::Authority)?;
        // These deny-unknown-fields records have fixed member order and no
        // unordered maps. Both provider and worker use this versioned encoder.
        let pins = serde_json::to_vec(&(
            &a.resource,
            &a.tool,
            &a.qualified_tool,
            &a.connection,
            &a.policy,
        ))
        .map_err(|_| WorkerError::Authority)?;
        let mut b = b"arcum-v4/connector-authority-proof/v1\0".to_vec();
        for piece in [&frame, &pins] {
            b.extend_from_slice(
                &u32::try_from(piece.len())
                    .map_err(|_| WorkerError::Authority)?
                    .to_be_bytes(),
            );
            b.extend_from_slice(piece);
        }
        for v in [
            a.checked_at,
            self.expires_at,
            a.authority.valid_until,
            a.authority.max_lease_seconds,
            a.dispatch_key_expires,
        ] {
            b.extend_from_slice(&v.to_be_bytes());
        }
        b.extend_from_slice(&a.authority.issuer_public_key);
        b.extend_from_slice(&a.dispatch_public_key);
        use arcum_domain::execution_authority::Mode;
        b.push(match a.authority.mode {
            Mode::Ready => 1,
            Mode::Locked => 2,
            Mode::Maintenance => 3,
        });
        b.push(u8::from(a.authority.active));
        b.push(u8::from(a.authority.read_only));
        b.push(u8::from(a.authority.maintenance_allowed));
        Ok(b)
    }
}

pub trait AuthorityProofSource {
    /// Fetch from a trusted provisioned attestor independently of the job
    /// transport. Implementations must bound I/O and fail closed on outage.
    fn fetch_proof(
        &mut self,
        dispatch: &ReadDispatch,
        lease_signature: &[u8; 64],
        dispatch_signature: &[u8; 64],
    ) -> Result<AttestedLocalAuthority, WorkerError>;
}

pub struct AttestedAuthorityLoader<S> {
    source: S,
    attestor_key: [u8; 32],
    device_key: [u8; 32],
}

impl<S: AuthorityProofSource> AttestedAuthorityLoader<S> {
    pub(crate) fn device_key(&self) -> [u8; 32] {
        self.device_key
    }
    pub fn new(
        source: S,
        attestor_key: [u8; 32],
        device_key: [u8; 32],
    ) -> Result<Self, WorkerError> {
        if attestor_key == [0; 32] || device_key == [0; 32] || attestor_key == device_key {
            return Err(WorkerError::Authority);
        }
        Ok(Self {
            source,
            attestor_key,
            device_key,
        })
    }
}

impl<S: AuthorityProofSource> AuthorityLoader for AttestedAuthorityLoader<S> {
    fn load(
        &mut self,
        dispatch: &ReadDispatch,
        lease_signature: &[u8; 64],
        dispatch_signature: &[u8; 64],
    ) -> Result<LocalAuthority, WorkerError> {
        let p = self
            .source
            .fetch_proof(dispatch, lease_signature, dispatch_signature)?;
        let a = &p.material;
        let t = now()?;
        if a.checked_at > t
            || t >= p.expires_at
            || p.expires_at > a.checked_at.saturating_add(5)
            || p.expires_at > dispatch.lease.expires_at
            || p.expires_at > a.authority.valid_until
            || p.expires_at > a.dispatch_key_expires
            || a.authority.issuer_public_key == a.dispatch_public_key
            || [a.authority.issuer_public_key, a.dispatch_public_key]
                .iter()
                .any(|k| *k == [0; 32] || *k == self.attestor_key || *k == self.device_key)
        {
            return Err(WorkerError::Authority);
        }
        let bytes = p.signing_bytes(dispatch)?;
        arcum_domain::verify_execution_outcome(&self.attestor_key, &bytes, &p.signature)
            .map_err(|_| WorkerError::Signature)?;
        Ok(p.material)
    }
}
