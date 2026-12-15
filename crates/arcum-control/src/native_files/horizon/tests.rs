use super::*;
use crate::{
    native_files::unix_runtime::{
        AuthorityMaterial, FileAuthorityProvider, RoutePin, ScopedUnixFileRuntime,
    },
    native_peer_channel::UnixPeerRoute,
};
use arcum_domain::{
    execution_authority::{Actor, Binding, Capability, Lease},
    inventory::ResourceType,
    read_wire::{self, Receipt, ResultState, SignedDispatch, SignedReply},
    typed_read::{ReadDispatch, ReadRequest},
};
use ed25519_dalek::{Signer, SigningKey};
use mh_anp::{
    pinned::{DraftIdentity, TlsCredentials},
    ApplicationClient, ApplicationGrant, ApplicationRoute, ApplicationServer,
};
use std::{io::Write, path::PathBuf};

struct UnavailableAuthority;

impl FileAuthorityProvider for UnavailableAuthority {
    fn fresh(&self, _: &InventoryResource) -> Result<AuthorityMaterial, DeliveryError> {
        Err(DeliveryError::Signer)
    }
}

fn file_fixture(
    device_key: [u8; 32],
) -> (InventoryResource, Uuid, u64, ScopedUnixFileRuntime) {
    let resource = InventoryResource {
        id: Uuid::new_v4(),
        ship_id: Uuid::new_v4(),
        resource_type: ResourceType {
            id: "server".into(),
            version: 1,
        },
        name: "lab".into(),
        revision: 1,
    };
    let connector = Uuid::new_v4();
    let generation = 1;
    let route = RoutePin {
        resource: resource.clone(),
        connector,
        generation,
        independent_host: [1; 32],
        observation_key: device_key,
        issuer_key: [3; 32],
        dispatch_key: [4; 32],
        channel: UnixPeerRoute::new(
            PathBuf::from("/unused-test-socket"),
            1000,
            Duration::from_secs(1),
        )
        .unwrap(),
    };
    let authority = ScopedUnixFileRuntime::new([route], Arc::new(UnavailableAuthority)).unwrap();
    (resource, connector, generation, authority)
}

#[test]
fn worker_pin_matches_key_generation_connector_and_resource_revision() {
    let key = SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes();
    let other = SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes();
    let (mut resource, connector, generation, authority) = file_fixture(key);
    assert!(authority.matches_worker_pin(&resource, connector, generation, &key));
    assert!(!authority.matches_worker_pin(&resource, connector, generation, &other));
    assert!(!authority.matches_worker_pin(&resource, Uuid::new_v4(), generation, &key));
    assert!(!authority.matches_worker_pin(&resource, connector, generation + 1, &key));
    resource.revision += 1;
    assert!(!authority.matches_worker_pin(&resource, connector, generation, &key));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated laboratory ANP identities"]
async fn pinned_session_reconnects_without_replaying() {
    let dir = std::path::PathBuf::from(std::env::var_os("MH_ANP_FIXTURE").unwrap());
    let identity = |role: &str| {
        Arc::new(
            DraftIdentity::open_local(
                &dir.join(role),
                std::fs::File::open(dir.join(format!("{role}.pass"))).unwrap(),
            )
            .unwrap(),
        )
    };
    let tls =
        |role: &str| TlsCredentials::from_private_directory(&dir.join(role).join("tls")).unwrap();
    let client_id = identity("client");
    let server_id = identity("server");
    let client_pin = client_id.pin();
    let server_pin = server_id.pin();
    let server = ApplicationServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        tls("server"),
        server_id,
        client_pin,
    )
    .unwrap();
    let client = Arc::new(
        ApplicationClient::new(
            "127.0.0.1:0".parse().unwrap(),
            server.local_addr().unwrap(),
            "localhost".into(),
            tls("client"),
            client_id,
            server_pin,
        )
        .unwrap(),
    );
    let device = SigningKey::from_bytes(&[42; 32]);
    let key = device.verifying_key().to_bytes();
    let (resource, connector, generation, authority) = file_fixture(key);
    let authority = Arc::new(authority);
    let wrong_key = SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes();
    assert!(LaboratoryFiles::from_pinned_client(
        authority.clone(),
        resource.clone(),
        connector,
        generation,
        wrong_key,
        client.clone(),
        tokio::runtime::Handle::current(),
    )
    .await
    .is_err());
    let provider = LaboratoryFiles::from_pinned_client(
        authority,
        resource.clone(),
        connector,
        generation,
        device.verifying_key().to_bytes(),
        client,
        tokio::runtime::Handle::current(),
    )
    .await
    .unwrap();
    let slot = provider.session.clone();
    let reconnect = provider.reconnect.unwrap();
    assert!(slot.lock().unwrap().session.is_none());
    for index in 0..5 {
        if index == 4 {
            slot.lock().unwrap().opened = Instant::now() - Duration::from_secs(241);
        }
        let time = now().unwrap();
        let id = Uuid::new_v4;
        let operation = ReadRequest::DirectoryList {
            path: None,
            max_entries: 1,
        };
        let lease = Lease {
            binding: Binding {
                ship: resource.ship_id,
                actor_kind: Actor::Member,
                actor: id(),
                membership_or_delegation: id(),
                authority_revision: 1,
                grant: id(),
                grant_revision: 1,
                policy_revision: 1,
                resource: resource.id,
                resource_revision: resource.revision,
                connector,
                connector_generation: generation,
                issuer: id(),
                issuer_generation: 1,
                tool: id(),
                tool_version: 1,
                adapter: id(),
                adapter_version: 1,
                capability: Capability::FilesRead,
                operation_digest: arcum_domain::execution_authority::operation_digest(
                    &operation.canonical_bytes().unwrap(),
                ),
                job: id(),
            },
            nonce: id(),
            issued_at: time,
            expires_at: time + 60,
        };
        let d = ReadDispatch {
            lease,
            operation,
            request: id(),
            job_revision: 2,
            claimed_at: time,
        };
        // Dispatch signatures are synthetic; signed replies exercise the pinned device key.
        let signed = SignedDispatch {
            dispatch: d.clone(),
            lease_signature: vec![1; 64],
            dispatch_signature: vec![2; 64],
            payload: Vec::new(),
        };
        let mut request = Vec::new();
        read_wire::send_dispatch(&mut request, &signed).unwrap();
        let output = b"{}".to_vec();
        let mut receipt = Receipt::new(&d, ResultState::Succeeded, &output, time).unwrap();
        if index == 0 {
            receipt.nonce = id();
        }
        let mut reply = SignedReply {
            receipt: receipt.clone(),
            output,
            receipt_signature: device.sign(&receipt.signing_bytes()).to_bytes().to_vec(),
            outcome_signature: device
                .sign(&receipt.outcome_signing_bytes())
                .to_bytes()
                .to_vec(),
        };
        if index == 1 {
            reply.receipt_signature[0] ^= 1;
        } else if index == 2 {
            reply.outcome_signature[0] ^= 1;
        }
        let mut response = Vec::new();
        read_wire::send_reply(&mut response, &reply).unwrap();
        let route = ApplicationRoute::new(
            "terminal".into(),
            "file".into(),
            connector.simple().to_string(),
            *d.lease.nonce.as_bytes(),
        )
        .unwrap();
        let grant =
            ApplicationGrant::new(route, request.clone(), response, Duration::from_secs(30))
                .unwrap();
        let mut exchange = Exchange {
            resource: resource.clone(),
            connector,
            generation,
            device_key: device.verifying_key().to_bytes(),
            expires: time + 60,
            session: slot.clone(),
            reconnect: Some(reconnect.clone()),
            handle: tokio::runtime::Handle::current(),
            outbound: Some(request),
            inbound: None,
        };
        let receive = async {
            let mut incoming = server.accept().await.unwrap();
            let result = incoming.serve_next(grant).await;
            (result, incoming)
        };
        let send = tokio::task::spawn_blocking(move || exchange.flush());
        let ((served, _incoming), delivered) = tokio::join!(receive, send);
        if index <= 2 {
            assert!(served.is_err(), "invalid receipt must not be acknowledged");
            assert!(delivered.unwrap().is_err());
            assert!(slot.lock().unwrap().session.is_none());
        } else {
            assert!(served.is_ok());
            delivered.unwrap().expect("valid reply must be delivered");
            let current = slot.lock().unwrap();
            assert!(current.session.is_some());
            assert_eq!(
                current.completed, 1,
                "a new session must be established for this request"
            );
        }
    }
}
