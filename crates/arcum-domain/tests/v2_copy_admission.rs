//! Qualification of a proposed V2 contract, compiled only as an integration test.
//! No handler, provider, storage, filesystem access, or runtime approval token.
use arcum_domain::{
    enrollment::{Ceiling, Generation},
    execution_authority::{
        operation_digest, verify_exact_lease, Actor, Binding, Capability, CurrentAuthority, Lease,
        Mode,
    },
    typed_read::{OperationRequest, MAX_FILE_CREATE},
};
use ed25519_dalek::{Signer, SigningKey};
use uuid::Uuid;

struct Leg<'a> {
    request: &'a OperationRequest,
    lease: &'a Lease,
    signature: &'a [u8; 64],
    current: &'a CurrentAuthority,
}

#[derive(PartialEq, Eq)]
struct Pair {
    // Independently loaded prospectively: exact application and deployment.
    app_and_deployment_pin: [u8; 32],
    generation: Generation,
    policy_revision: u64,
    source: OperationRequest,
    destination: OperationRequest,
    read_lease: Lease,
    create_lease: Lease,
}

#[derive(PartialEq, Eq)]
enum Entry {
    Missing,
    Regular {
        identity: [u8; 32],
        length: u32,
        digest: [u8; 32],
    },
    LinkOrOther,
}

// A prospective trusted kernel/authority owner's facts, not client fields.
// No product provider currently produces these qualified facts.
struct PathWitness<'a> {
    generation: &'a Generation,
    path: &'a str,
    parent_identity: [u8; 32],
    confined_no_links: bool,
    entry: Entry,
}

struct Evidence<'a> {
    current_application_pin: [u8; 32],
    current_device: &'a Generation,
    // A fresh generation-bound ReadWrite driver check, not a POSIX credential.
    current_read_write_driver_for: Option<&'a Generation>,
    // A separately verified exact pair, not a catalogue declaration or client body.
    approved_pair: Option<&'a Pair>,
    source: Option<PathWitness<'a>>,
    destination: Option<PathWitness<'a>>,
}

#[derive(Debug, PartialEq, Eq)]
enum Refuse {
    Shape,
    Device,
    Scope,
    Lease,
    IndependentEvidence,
}

fn qualify(
    request: &Pair,
    read: Leg<'_>,
    create: Leg<'_>,
    f: Evidence<'_>,
    now: u64,
) -> Result<(), Refuse> {
    let OperationRequest::FileRead {
        path: from,
        offset: 0,
        length,
        expected_identity: Some(identity),
    } = read.request
    else {
        return Err(Refuse::Shape);
    };
    let OperationRequest::FileCreate {
        path: to,
        length: create_length,
        content_digest,
    } = create.request
    else {
        return Err(Refuse::Shape);
    };
    let rb = read.request.canonical_bytes().map_err(|_| Refuse::Shape)?;
    let cb = create
        .request
        .canonical_bytes()
        .map_err(|_| Refuse::Shape)?;
    if from == to || length != create_length || !(1..=MAX_FILE_CREATE).contains(length) {
        return Err(Refuse::Shape);
    }

    let g = f.current_device;
    if &request.generation != g
        || !g.active
        || g.id.is_nil()
        || g.generation == 0
        || g.revision == 0
        || g.public_key == [0; 32]
        || !g.install_token.is_some_and(|id| !id.is_nil())
        || !g.expires_at.is_some_and(|expiry| {
            now < expiry && read.lease.expires_at <= expiry && create.lease.expires_at <= expiry
        })
        || !g.ceiling.valid()
        || g.ceiling.read_only
        || ![Capability::FilesRead, Capability::FilesWrite]
            .into_iter()
            .all(|c| g.ceiling.capabilities.contains(&c))
    {
        return Err(Refuse::Device);
    }

    let (r, c) = (&read.lease.binding, &create.lease.binding);
    if request.app_and_deployment_pin == [0; 32]
        || request.app_and_deployment_pin != f.current_application_pin
        || request.source != *read.request
        || request.destination != *create.request
        || request.read_lease != *read.lease
        || request.create_lease != *create.lease
        || r.grant == c.grant
        || r.job == c.job
        || read.lease.nonce == create.lease.nonce
        || r.policy_revision != request.policy_revision
        || c.policy_revision != request.policy_revision
        || r.actor_kind != Actor::Member
        || c.actor_kind != Actor::Member
        || r.actor != c.actor
        || r.membership_or_delegation != c.membership_or_delegation
        || r.authority_revision != c.authority_revision
        || r.resource_revision != c.resource_revision
        || r.capability != Capability::FilesRead
        || c.capability != Capability::FilesWrite
        || r.operation_digest != operation_digest(&rb)
        || c.operation_digest != operation_digest(&cb)
        || [r, c].iter().any(|b| {
            b.ship != g.ship
                || b.resource != g.resource
                || b.connector != g.connector
                || b.connector_generation != g.generation
        })
    {
        return Err(Refuse::Scope);
    }

    if [read.current, create.current]
        .iter()
        .any(|a| a.mode != Mode::Ready)
        || verify_exact_lease(read.lease, read.signature, read.current, now).is_err()
        || verify_exact_lease(create.lease, create.signature, create.current, now).is_err()
    {
        return Err(Refuse::Lease);
    }
    let (Some(src), Some(dst)) = (f.source, f.destination) else {
        return Err(Refuse::IndependentEvidence);
    };
    if f.current_read_write_driver_for != Some(g)
        || f.approved_pair != Some(request)
        || src.generation != g
        || dst.generation != g
        || src.path != from
        || dst.path != to
        || !src.confined_no_links
        || !dst.confined_no_links
        || src.parent_identity == [0; 32]
        || dst.parent_identity == [0; 32]
        || src.entry
            != (Entry::Regular {
                identity: *identity,
                length: *length,
                digest: *content_digest,
            })
        || dst.entry != Entry::Missing
    {
        return Err(Refuse::IndependentEvidence);
    }
    // This is compatibility of synthetic evidence, NOT admission to execute.
    Ok(())
}

struct Fixture {
    pair: Pair,
    read: Lease,
    create: Lease,
    read_current: CurrentAuthority,
    create_current: CurrentAuthority,
    read_sig: [u8; 64],
    create_sig: [u8; 64],
}

impl Fixture {
    fn new() -> Self {
        let id = Uuid::new_v4;
        let key = SigningKey::from_bytes(&[17; 32]);
        let generation = Generation {
            id: id(),
            ship: id(),
            resource: id(),
            connector: id(),
            public_key: [1; 32],
            generation: 7,
            revision: 8,
            active: true,
            expires_at: Some(40),
            install_token: Some(id()),
            ceiling: Ceiling {
                read_only: false,
                capabilities: vec![Capability::FilesRead, Capability::FilesWrite],
            },
        };
        let digest = operation_digest(b"fixture");
        let source = OperationRequest::FileRead {
            path: "old/file".into(),
            offset: 0,
            length: 7,
            expected_identity: Some([2; 32]),
        };
        let destination = OperationRequest::FileCreate {
            path: "new/file".into(),
            length: 7,
            content_digest: digest,
        };
        let rb = Binding {
            ship: generation.ship,
            actor_kind: Actor::Member,
            actor: id(),
            membership_or_delegation: id(),
            authority_revision: 1,
            grant: id(),
            grant_revision: 1,
            policy_revision: 2,
            resource: generation.resource,
            resource_revision: 3,
            connector: generation.connector,
            connector_generation: generation.generation,
            issuer: id(),
            issuer_generation: 1,
            tool: id(),
            tool_version: 1,
            adapter: id(),
            adapter_version: 1,
            capability: Capability::FilesRead,
            operation_digest: operation_digest(&source.canonical_bytes().unwrap()),
            job: id(),
        };
        let cb = Binding {
            grant: id(),
            tool: id(),
            capability: Capability::FilesWrite,
            operation_digest: operation_digest(&destination.canonical_bytes().unwrap()),
            job: id(),
            ..rb.clone()
        };
        let make = |b: Binding| {
            let current = CurrentAuthority {
                binding: b.clone(),
                issuer_public_key: key.verifying_key().to_bytes(),
                active: true,
                mode: Mode::Ready,
                read_only: false,
                maintenance_allowed: false,
                valid_until: 30,
                max_lease_seconds: 20,
            };
            let lease = Lease {
                binding: b,
                nonce: id(),
                issued_at: 10,
                expires_at: 29,
            };
            let sig = key.sign(&lease.signing_bytes()).to_bytes();
            (lease, current, sig)
        };
        let (read, read_current, read_sig) = make(rb);
        let (create, create_current, create_sig) = make(cb);
        let pair = Pair {
            app_and_deployment_pin: [3; 32],
            generation,
            policy_revision: 2,
            source,
            destination,
            read_lease: read.clone(),
            create_lease: create.clone(),
        };
        Self {
            pair,
            read,
            create,
            read_current,
            create_current,
            read_sig,
            create_sig,
        }
    }

    fn evidence(&self) -> Evidence<'_> {
        Evidence {
            current_application_pin: self.pair.app_and_deployment_pin,
            current_device: &self.pair.generation,
            current_read_write_driver_for: Some(&self.pair.generation),
            approved_pair: Some(&self.pair),
            source: Some(PathWitness {
                generation: &self.pair.generation,
                path: "old/file",
                parent_identity: [4; 32],
                confined_no_links: true,
                entry: Entry::Regular {
                    identity: [2; 32],
                    length: 7,
                    digest: operation_digest(b"fixture"),
                },
            }),
            destination: Some(PathWitness {
                generation: &self.pair.generation,
                path: "new/file",
                parent_identity: [5; 32],
                confined_no_links: true,
                entry: Entry::Missing,
            }),
        }
    }

    fn with_operations(
        &self,
        read: &OperationRequest,
        create: &OperationRequest,
        facts: Evidence<'_>,
    ) -> Result<(), Refuse> {
        qualify(
            &self.pair,
            Leg {
                request: read,
                lease: &self.read,
                signature: &self.read_sig,
                current: &self.read_current,
            },
            Leg {
                request: create,
                lease: &self.create,
                signature: &self.create_sig,
                current: &self.create_current,
            },
            facts,
            11,
        )
    }

    fn check(&self, facts: Evidence<'_>) -> Result<(), Refuse> {
        self.with_operations(&self.pair.source, &self.pair.destination, facts)
    }
}

#[test]
fn only_compatible_synthetic_whole_file_pair_qualifies() {
    let f = Fixture::new();
    assert_eq!(f.check(f.evidence()), Ok(()));
}

#[test]
fn missing_driver_pair_or_path_witness_refuses() {
    let f = Fixture::new();
    assert_eq!(
        f.check(Evidence {
            current_read_write_driver_for: None,
            ..f.evidence()
        }),
        Err(Refuse::IndependentEvidence)
    );
    assert_eq!(
        f.check(Evidence {
            approved_pair: None,
            ..f.evidence()
        }),
        Err(Refuse::IndependentEvidence)
    );
    assert_eq!(
        f.check(Evidence {
            destination: None,
            ..f.evidence()
        }),
        Err(Refuse::IndependentEvidence)
    );
}

#[test]
fn refuses_link_ancestor_overwrite_and_stale_source() {
    let f = Fixture::new();
    let mut e = f.evidence();
    e.source.as_mut().unwrap().confined_no_links = false;
    assert_eq!(f.check(e), Err(Refuse::IndependentEvidence));
    for entry in [
        Entry::LinkOrOther,
        Entry::Regular {
            identity: [6; 32],
            length: 7,
            digest: operation_digest(b"fixture"),
        },
    ] {
        let mut e = f.evidence();
        e.destination.as_mut().unwrap().entry = entry;
        assert_eq!(f.check(e), Err(Refuse::IndependentEvidence));
    }
    let mut e = f.evidence();
    e.source.as_mut().unwrap().entry = Entry::Regular {
        identity: [2; 32],
        length: 7,
        digest: operation_digest(b"changed"),
    };
    assert_eq!(f.check(e), Err(Refuse::IndependentEvidence));
}

#[test]
fn denies_stale_device_alternate_route_and_forged_lease() {
    let mut f = Fixture::new();
    let mut other = f.pair.generation.clone();
    other.generation += 1;
    assert_eq!(
        f.check(Evidence {
            current_device: &other,
            ..f.evidence()
        }),
        Err(Refuse::Device)
    );
    assert_eq!(
        f.check(Evidence {
            current_application_pin: [31; 32],
            ..f.evidence()
        }),
        Err(Refuse::Scope)
    );
    f.create_sig[0] ^= 1;
    assert_eq!(f.check(f.evidence()), Err(Refuse::Lease));
}

#[test]
fn refuses_identical_noncanonical_and_substituted_destination() {
    let f = Fixture::new();
    for (path, expected) in [
        ("old/file", Refuse::Shape),
        ("old/../new/file", Refuse::Shape),
        ("new//file", Refuse::Shape),
        ("/file", Refuse::Shape),
        ("third/file", Refuse::Scope),
    ] {
        let create = OperationRequest::FileCreate {
            path: path.into(),
            length: 7,
            content_digest: operation_digest(b"fixture"),
        };
        assert_eq!(
            f.with_operations(&f.pair.source, &create, f.evidence()),
            Err(expected)
        );
    }
    let replace = OperationRequest::FileReplace {
        path: "new/file".into(),
        length: 7,
        expected_digest: [5; 32],
        content_digest: operation_digest(b"fixture"),
    };
    assert_eq!(
        f.with_operations(&f.pair.source, &replace, f.evidence()),
        Err(Refuse::Shape)
    );
}

#[test]
fn read_and_create_cannot_share_job_grant_or_nonce() {
    for field in 0..3 {
        let mut f = Fixture::new();
        match field {
            0 => {
                f.create.binding.grant = f.read.binding.grant;
            }
            1 => {
                f.create.binding.job = f.read.binding.job;
            }
            _ => f.create.nonce = f.read.nonce,
        }
        f.pair.create_lease = f.create.clone();
        assert_eq!(f.check(f.evidence()), Err(Refuse::Scope));
    }
}

#[test]
fn refuses_unapproved_but_reissued_destination_lease() {
    let mut f = Fixture::new();
    f.create.nonce = Uuid::new_v4();
    let key = SigningKey::from_bytes(&[17; 32]);
    f.create_sig = key.sign(&f.create.signing_bytes()).to_bytes();
    assert_eq!(
        verify_exact_lease(&f.create, &f.create_sig, &f.create_current, 11),
        Ok(())
    );
    assert_eq!(f.check(f.evidence()), Err(Refuse::Scope));
}
