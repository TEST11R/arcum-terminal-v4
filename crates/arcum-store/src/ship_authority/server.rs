//! Server Inventory details (MAPT-007) in the Ship authority lab table.
//! Static facts require current enrolled-device evidence and independently
//! matched host identity. No raw endpoint/credential or observation history.
use super::{
    access::{typed_row, Stored},
    runtime_registry::{allowed, Catalog, RegistryGrant, ShipRuntimeRegistry},
    *,
};
use arcum_domain::{execution_authority::Capability, server::ServerDetails};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestedDetails {
    details: ServerDetails,
    signature: Vec<u8>,
    device_key: [u8; 32],
}
#[derive(Clone, Debug, Serialize)]
pub struct DetailsView {
    pub os_name: String,
    pub os_version: String,
    pub architecture: String,
    pub cpu_count: u32,
    pub ram_bytes: String,
    pub observed_at: u64,
    pub revision: u64,
    pub current_generation: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct ServerView {
    pub enrollment: &'static str,
    pub binding: &'static str,
    pub generation: Option<u64>,
    pub connector: Option<Uuid>,
    pub expires_at: Option<u64>,
    pub capabilities: Vec<arcum_domain::execution_authority::Capability>,
    pub details: Option<DetailsView>,
    pub signal: &'static str,
}
impl ShipRuntimeRegistry {
    fn detail_at(
        &self,
        snap: &Snapshot,
        id: Uuid,
    ) -> Result<Option<Stored<AttestedDetails>>, StoreError> {
        let ship = self.reader().scope.tenant;
        let Some((r, rev, state)) = self.rows().read::<AttestedDetails>(
            snap,
            &format!("@server-details/{id}"),
            &format!("@server-details/{ship}"),
            "SERVER_DETAILS_V1",
        )?
        else {
            return Ok(None);
        };
        let d = &r.value.details;
        if d.resource != id
            || d.ship != ship
            || d.revision != rev
            || state != "ATTESTED"
            || !d.valid()
        {
            return Err(StoreError::Decode);
        }
        let sig = r
            .value
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Decode)?;
        arcum_domain::verify_execution_outcome(
            &r.value.device_key,
            &d.signing_bytes().ok_or(StoreError::Decode)?,
            &sig,
        )
        .map_err(|_| StoreError::Decode)?;
        Ok(Some(r))
    }
    /// Internal independently qualified metadata writer. RegistryGrant is
    /// provided by trusted custody; never deserialize it from a client.
    /// The details revision is separate from resource identity revision.
    /// Import a completed ServerDescribe result. The raw output is ephemeral;
    /// only the independently signed typed description is retained.
    pub fn import_server_details(
        &self,
        ctx: &ShipContext,
        fence: u64,
        catalog: &Catalog<'_>,
        grant: &RegistryGrant,
        job: Uuid,
        output: &[u8],
        independently_observed_host: [u8; 32],
        expected: Option<u64>,
        request: Uuid,
        now: u64,
    ) -> Result<(), StoreError> {
        use arcum_domain::{
            execution_authority::operation_digest,
            read_wire::ResultState,
            server::SignedServerDetails,
            typed_read::{ReadDispatch, ReadRequest},
        };
        if output.is_empty() || output.len() > 2048 {
            return Err(StoreError::Limit);
        }
        let receipt = self
            .lease_store()
            .inspect_read_receipt(ctx, job)?
            .ok_or(StoreError::Missing)?;
        if receipt.state != ResultState::Succeeded
            || receipt.output_len as usize != output.len()
            || receipt.output_digest != operation_digest(output)
        {
            return Err(StoreError::Denied);
        }
        let evidence: SignedServerDetails =
            serde_json::from_slice(output).map_err(|_| StoreError::Decode)?;
        let snap = self.snapshot(fence)?;
        let scope = self.reader().scope;
        let (row, rev, state) = self
            .rows()
            .read::<ReadDispatch>(
                &snap,
                &format!("@read-dispatch/{job}"),
                &format!("@read-dispatch/{}", scope.tenant),
                "READ_DISPATCH_V1",
            )?
            .ok_or(StoreError::Missing)?;
        let d = row.value;
        let b = &d.lease.binding;
        let e = &evidence.details;
        if state != "CLAIMED"
            || rev != d.job_revision
            || d.job_revision != receipt.job_revision
            || b.job != job
            || b.resource != e.resource
            || b.ship != e.ship
            || b.resource_revision != e.resource_revision
            || b.connector != e.connector
            || b.connector_generation != e.generation
            || d.lease.nonce != receipt.nonce
            || b.operation_digest != receipt.operation_digest
            || d.operation
                != (ReadRequest::ServerDescribe {
                    revision: e.revision,
                })
            || operation_digest(&d.signing_bytes().map_err(|_| StoreError::Decode)?)
                != receipt.dispatch_digest
            || e.observed_at < d.claimed_at
            || e.observed_at > receipt.observed_at
        {
            return Err(StoreError::Denied);
        }
        self.rows().recheck(&snap)?;
        let signature = evidence
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Decode)?;
        self.put_server_details(
            ctx,
            fence,
            catalog,
            grant,
            evidence.details,
            signature,
            independently_observed_host,
            expected,
            request,
            now,
        )
    }
    fn put_server_details(
        &self,
        ctx: &ShipContext,
        fence: u64,
        catalog: &Catalog<'_>,
        grant: &RegistryGrant,
        d: ServerDetails,
        signature: [u8; 64],
        independently_observed_host: [u8; 32],
        expected: Option<u64>,
        request: Uuid,
        now: u64,
    ) -> Result<(), StoreError> {
        let snap = self.snapshot(fence)?;
        snap.domain
            .require_master(ctx)
            .map_err(|_| StoreError::Denied)?;
        if !d.valid()
            || d.ship != ctx.ship_id()
            || !allowed(grant, ctx, d.resource, now)
            || request.is_nil()
            || d.observed_at > now
            || now - d.observed_at > 120
            || d.host_identity != independently_observed_host
        {
            return Err(StoreError::Denied);
        }
        let resources = self.resources(&snap, catalog)?;
        let r = resources
            .iter()
            .find(|r| r.value.record.id == d.resource)
            .ok_or(StoreError::Missing)?;
        if !r.value.active
            || r.value.record.resource_type.id != "server"
            || r.value.record.revision != d.resource_revision
        {
            return Err(StoreError::Denied);
        }
        let binding = self
            .binding(&snap, d.resource)?
            .ok_or(StoreError::Denied)?
            .value;
        if !binding.active
            || binding.resource_revision != d.resource_revision
            || binding.connector != d.connector
            || binding.generation != d.generation
            || binding.host_identity != d.host_identity
        {
            return Err(StoreError::Denied);
        }
        let (g, gf) = super::enrollment::ShipEnrollmentStore(self.reader().clone())
            .current_generation(ctx, d.resource)?;
        let g = g.ok_or(StoreError::Denied)?;
        if gf != fence
            || g.connector != d.connector
            || g.generation != d.generation
            || !g.ceiling.capabilities.contains(&Capability::InventoryRead)
        {
            return Err(StoreError::Denied);
        }
        arcum_domain::verify_execution_outcome(
            &g.public_key,
            &d.signing_bytes().ok_or(StoreError::Denied)?,
            &signature,
        )
        .map_err(|_| StoreError::Denied)?;
        let old = self.detail_at(&snap, d.resource)?;
        match (&old, expected) {
            (None, None) if d.revision == 1 => (),
            (Some(r), Some(rev))
                if r.value.details.revision == rev
                    && rev.checked_add(1) == Some(d.revision)
                    && d.observed_at >= r.value.details.observed_at =>
            {
                ()
            }
            _ => return Err(StoreError::Conflict),
        }
        let id = d.resource;
        let rev = d.revision;
        let ship = d.ship;
        let evidence = AttestedDetails {
            details: d,
            signature: signature.to_vec(),
            device_key: g.public_key,
        };
        let row = typed_row(
            format!("@server-details/{id}"),
            format!("@server-details/{ship}"),
            "SERVER_DETAILS_V1",
            "ATTESTED",
            rev,
            &evidence,
        )?;
        let event = typed_row(
            format!("@server-details-intent/{request}"),
            format!("@server-details-intent/{ship}"),
            "SERVER_DETAILS_INTENT_V1",
            "COMMITTED",
            rev,
            &(ctx.user_id(), id, rev, request),
        )?;
        match old {
            Some(r) => self
                .rows()
                .commit(&snap, vec![(r.row, r.version, row)], vec![event]),
            None => self.rows().commit(&snap, vec![], vec![row, event]),
        }
    }
    pub(super) fn server_view(
        &self,
        snap: &Snapshot,
        resource: &arcum_domain::inventory::InventoryResource,
        binding: Option<&super::runtime_registry::RuntimeBinding>,
        g: Option<&arcum_domain::enrollment::Generation>,
    ) -> Result<Option<ServerView>, StoreError> {
        if resource.resource_type.id != "server" {
            return Ok(None);
        }
        let bound = binding.is_some_and(|b| {
            b.active
                && b.resource_revision == resource.revision
                && b.host_identity != [0; 32]
                && g.is_some_and(|g| g.connector == b.connector && g.generation == b.generation)
        });
        let details = self.detail_at(snap, resource.id)?.map(|r| {
            let d = r.value.details;
            let current_generation = bound
                && d.resource_revision == resource.revision
                && g.is_some_and(|g| {
                    g.connector == d.connector
                        && g.generation == d.generation
                        && g.public_key == r.value.device_key
                })
                && binding.is_some_and(|b| b.host_identity == d.host_identity);
            DetailsView {
                os_name: d.os_name,
                os_version: d.os_version,
                architecture: d.architecture,
                cpu_count: d.cpu_count,
                ram_bytes: d.ram_bytes.to_string(),
                observed_at: d.observed_at,
                revision: d.revision,
                current_generation,
            }
        });
        // Enrollment or static details never establish a fresh live signal.
        Ok(Some(ServerView {
            enrollment: if g.is_some() {
                "enrolled"
            } else {
                "not_enrolled"
            },
            binding: if bound {
                "bound"
            } else if binding.is_some() {
                "stale"
            } else {
                "not_bound"
            },
            generation: g.map(|g| g.generation),
            connector: g.map(|g| g.connector),
            expires_at: g.and_then(|g| g.expires_at),
            capabilities: g
                .map(|g| g.ceiling.capabilities.clone())
                .unwrap_or_default(),
            details,
            signal: "not_observed",
        }))
    }
}
