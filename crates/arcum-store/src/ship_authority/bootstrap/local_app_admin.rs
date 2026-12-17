//! Restrict local lab administration to the native fresh-bootstrap scope.
//! No service creation, new role, token, or enrollment is performed here.

use super::{BootstrapIntent, ScopeKey, Snapshot, StoreError};
use crate::{route_registry::RouteRegistry, ship_authority::runtime_registry::ShipRuntimeRegistry};
use arcum_domain::{execution_authority::Mode, ship::ShipContext};
use libssdb::client::Endpoint;
use std::{
    fs,
    num::NonZeroU64,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
};
use uuid::Uuid;

fn within_private_lab(root: &Path, path: &Path, uid: u32) -> Result<fs::Metadata, StoreError> {
    if uid == 0
        || !path.is_absolute()
        || !path.starts_with(root)
        || path == root
        || path.canonicalize().map_err(|_| StoreError::Denied)? != path
    {
        return Err(StoreError::Denied);
    }
    for parent in path.parent().ok_or(StoreError::Denied)?.ancestors() {
        if !parent.starts_with(root) {
            break;
        }
        let metadata = fs::symlink_metadata(parent).map_err(|_| StoreError::Denied)?;
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
            return Err(StoreError::Denied);
        }
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| StoreError::Denied)?;
    if metadata.uid() != uid {
        return Err(StoreError::Denied);
    }
    Ok(metadata)
}

impl ShipRuntimeRegistry {
    /// Accept only an explicitly isolated, local Unix enrollment tied to the
    /// protected route and dedicated non-root lab owner.
    pub fn open_reviewed_local_lab(
        routes: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
        lab_root: &Path,
        uid: u32,
    ) -> Result<Self, StoreError> {
        let descriptor = within_private_lab(lab_root, connection, uid)?;
        if !descriptor.is_file()
            || descriptor.mode() & 0o077 != 0
            || descriptor.nlink() != 1
            || descriptor.len() > 65_536
        {
            return Err(StoreError::Denied);
        }
        let endpoint = Endpoint::read(connection).map_err(|_| StoreError::Denied)?;
        let socket = within_private_lab(lab_root, &endpoint.socket, uid)?;
        let key = within_private_lab(lab_root, &endpoint.key, uid)?;
        // The socket is under same-owner private ancestors. The kernel
        // gives its leaf the server's umask; the native session also checks
        // the pinned peer identity. Credential leaves themselves stay private.
        if endpoint.uid != uid
            || !socket.file_type().is_socket()
            || !key.is_file()
            || key.mode() & 0o077 != 0
            || key.nlink() != 1
            || key.len() != 32
        {
            return Err(StoreError::Denied);
        }
        Self::open(routes, scope, connection)
    }

    /// Confirm the immutable canonical lab bootstrap and its original Master
    /// at the exact caller-reviewed fence, with the Ship still LOCKED.
    pub fn local_lab_bootstrap_master(
        &self,
        approved_actor: Uuid,
        reason: Uuid,
        fence: NonZeroU64,
    ) -> Result<ShipContext, StoreError> {
        let (context, snapshot, _) =
            self.canonical_lab_bootstrap_master_at(approved_actor, reason, fence)?;
        let store = super::super::operating_policy::ShipPolicyStore(self.reader().clone());
        if store.mode_at(&snapshot)? != Some(Mode::Locked) {
            return Err(StoreError::Denied);
        }
        self.rows().recheck(&snapshot)?;
        Ok(context)
    }

    fn canonical_lab_bootstrap_master_at(
        &self,
        approved_actor: Uuid,
        reason: Uuid,
        fence: NonZeroU64,
    ) -> Result<(ShipContext, Snapshot, u64), StoreError> {
        let ship = self.reader().scope.tenant;
        if ship.is_nil() || approved_actor.is_nil() || reason.is_nil() {
            return Err(StoreError::Denied);
        }
        let snapshot = self.snapshot(fence.get())?;
        let context = snapshot
            .domain
            .select(approved_actor)
            .map_err(|_| StoreError::Denied)?;
        snapshot
            .domain
            .require_master(&context)
            .map_err(|_| StoreError::Denied)?;
        let (row, revision, state) = self
            .rows()
            .read::<BootstrapIntent>(
                &snapshot,
                &format!("@bootstrap/{reason}"),
                &format!("@bootstrap/{ship}"),
                "BOOTSTRAP_V1",
            )?
            .ok_or(StoreError::Denied)?;
        if row.value.ship != ship
            || row.value.master != approved_actor
            || row.value.membership != context.membership_id()
            || row.value.reason != reason
            || row.value.created_at == 0
            || row.value.visibility_grant.is_nil()
            || revision != 1
            || state != "COMMITTED"
        {
            return Err(StoreError::Denied);
        }
        Ok((context, snapshot, row.value.created_at))
    }
}

#[cfg(feature = "file-driver-enrollment-review")]
mod ready_file_read;
#[cfg(feature = "file-driver-enrollment-review")]
pub use ready_file_read::{ReadyLabFileReadScope, ReviewedReadyFileReadGrant, VerifiedReadyLabMaster};
