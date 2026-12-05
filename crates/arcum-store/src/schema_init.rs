//! Explicit offline schema maintenance. Application startup never runs DDL.

use std::io::ErrorKind;
use std::path::Path;
use std::process::{Command, Stdio};

use libssdb::client::{Endpoint, Profile};

use crate::{table_for, StoreError, CLASS_INVOICE, TABLES};

const APP: &str = "arcum-terminal";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvoiceSchemaStatus {
    Created,
    AlreadyPresent,
}

/// Ensure the invoice table exists for an existing private Terminal enrollment.
///
/// Only the deployment owner should call this during exclusive maintenance.
/// Stop the engine first; a socket entry (including a stale one) blocks DDL.
/// The operator supplies the trusted, pinned `ssdb` executable. The official
/// client checks the published catalog without opening any credential. It
/// exposes column count and revision, not the underlying column descriptors
/// for a table that was already present. A command error may require engine
/// recovery; this function does not automatically repeat DDL or recreate data.
pub fn ensure_invoice_schema(
    ssdb_bin: impl AsRef<Path>,
    engine_dir: impl AsRef<Path>,
) -> Result<InvoiceSchemaStatus, StoreError> {
    let binary = ssdb_bin.as_ref();
    if !binary.is_absolute() {
        return Err(StoreError::Contract);
    }
    crate::terminal_contract()?;
    let dir = engine_dir
        .as_ref()
        .canonicalize()
        .map_err(|_| StoreError::Contract)?;
    let app = dir.join("apps").join(APP);
    let connection = app.join("connection");
    let mut before = Endpoint::read(&connection).map_err(|_| StoreError::Contract)?;
    match before.profile {
        Profile::Private => {}
        Profile::Vault => return Err(StoreError::Vault),
        Profile::Public => return Err(StoreError::Denied),
    }
    if before.socket != app.join("nsoe.sock") || before.key != app.join("seed") {
        return Err(StoreError::Contract);
    }
    for table in TABLES.iter().filter(|table| table.class != CLASS_INVOICE) {
        let bound = before
            .tables
            .iter()
            .find(|item| item.name == table.name)
            .ok_or(StoreError::Contract)?;
        if usize::from(bound.columns) < table.columns.len() || bound.revision == 0 {
            return Err(StoreError::Contract);
        }
    }
    let invoice = table_for(CLASS_INVOICE).ok_or(StoreError::Contract)?;
    if let Some(bound) = before.tables.iter().find(|item| item.name == invoice.name) {
        if usize::from(bound.columns) < invoice.columns.len() || bound.revision == 0 {
            return Err(StoreError::Contract);
        }
        return Ok(InvoiceSchemaStatus::AlreadyPresent);
    }
    match before.socket.symlink_metadata() {
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        _ => return Err(StoreError::Conflict),
    }
    let status = Command::new(binary)
        .arg("table")
        .arg(&dir)
        .args([APP, "create", invoice.name])
        .args(invoice.columns)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| {
            StoreError::Engine("could not start the trusted SSDB schema command".into())
        })?;
    if !status.success() {
        return Err(StoreError::Engine(
            "invoice schema command failed; inspect the stopped SSDB deployment before retrying"
                .into(),
        ));
    }
    let mut after = Endpoint::read(&connection).map_err(|_| StoreError::Contract)?;
    // libssdb returns connection bindings sorted by name, not creation order.
    let index = after
        .tables
        .iter()
        .position(|item| item.name == invoice.name)
        .ok_or(StoreError::Contract)?;
    let added = after.tables.remove(index);
    if usize::from(added.columns) != invoice.columns.len()
        || added.revision == 0
        || after.policy_epoch < before.policy_epoch
    {
        return Err(StoreError::Contract);
    }
    // Installing the new table grants may advance the policy epoch. No other
    // previously published connection field or table binding may change.
    before.policy_epoch = after.policy_epoch;
    if before != after {
        return Err(StoreError::Contract);
    }
    Ok(InvoiceSchemaStatus::Created)
}
