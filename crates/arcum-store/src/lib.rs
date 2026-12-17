//! Arcum records on the official libssdb client.
//!
//! The engine process owns Rack keys. This crate opens only the connection
//! file published by `ssdb enroll`. Frozen calls stay on contract v1.
//! Integer-index pages and projection pages negotiate contract v2 per call.

mod directory;
pub mod mapper;
mod record;
mod schema;
mod schema_init;

pub use directory::{Directory, IntPage, RowPage};
pub use record::{
    Record, CLASS_ARTIFACT, CLASS_AUDIT, CLASS_DEPLOYMENT, CLASS_ENROLLMENT, CLASS_INVOICE,
    CLASS_JOB, CLASS_MODULE, CLASS_MONITOR, CLASS_PRINCIPAL, CLASS_SCRIPT, CLASS_SERVER,
    CLASS_SESSION, CLASS_SUBSCRIPTION, CLASS_TENANT,
};
pub use schema::{table_for, NativeTable, ENROLL_POLICY, LIST_LIMIT, PAGE_ROWS, TABLES};
pub use schema_init::{ensure_invoice_schema, InvoiceSchemaStatus};

use libssdb::{
    AppTarget, ContractRange, Version, ATOMIC_BATCH, FILTER, INTEGER_RANGE, MUTATE,
    PROJECTION_PAGE, READ,
};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("libssdb contract was rejected")]
    Contract,
    #[error("ordinary operations are refused for a VAULT profile")]
    Vault,
    #[error("record not found")]
    Missing,
    #[error("tenant boundary")]
    Denied,
    #[error("record conflict")]
    Conflict,
    #[error("record is too large for the enrolled grant")]
    Limit,
    #[error("record bytes were not the expected document")]
    Decode,
    #[error("SSDB: {0}")]
    Engine(String),
}

pub fn terminal_contract() -> Result<libssdb::UpgradePlan, StoreError> {
    libssdb::plan(AppTarget {
        name: "arcum-terminal",
        minimum_library: Version::new(0, 1, 0),
        contract: ContractRange {
            minimum: libssdb::CONTRACT_V1,
            maximum: libssdb::CONTRACT_V2,
        },
        required: READ | MUTATE | FILTER | ATOMIC_BATCH,
        optional: INTEGER_RANGE | PROJECTION_PAGE,
    })
    .map_err(|_| StoreError::Contract)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libssdb_v1_plan_is_accepted_without_the_engine_crate() {
        let plan = terminal_contract().expect("contract");
        assert_eq!(plan.library, libssdb::LIBRARY_VERSION);
        assert_eq!(plan.encode_offer().len(), libssdb::OFFER_LEN);
        assert!(libssdb::supports_frozen_v1());
        assert_eq!(plan.offer.maximum, libssdb::CONTRACT_V2);
        assert_eq!(plan.offer.optional, INTEGER_RANGE | PROJECTION_PAGE);
    }
}

pub mod route_registry;

pub mod ship_authority;
pub mod v2_release_evidence;

pub mod commercial;
