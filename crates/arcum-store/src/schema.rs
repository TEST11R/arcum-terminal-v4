//! Native table catalog. Column 0 is the unique stable id. Column 1 is the
//! tenant id, empty for a platform record. Later columns are typed fields.
//!
//! `ssdb enroll` must use [`ENROLL_POLICY`]. Wake limits are pinned there and
//! cannot be raised later. `ssdb table create` must use [`NativeTable::columns`].

use crate::record::{
    CLASS_ARTIFACT, CLASS_AUDIT, CLASS_DEPLOYMENT, CLASS_ENROLLMENT, CLASS_INVOICE, CLASS_JOB,
    CLASS_MODULE, CLASS_MONITOR, CLASS_PRINCIPAL, CLASS_SCRIPT, CLASS_SERVER, CLASS_SESSION,
    CLASS_SUBSCRIPTION, CLASS_TENANT,
};

pub const WAKE_WINDOW_MS: u32 = 60_000;
pub const WAKE_MAXIMUM: u32 = 1_000;
pub const RECORD_BUDGET: u32 = 4_096;
pub const REQUEST_BYTES: u32 = 16_384;
pub const OUTPUT_BYTES: u32 = 65_536;
/// Engine match limit. A filter that would return more than this is rejected.
/// Match is not a page.
pub const LIST_LIMIT: u16 = 256;
/// Contract v2 page size. The engine refuses a larger page.
pub const PAGE_ROWS: u8 = 64;
pub const BATCH_LIMIT: usize = 16;

pub const ENROLL_POLICY: &[(&str, &str)] = &[
    ("wake_window_ms", "60000"),
    ("wake_maximum", "1000"),
    ("records", "4096"),
    ("request_bytes", "16384"),
    ("output_bytes", "65536"),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Text,
    Int,
    /// Stored as 0 or 1. JSON uses a boolean.
    Bool,
    /// Stored as comma-separated tokens. JSON uses an array of strings.
    List,
}

#[derive(Clone, Copy, Debug)]
pub struct Field {
    pub key: &'static str,
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug)]
pub struct NativeTable {
    pub class: i64,
    pub name: &'static str,
    pub columns: &'static [&'static str],
    pub fields: &'static [Field],
}

const TENANTS: &[Field] = &[
    Field {
        key: "name",
        kind: Kind::Text,
    },
    Field {
        key: "created",
        kind: Kind::Int,
    },
];
const USERS: &[Field] = &[
    Field {
        key: "role",
        kind: Kind::Text,
    },
    Field {
        key: "name",
        kind: Kind::Text,
    },
    Field {
        key: "hash",
        kind: Kind::Text,
    },
];
const SESSIONS: &[Field] = &[
    Field {
        key: "principal",
        kind: Kind::Text,
    },
    Field {
        key: "role",
        kind: Kind::Text,
    },
    Field {
        key: "hash",
        kind: Kind::Text,
    },
    Field {
        key: "expires",
        kind: Kind::Int,
    },
];
const ENROLLMENTS: &[Field] = &[
    Field {
        key: "hash",
        kind: Kind::Text,
    },
    Field {
        key: "expires",
        kind: Kind::Int,
    },
    Field {
        key: "spent",
        kind: Kind::Bool,
    },
    Field {
        key: "capabilities",
        kind: Kind::List,
    },
];
const SERVERS: &[Field] = &[
    Field {
        key: "name",
        kind: Kind::Text,
    },
    Field {
        key: "revoked",
        kind: Kind::Bool,
    },
    Field {
        key: "capabilities",
        kind: Kind::List,
    },
    Field {
        key: "public_key",
        kind: Kind::Text,
    },
];
const MONITORING: &[Field] = &[
    Field {
        key: "server",
        kind: Kind::Text,
    },
    Field {
        key: "metric",
        kind: Kind::Text,
    },
    Field {
        key: "value",
        kind: Kind::Int,
    },
    Field {
        key: "at",
        kind: Kind::Int,
    },
];
const JOBS: &[Field] = &[
    Field {
        key: "server",
        kind: Kind::Text,
    },
    Field {
        key: "kind",
        kind: Kind::Text,
    },
    Field {
        key: "state",
        kind: Kind::Text,
    },
    Field {
        key: "actor",
        kind: Kind::Text,
    },
    Field {
        key: "attempt",
        kind: Kind::Int,
    },
    Field {
        key: "opened",
        kind: Kind::Int,
    },
    Field {
        key: "seen",
        kind: Kind::Int,
    },
];
const SCRIPTS: &[Field] = &[
    Field {
        key: "name",
        kind: Kind::Text,
    },
    Field {
        key: "revision",
        kind: Kind::Int,
    },
    Field {
        key: "digest",
        kind: Kind::Text,
    },
    Field {
        key: "body",
        kind: Kind::Text,
    },
];
const DEPLOYMENTS: &[Field] = &[
    Field {
        key: "script",
        kind: Kind::Text,
    },
    Field {
        key: "revision",
        kind: Kind::Int,
    },
    Field {
        key: "state",
        kind: Kind::Text,
    },
    Field {
        key: "detail",
        kind: Kind::Text,
    },
];
const MODULES: &[Field] = &[
    Field {
        key: "class",
        kind: Kind::Text,
    },
    Field {
        key: "name",
        kind: Kind::Text,
    },
    Field {
        key: "version",
        kind: Kind::Text,
    },
    Field {
        key: "enabled",
        kind: Kind::Bool,
    },
];
const ARTIFACTS: &[Field] = &[
    Field {
        key: "name",
        kind: Kind::Text,
    },
    Field {
        key: "digest",
        kind: Kind::Text,
    },
    Field {
        key: "size",
        kind: Kind::Int,
    },
];
const SUBSCRIPTIONS: &[Field] = &[
    Field {
        key: "plan",
        kind: Kind::Text,
    },
    Field {
        key: "seats",
        kind: Kind::Int,
    },
    Field {
        key: "renews",
        kind: Kind::Int,
    },
];
const INVOICES: &[Field] = &[
    Field {
        key: "subscription",
        kind: Kind::Text,
    },
    Field {
        key: "amount",
        kind: Kind::Int,
    },
    Field {
        key: "status",
        kind: Kind::Text,
    },
    Field {
        key: "due",
        kind: Kind::Int,
    },
];
const AUDIT: &[Field] = &[
    Field {
        key: "actor",
        kind: Kind::Text,
    },
    Field {
        key: "action",
        kind: Kind::Text,
    },
    Field {
        key: "target",
        kind: Kind::Text,
    },
    Field {
        key: "at",
        kind: Kind::Int,
    },
];

pub const TABLES: &[NativeTable] = &[
    table(CLASS_TENANT, "tenants", TENANTS),
    table(CLASS_PRINCIPAL, "users", USERS),
    table(CLASS_SESSION, "sessions", SESSIONS),
    table(CLASS_ENROLLMENT, "enrollments", ENROLLMENTS),
    table(CLASS_SERVER, "servers", SERVERS),
    table(CLASS_MONITOR, "monitoring", MONITORING),
    table(CLASS_JOB, "jobs", JOBS),
    table(CLASS_SCRIPT, "scripts", SCRIPTS),
    table(CLASS_DEPLOYMENT, "deployments", DEPLOYMENTS),
    table(CLASS_MODULE, "modules", MODULES),
    table(CLASS_ARTIFACT, "artifacts", ARTIFACTS),
    table(CLASS_SUBSCRIPTION, "subscriptions", SUBSCRIPTIONS),
    table(CLASS_INVOICE, "invoices", INVOICES),
    table(CLASS_AUDIT, "audit", AUDIT),
];

const fn table(class: i64, name: &'static str, fields: &'static [Field]) -> NativeTable {
    NativeTable {
        class,
        name,
        columns: match class {
            CLASS_TENANT => &["!text", "text", "text", "integer"],
            CLASS_PRINCIPAL => &["!text", "text", "text", "text", "text"],
            CLASS_SESSION => &["!text", "text", "text", "text", "text", "integer"],
            CLASS_ENROLLMENT => &["!text", "text", "text", "integer", "integer", "text"],
            CLASS_SERVER => &["!text", "text", "text", "integer", "text", "text"],
            CLASS_MONITOR => &["!text", "text", "text", "text", "integer", "integer"],
            CLASS_JOB => &[
                "!text", "text", "text", "text", "text", "text", "integer", "integer", "integer",
            ],
            CLASS_SCRIPT => &["!text", "text", "text", "integer", "text", "text"],
            CLASS_DEPLOYMENT => &["!text", "text", "text", "integer", "text", "text"],
            CLASS_MODULE => &["!text", "text", "text", "text", "text", "integer"],
            CLASS_ARTIFACT => &["!text", "text", "text", "text", "integer"],
            CLASS_SUBSCRIPTION => &["!text", "text", "text", "integer", "integer"],
            CLASS_INVOICE => &["!text", "text", "text", "integer", "text", "integer"],
            CLASS_AUDIT => &["!text", "text", "text", "text", "text", "integer"],
            _ => &[],
        },
        fields,
    }
}

pub fn table_for(class: i64) -> Option<&'static NativeTable> {
    TABLES.iter().find(|table| table.class == class)
}

/// Column of a durable integer index. Text columns are not indexed this way.
pub fn integer_column(class: i64, field: &str) -> Option<u8> {
    let table = table_for(class)?;
    let index = table
        .fields
        .iter()
        .position(|item| item.key == field && matches!(item.kind, Kind::Int | Kind::Bool))?;
    u8::try_from(index + 2).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specs_match_fields_and_names() {
        assert_eq!(TABLES.len(), 14);
        assert_eq!(WAKE_WINDOW_MS, 60_000);
        assert_eq!(WAKE_MAXIMUM, 1_000);
        assert_eq!(RECORD_BUDGET, 4_096);
        assert_eq!(REQUEST_BYTES, 16_384);
        assert_eq!(OUTPUT_BYTES, 65_536);
        assert_eq!(ENROLL_POLICY.len(), 5);
        for table in TABLES {
            assert!(table.name.len() <= 32);
            assert!(table.name.starts_with(|c: char| c.is_ascii_lowercase()));
            assert_eq!(table.columns.len(), table.fields.len() + 2);
            assert_eq!(table.columns[0], "!text");
            assert_eq!(table.columns[1], "text");
            for (spec, field) in table.columns[2..].iter().zip(table.fields) {
                let expect = match field.kind {
                    Kind::Text | Kind::List => "text",
                    Kind::Int | Kind::Bool => "integer",
                };
                assert_eq!(*spec, expect, "{}", table.name);
            }
        }
        assert!(table_for(CLASS_SERVER).is_some());
        assert!(table_for(32).is_none());
        assert_eq!(integer_column(CLASS_AUDIT, "at"), Some(5));
        assert!(integer_column(CLASS_SERVER, "name").is_none());
        assert_eq!(PAGE_ROWS, 64);
    }
}
