//! Record identity shared by the native tables.
//!
//! Each class is its own table. Column values are typed; this type is the
//! in-process view used by the panels.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::StoreError;

pub const CLASS_TENANT: i64 = 1;
pub const CLASS_PRINCIPAL: i64 = 2;
pub const CLASS_SERVER: i64 = 3;
pub const CLASS_ENROLLMENT: i64 = 4;
pub const CLASS_JOB: i64 = 5;
pub const CLASS_AUDIT: i64 = 6;
pub const CLASS_MODULE: i64 = 7;
pub const CLASS_SESSION: i64 = 8;
pub const CLASS_MONITOR: i64 = 9;
pub const CLASS_SCRIPT: i64 = 10;
pub const CLASS_DEPLOYMENT: i64 = 11;
pub const CLASS_ARTIFACT: i64 = 12;
pub const CLASS_SUBSCRIPTION: i64 = 13;
pub const CLASS_INVOICE: i64 = 14;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub class: i64,
    pub id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub body: Value,
    pub tombstone: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Document {
    id: Uuid,
    tenant: Option<Uuid>,
    body: Value,
    #[serde(default)]
    tombstone: bool,
}

impl Record {
    pub fn new(class: i64, id: Uuid, tenant_id: Option<Uuid>, body: Value) -> Self {
        Self {
            class,
            id,
            tenant_id,
            body,
            tombstone: false,
        }
    }

    pub fn encode(&self) -> Result<String, StoreError> {
        if self.class <= 0 {
            return Err(StoreError::Decode);
        }
        let text = serde_json::to_string(&Document {
            id: self.id,
            tenant: self.tenant_id,
            body: self.body.clone(),
            tombstone: self.tombstone,
        })
        .map_err(|_| StoreError::Decode)?;
        if text.len() > 3000 {
            return Err(StoreError::Limit);
        }
        Ok(text)
    }

    pub fn decode(class: i64, text: &str) -> Result<Self, StoreError> {
        let doc: Document = serde_json::from_str(text).map_err(|_| StoreError::Decode)?;
        Ok(Self {
            class,
            id: doc.id,
            tenant_id: doc.tenant,
            body: doc.body,
            tombstone: doc.tombstone,
        })
    }
}

pub fn visible(expected: Option<Uuid>, stored: Option<Uuid>) -> bool {
    expected == stored
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn documents_round_trip_without_secrets() {
        let id = Uuid::nil();
        let record = Record::new(
            CLASS_ENROLLMENT,
            id,
            Some(id),
            json!({"hash": "abc", "spent": false}),
        );
        let text = record.encode().unwrap();
        assert!(!text.contains("raw-token"));
        let decoded = Record::decode(CLASS_ENROLLMENT, &text).unwrap();
        assert_eq!(decoded, record);
    }

    #[test]
    fn other_tenant_is_not_visible() {
        let a = Uuid::from_u128(1);
        let b = Uuid::from_u128(2);
        assert!(visible(Some(a), Some(a)));
        assert!(!visible(Some(a), Some(b)));
        assert!(!visible(None, Some(a)));
    }
}
