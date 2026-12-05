//! One native table per record class.
//!
//! A commit is at most 16 changes on one table. Different tables are not one
//! atomic batch. Match is not a page: a filter that would exceed [`LIST_LIMIT`]
//! is [`StoreError::Limit`]. Contract v2 `project_page` and `integer_page` are
//! the page primitives. An integer page reads the durable index and then drops
//! rows outside the requested tenant.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use libssdb::client::{
    decode_matches, decode_scalars, Change, Compare, Filter, Operation, Outcome, Scalar, ScalarRef,
    Session,
};
use serde::Deserialize;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::record::{visible, Record, CLASS_ENROLLMENT, CLASS_SERVER, CLASS_SESSION};
use crate::schema::{
    integer_column, table_for, Kind, BATCH_LIMIT, LIST_LIMIT, OUTPUT_BYTES, PAGE_ROWS,
    RECORD_BUDGET, REQUEST_BYTES, WAKE_MAXIMUM, WAKE_WINDOW_MS,
};
use crate::StoreError;

const ALLOC_ID: &str = "allocator";
const ALLOC_TENANT: &str = "#alloc";
const TEXT_MAX: usize = 4_000;
const ROW_LIMIT: u64 = 1_000_000;

const _: () = {
    assert!(WAKE_WINDOW_MS == 60_000);
    assert!(RECORD_BUDGET == 4_096);
    assert!(REQUEST_BYTES == 16_384);
    assert!(OUTPUT_BYTES == 65_536);
};

#[derive(Clone, Debug)]
pub struct Directory {
    path: std::path::PathBuf,
    pace: Arc<Mutex<Vec<Instant>>>,
}

#[derive(Deserialize)]
struct LegacyBook {
    rows: Vec<LegacyRow>,
}

#[derive(Deserialize)]
struct LegacyRow {
    c: i64,
    i: Uuid,
    t: Option<Uuid>,
    b: Value,
    #[serde(default)]
    x: bool,
}

enum Owned {
    Text(String),
    Int(i64),
}

/// One native row-order page. This is not filtered by tenant.
/// A full page sets `next_after` even when that row was the last row;
/// the following page may be empty. Allocator rows are omitted.
#[derive(Clone, Debug, PartialEq)]
pub struct RowPage {
    pub records: Vec<Record>,
    pub next_after: Option<u64>,
}

/// One durable integer-index page, ordered by value then row.
/// `more` means the index had another hit. `after` is that exclusive cursor.
/// When `tenant` was requested, foreign rows are dropped after the index read,
/// so `records` can be shorter than the index page.
#[derive(Clone, Debug, PartialEq)]
pub struct IntPage {
    pub records: Vec<Record>,
    pub more: bool,
    pub after: Option<(i64, u64)>,
}

impl Owned {
    fn text(value: impl Into<String>) -> Result<Self, StoreError> {
        let value = value.into();
        if value.len() > TEXT_MAX {
            return Err(StoreError::Limit);
        }
        Ok(Self::Text(value))
    }
}

impl Directory {
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, StoreError> {
        let store = Self::open_read_only(path)?;
        store.migrate_legacy()?;
        Ok(store)
    }

    /// Validate startup without migrating a legacy book or writing to SSDB.
    ///
    /// This controls opening only, not the capabilities of the returned
    /// handle. Read-only services must still expose read-only routes.
    pub fn open_read_only(path: impl AsRef<std::path::Path>) -> Result<Self, StoreError> {
        crate::terminal_contract()?;
        let path = path.as_ref().to_path_buf();
        let session = Session::open(&path).map_err(engine)?;
        if !session.profile().allows_ordinary() {
            return Err(StoreError::Vault);
        }
        for table in crate::schema::TABLES {
            let bound = session
                .endpoint()
                .tables
                .iter()
                .find(|item| item.name == table.name)
                .ok_or(StoreError::Contract)?;
            if (bound.columns as usize) < table.columns.len() || bound.revision == 0 {
                return Err(StoreError::Contract);
            }
        }
        Ok(Self {
            path,
            pace: Arc::new(Mutex::new(Vec::new())),
        })
    }

    pub fn connection(&self) -> &std::path::Path {
        &self.path
    }

    pub fn put(&self, record: &Record) -> Result<u64, StoreError> {
        self.put_many(std::slice::from_ref(record))
    }

    /// Writes each class in its own commit. A commit stays within 16 changes.
    /// Different tables are not one atomic batch; the engine has no cross-table commit.
    pub fn put_many(&self, records: &[Record]) -> Result<u64, StoreError> {
        if records.is_empty() || records.iter().any(|record| record.tombstone) {
            return Err(StoreError::Decode);
        }
        let mut last = 0;
        let mut classes = Vec::new();
        for record in records {
            if !classes.contains(&record.class) {
                classes.push(record.class);
            }
        }
        for class in classes {
            let group: Vec<&Record> = records
                .iter()
                .filter(|record| record.class == class)
                .collect();
            last = self.write_class(class, &group)?;
        }
        Ok(last)
    }

    /// Spend an already validated enrollment against the exact observed
    /// record and SSDB row version. Never retry over a changed record.
    /// A rejected or uncertain write never gives the caller a claim.
    pub fn claim_enrollment(&self, observed: &Record) -> Result<(), StoreError> {
        if observed.class != CLASS_ENROLLMENT
            || observed.tombstone
            || observed.tenant_id.is_none_or(|tenant| tenant.is_nil())
            || observed.body.get("spent").and_then(Value::as_bool) != Some(false)
        {
            return Err(StoreError::Decode);
        }
        let session = self.bind(CLASS_ENROLLMENT)?;
        let row = self
            .locate(&session, &observed.id.to_string())?
            .ok_or(StoreError::Missing)?;
        let Some((version, values)) = self.read_row(&session, CLASS_ENROLLMENT, row)? else {
            return Err(StoreError::Missing);
        };
        let current = decode(CLASS_ENROLLMENT, &values)?.ok_or(StoreError::Missing)?;
        if current.tenant_id != observed.tenant_id {
            return Err(StoreError::Denied);
        }
        if &current != observed {
            return Err(StoreError::Conflict);
        }
        let mut spent = current;
        spent.body["spent"] = Value::Bool(true);
        let owned = encode(&spent)?;
        let mut refs = refs_of(&owned);
        pad_refs(&session, &mut refs)?;
        self.pace();
        session
            .update(request_id(), row, version, &refs)
            .map_err(|error| match error {
                libssdb::client::Error::Rejected => StoreError::Conflict,
                error => StoreError::Engine(format!("enrollment claim: {error}")),
            })?;
        Ok(())
    }

    /// Revoke precisely the observed server without a retry over changed data.
    pub fn revoke_observed_server(&self, observed: &Record) -> Result<(), StoreError> {
        self.update_observed_server(observed, "revoked", Value::Bool(true))
    }

    /// Rotate a server key only while the exact observed record is active.
    pub fn rotate_observed_server(
        &self,
        observed: &Record,
        key: [u8; 32],
    ) -> Result<(), StoreError> {
        self.update_observed_server(
            observed,
            "public_key",
            Value::String(key.iter().map(|byte| format!("{byte:02x}")).collect()),
        )
    }

    fn update_observed_server(
        &self,
        observed: &Record,
        field: &str,
        replacement: Value,
    ) -> Result<(), StoreError> {
        if observed.class != CLASS_SERVER
            || observed.tombstone
            || observed.tenant_id.is_none_or(|tenant| tenant.is_nil())
            || observed.body.get("revoked").and_then(Value::as_bool) != Some(false)
        {
            return Err(StoreError::Denied);
        }
        let session = self.bind(CLASS_SERVER)?;
        let row = self
            .locate(&session, &observed.id.to_string())?
            .ok_or(StoreError::Missing)?;
        let (version, values) = self
            .read_row(&session, CLASS_SERVER, row)?
            .ok_or(StoreError::Missing)?;
        let current = decode(CLASS_SERVER, &values)?.ok_or(StoreError::Missing)?;
        if current.tenant_id != observed.tenant_id {
            return Err(StoreError::Denied);
        }
        if &current != observed {
            return Err(StoreError::Conflict);
        }
        let mut next = current;
        next.body[field] = replacement;
        let owned = encode(&next)?;
        let mut refs = refs_of(&owned);
        pad_refs(&session, &mut refs)?;
        self.pace();
        session
            .update(request_id(), row, version, &refs)
            .map_err(|error| match error {
                libssdb::client::Error::Rejected => StoreError::Conflict,
                error => StoreError::Engine(format!("server change: {error}")),
            })?;
        Ok(())
    }

    /// Remove only the precise session record that was authenticated. An
    /// uncertain native outcome is not retried against a new row version.
    pub fn remove_observed_session(&self, observed: &Record) -> Result<(), StoreError> {
        if observed.class != CLASS_SESSION
            || observed.tombstone
            || observed.tenant_id.is_none_or(|tenant| tenant.is_nil())
        {
            return Err(StoreError::Denied);
        }
        let session = self.bind(CLASS_SESSION)?;
        let row = self
            .locate(&session, &observed.id.to_string())?
            .ok_or(StoreError::Missing)?;
        let (revision, values) = self
            .read_row(&session, CLASS_SESSION, row)?
            .ok_or(StoreError::Missing)?;
        let current = decode(CLASS_SESSION, &values)?.ok_or(StoreError::Missing)?;
        if &current != observed {
            return Err(StoreError::Conflict);
        }
        self.pace();
        match session.remove(request_id(), row, revision) {
            Ok(_) => Ok(()),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
            Err(error) => Err(StoreError::Engine(format!("remove session: {error}"))),
        }
    }

    pub fn load(&self, class: i64, id: Uuid) -> Result<Option<Record>, StoreError> {
        self.fetch(class, id, false, None)
    }

    pub fn get(
        &self,
        class: i64,
        id: Uuid,
        tenant: Option<Uuid>,
    ) -> Result<Option<Record>, StoreError> {
        self.fetch(class, id, true, tenant)
    }

    pub fn list(&self, tenant: Uuid, class: i64) -> Result<Vec<Record>, StoreError> {
        let text = if tenant == Uuid::nil() {
            String::new()
        } else {
            tenant.to_string()
        };
        self.matched(class, Compare::Equal, &text, LIST_LIMIT)
    }

    pub fn list_unscoped(&self, class: i64) -> Result<Vec<Record>, StoreError> {
        self.matched(class, Compare::NotEqual, ALLOC_TENANT, LIST_LIMIT)
    }

    /// Like [`Self::list`], but with an explicit match limit. The engine rejects
    /// the call when another row would match; this does not return a partial page.
    pub fn list_capped(
        &self,
        tenant: Uuid,
        class: i64,
        limit: u16,
    ) -> Result<Vec<Record>, StoreError> {
        if limit == 0 || limit > LIST_LIMIT {
            return Err(StoreError::Limit);
        }
        let text = if tenant == Uuid::nil() {
            String::new()
        } else {
            tenant.to_string()
        };
        self.matched(class, Compare::Equal, &text, limit)
    }

    /// Row-order page from the native projection. Not a tenant filter and not a match.
    pub fn project_page(
        &self,
        class: i64,
        after: Option<u64>,
        max_rows: u8,
    ) -> Result<RowPage, StoreError> {
        if max_rows == 0 || max_rows > PAGE_ROWS {
            return Err(StoreError::Limit);
        }
        let session = self.bind(class)?;
        let width = table_for(class).ok_or(StoreError::Decode)?.columns.len();
        let columns: Vec<u8> = (0..width as u8).collect();
        self.pace();
        let page = session
            .projection_page(request_id(), &columns, after, max_rows)
            .map_err(|error| match error {
                libssdb::client::Error::Rejected => StoreError::Conflict,
                other => engine(other),
            })?;
        let mut records = Vec::new();
        for row in page.rows {
            if let Some(record) = decode(class, &row.values)? {
                records.push(record);
            }
        }
        Ok(RowPage {
            records,
            next_after: page.next_after,
        })
    }

    /// Page of the durable integer index on `field`. A text field is refused here.
    /// The client does not scan when the index is absent.
    pub fn integer_page(
        &self,
        class: i64,
        field: &str,
        minimum: i64,
        maximum: i64,
        limit: u8,
        after: Option<(i64, u64)>,
        tenant: Option<Option<Uuid>>,
    ) -> Result<IntPage, StoreError> {
        if limit == 0 || limit > PAGE_ROWS {
            return Err(StoreError::Limit);
        }
        let column = integer_column(class, field).ok_or(StoreError::Decode)?;
        let session = self.bind(class)?;
        self.pace();
        let page = session
            .integer_range_page(request_id(), column, minimum, maximum, limit, after)
            .map_err(|error| match error {
                libssdb::client::Error::Rejected => StoreError::Limit,
                other => engine(other),
            })?;
        let cursor = page.hits.last().map(|hit| (hit.value, hit.row));
        let mut records = Vec::new();
        for hit in &page.hits {
            let Some((_, values)) = self.read_row(&session, class, hit.row)? else {
                continue;
            };
            let Some(record) = decode(class, &values)? else {
                continue;
            };
            if let Some(expected) = tenant {
                if !visible(expected, record.tenant_id) {
                    continue;
                }
            }
            records.push(record);
        }
        Ok(IntPage {
            records,
            more: page.more,
            after: if page.more { cursor } else { None },
        })
    }

    pub fn remove(&self, class: i64, id: Uuid, tenant: Option<Uuid>) -> Result<(), StoreError> {
        let session = self.bind(class)?;
        let Some(row) = self.locate(&session, &id.to_string())? else {
            return Err(StoreError::Missing);
        };
        let Some((version, values)) = self.read_row(&session, class, row)? else {
            return Err(StoreError::Missing);
        };
        let Some(record) = decode(class, &values)? else {
            return Err(StoreError::Missing);
        };
        if !visible(tenant, record.tenant_id) {
            return Err(StoreError::Denied);
        }
        self.pace();
        session
            .remove(request_id(), row, version)
            .map_err(|error| StoreError::Engine(format!("remove: {error}")))?;
        Ok(())
    }

    fn write_class(&self, class: i64, records: &[&Record]) -> Result<u64, StoreError> {
        let session = self.bind(class)?;
        let mut fresh = Vec::new();
        let mut last = 0;
        for record in records {
            if record.class != class {
                return Err(StoreError::Decode);
            }
            encode(record)?;
            match self.locate(&session, &record.id.to_string())? {
                Some(row) => last = self.replace(&session, class, row, record)?,
                None => fresh.push(*record),
            }
        }
        for chunk in fresh.chunks(BATCH_LIMIT - 1) {
            last = self.insert_chunk(&session, class, chunk)?;
        }
        Ok(last)
    }

    fn replace(
        &self,
        session: &Session,
        class: i64,
        row: u64,
        record: &Record,
    ) -> Result<u64, StoreError> {
        let mut last = StoreError::Conflict;
        for _ in 0..4 {
            let Some((version, values)) = self.read_row(session, class, row)? else {
                return Err(StoreError::Missing);
            };
            let Some(current) = decode(class, &values)? else {
                return Err(StoreError::Decode);
            };
            if current.tenant_id != record.tenant_id {
                return Err(StoreError::Denied);
            }
            let owned = encode(record)?;
            let mut refs = refs_of(&owned);
            pad_refs(session, &mut refs)?;
            self.pace();
            match session.update(request_id(), row, version, &refs) {
                Ok(_) => return Ok(row),
                Err(libssdb::client::Error::Rejected) => last = StoreError::Conflict,
                Err(error) => return Err(StoreError::Engine(format!("update: {error}"))),
            }
        }
        Err(last)
    }

    fn insert_chunk(
        &self,
        session: &Session,
        class: i64,
        records: &[&Record],
    ) -> Result<u64, StoreError> {
        if records.is_empty() {
            return Err(StoreError::Decode);
        }
        let mut last_error = StoreError::Conflict;
        for _ in 0..4 {
            let (version, next) = self.read_alloc(session, class)?;
            let end = next + records.len() as u64;
            if next < 2 || end > ROW_LIMIT {
                return Err(StoreError::Limit);
            }
            let counter = counter_row(class, end)?;
            let encoded: Vec<Vec<Owned>> = records
                .iter()
                .map(|record| encode(record))
                .collect::<Result<_, _>>()?;
            let counter_refs = refs_of(&counter);
            let mut data_refs: Vec<Vec<ScalarRef<'_>>> =
                encoded.iter().map(|row| refs_of(row)).collect();
            let mut counter_refs = counter_refs;
            pad_refs(session, &mut counter_refs)?;
            for refs in &mut data_refs {
                pad_refs(session, refs)?;
            }
            let mut changes = Vec::with_capacity(1 + records.len());
            if let Some(version) = version {
                changes.push(Change::Update {
                    row: 1,
                    version,
                    values: &counter_refs,
                });
            } else if next != 2 {
                return Err(StoreError::Decode);
            } else {
                changes.push(Change::Insert {
                    row: 1,
                    values: &counter_refs,
                });
            }
            for (offset, refs) in data_refs.iter().enumerate() {
                changes.push(Change::Insert {
                    row: next + offset as u64,
                    values: refs,
                });
            }
            self.pace();
            match session.commit(request_id(), &changes) {
                Ok(_) => return Ok(next + records.len() as u64 - 1),
                Err(libssdb::client::Error::Rejected) => {
                    last_error = StoreError::Conflict;
                }
                Err(error) => return Err(StoreError::Engine(format!("commit: {error}"))),
            }
        }
        Err(last_error)
    }

    fn fetch(
        &self,
        class: i64,
        id: Uuid,
        filter: bool,
        tenant: Option<Uuid>,
    ) -> Result<Option<Record>, StoreError> {
        let session = self.bind(class)?;
        let Some(row) = self.locate(&session, &id.to_string())? else {
            return Ok(None);
        };
        let Some((_, values)) = self.read_row(&session, class, row)? else {
            return Ok(None);
        };
        let Some(record) = decode(class, &values)? else {
            return Ok(None);
        };
        if filter && !visible(tenant, record.tenant_id) {
            return Ok(None);
        }
        Ok(Some(record))
    }

    fn matched(
        &self,
        class: i64,
        compare: Compare,
        value: &str,
        limit: u16,
    ) -> Result<Vec<Record>, StoreError> {
        let session = self.bind(class)?;
        let width = table_for(class).ok_or(StoreError::Decode)?.columns.len();
        let columns: Vec<u8> = (0..width as u8).collect();
        self.pace();
        let outcome = session
            .submit(
                request_id(),
                &Operation::Match {
                    columns: &columns,
                    filter: Filter {
                        column: 1,
                        compare,
                        value: ScalarRef::Text(value),
                    },
                    limit,
                },
            )
            .map_err(|error| match error {
                libssdb::client::Error::Rejected => StoreError::Limit,
                other => engine(other),
            })?;
        let rows = match outcome {
            Outcome::Missing => Vec::new(),
            Outcome::Data { bytes, .. } => decode_matches(&bytes).map_err(engine)?,
            Outcome::Committed(_) => {
                return Err(StoreError::Engine("match returned a mutation".into()))
            }
        };
        let mut out = Vec::new();
        for row in rows {
            if let Some(record) = decode(class, &row.values)? {
                out.push(record);
            }
        }
        Ok(out)
    }

    fn read_alloc(&self, session: &Session, class: i64) -> Result<(Option<u64>, u64), StoreError> {
        match self.read_row(session, class, 1)? {
            None => Ok((None, 2)),
            Some((version, values)) => {
                let next = values.iter().find_map(|value| match value {
                    Scalar::Integer(next) if *next >= 2 => Some(*next as u64),
                    Scalar::Text(text) => text.parse::<u64>().ok().filter(|next| *next >= 2),
                    _ => None,
                });
                Ok((Some(version), next.ok_or(StoreError::Decode)?))
            }
        }
    }

    fn locate(&self, session: &Session, id: &str) -> Result<Option<u64>, StoreError> {
        self.pace();
        session
            .locate(request_id(), 0, ScalarRef::Text(id))
            .map_err(|error| StoreError::Engine(format!("locate: {error}")))
    }

    fn read_row(
        &self,
        session: &Session,
        class: i64,
        row: u64,
    ) -> Result<Option<(u64, Vec<Scalar>)>, StoreError> {
        let width = table_for(class).ok_or(StoreError::Decode)?.columns.len();
        let columns: Vec<u8> = (0..width as u8).collect();
        self.pace();
        match session
            .read(request_id(), row, &columns)
            .map_err(|error| StoreError::Engine(format!("read: {error}")))?
        {
            Outcome::Missing => Ok(None),
            Outcome::Data { version, bytes } => {
                Ok(Some((version, decode_scalars(&bytes).map_err(engine)?)))
            }
            Outcome::Committed(_) => Err(StoreError::Engine("read returned a mutation".into())),
        }
    }

    fn bind(&self, class: i64) -> Result<Session, StoreError> {
        let table = table_for(class).ok_or(StoreError::Decode)?;
        let session = Session::open(&self.path).map_err(engine)?;
        if !session.profile().allows_ordinary() {
            return Err(StoreError::Vault);
        }
        session.bind(table.name).map_err(|_| StoreError::Contract)
    }

    fn migrate_legacy(&self) -> Result<(), StoreError> {
        let session = Session::open(&self.path).map_err(engine)?;
        let width = session
            .endpoint()
            .tables
            .iter()
            .find(|table| table.name == "records")
            .map(|table| table.columns as usize)
            .unwrap_or(2);
        self.pace();
        let read = session
            .read(request_id(), 1, &[0, 1])
            .map_err(|error| StoreError::Engine(format!("legacy read: {error}")))?;
        let Outcome::Data { version, bytes } = read else {
            return Ok(());
        };
        let values = decode_scalars(&bytes).map_err(engine)?;
        let Some(Scalar::Text(text)) = values.first() else {
            return Ok(());
        };
        if text.contains("\"migrated\"") {
            return Ok(());
        }
        let Ok(book) = serde_json::from_str::<LegacyBook>(text) else {
            return Ok(());
        };
        for row in book.rows {
            if row.x || table_for(row.c).is_none() {
                continue;
            }
            let record = Record {
                class: row.c,
                id: row.i,
                tenant_id: row.t,
                body: row.b,
                tombstone: false,
            };
            if self.load(row.c, row.i)?.is_some() {
                continue;
            }
            self.put(&record)?;
        }
        let marker = r#"{"migrated":true}"#;
        let mut extra = Vec::new();
        for _ in 2..width {
            extra.push(ScalarRef::Null);
        }
        let mut refs = vec![ScalarRef::Text(marker), ScalarRef::Integer(1)];
        refs.extend(extra);
        self.pace();
        session
            .update(request_id(), 1, version, &refs)
            .map_err(|error| StoreError::Engine(format!("legacy mark: {error}")))?;
        Ok(())
    }

    fn pace(&self) {
        let mut guard = self
            .pace
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        loop {
            let now = Instant::now();
            guard.retain(|stamp| {
                now.duration_since(*stamp) < Duration::from_millis(u64::from(WAKE_WINDOW_MS))
            });
            if guard.len() < WAKE_MAXIMUM as usize {
                guard.push(now);
                return;
            }
            let wait = Duration::from_millis(u64::from(WAKE_WINDOW_MS))
                .saturating_sub(now.duration_since(guard[0]))
                + Duration::from_millis(20);
            drop(guard);
            std::thread::sleep(wait);
            guard = self
                .pace
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
        }
    }
}

fn encode(record: &Record) -> Result<Vec<Owned>, StoreError> {
    let table = table_for(record.class).ok_or(StoreError::Decode)?;
    if record.id.to_string() == ALLOC_ID {
        return Err(StoreError::Decode);
    }
    let mut row = vec![
        Owned::text(record.id.to_string())?,
        Owned::text(match record.tenant_id {
            Some(tenant) => tenant.to_string(),
            None => String::new(),
        })?,
    ];
    for field in table.fields {
        row.push(match field.kind {
            Kind::Text => Owned::text(text_field(&record.body, field.key))?,
            Kind::List => Owned::text(list_field(&record.body, field.key))?,
            Kind::Int => Owned::Int(int_field(&record.body, field.key)?),
            Kind::Bool => Owned::Int(i64::from(bool_field(&record.body, field.key))),
        });
    }
    Ok(row)
}

fn counter_row(class: i64, next: u64) -> Result<Vec<Owned>, StoreError> {
    let table = table_for(class).ok_or(StoreError::Decode)?;
    let mut row = vec![Owned::text(ALLOC_ID)?, Owned::text(ALLOC_TENANT)?];
    let has_number = table
        .fields
        .iter()
        .any(|field| matches!(field.kind, Kind::Int | Kind::Bool));
    let mut stored = false;
    let next_i = i64::try_from(next).map_err(|_| StoreError::Limit)?;
    for field in table.fields {
        row.push(match field.kind {
            Kind::Int | Kind::Bool if !stored => {
                stored = true;
                Owned::Int(next_i)
            }
            Kind::Int | Kind::Bool => Owned::Int(0),
            Kind::Text | Kind::List if !stored && !has_number => {
                stored = true;
                Owned::text(next.to_string())?
            }
            Kind::Text | Kind::List => Owned::text(String::new())?,
        });
    }
    if !stored {
        return Err(StoreError::Decode);
    }
    Ok(row)
}

fn decode(class: i64, values: &[Scalar]) -> Result<Option<Record>, StoreError> {
    let table = table_for(class).ok_or(StoreError::Decode)?;
    let Some(Scalar::Text(id_text)) = values.first() else {
        return Err(StoreError::Decode);
    };
    if id_text == ALLOC_ID {
        return Ok(None);
    }
    let id = Uuid::parse_str(id_text).map_err(|_| StoreError::Decode)?;
    let tenant_id = match values.get(1) {
        Some(Scalar::Text(text)) if text.is_empty() => None,
        Some(Scalar::Text(text)) => Some(Uuid::parse_str(text).map_err(|_| StoreError::Decode)?),
        _ => return Err(StoreError::Decode),
    };
    let mut body = Map::new();
    for (index, field) in table.fields.iter().enumerate() {
        let value = values.get(index + 2).ok_or(StoreError::Decode)?;
        body.insert(field.key.to_string(), field_json(field.kind, value)?);
    }
    Ok(Some(Record {
        class,
        id,
        tenant_id,
        body: Value::Object(body),
        tombstone: false,
    }))
}

fn field_json(kind: Kind, value: &Scalar) -> Result<Value, StoreError> {
    Ok(match (kind, value) {
        (Kind::Text, Scalar::Text(text)) => Value::String(text.clone()),
        (Kind::List, Scalar::Text(text)) => Value::Array(
            text.split(',')
                .filter(|item| !item.is_empty())
                .map(|item| Value::String(item.to_string()))
                .collect(),
        ),
        (Kind::Int, Scalar::Integer(number)) => Value::from(*number),
        (Kind::Bool, Scalar::Integer(number)) => Value::Bool(*number != 0),
        _ => return Err(StoreError::Decode),
    })
}

fn text_field(body: &Value, key: &str) -> String {
    body.get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn list_field(body: &Value, key: &str) -> String {
    body.get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .filter(|item| !item.is_empty() && !item.contains(','))
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default()
}

fn int_field(body: &Value, key: &str) -> Result<i64, StoreError> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_u64().and_then(|value| i64::try_from(value).ok()))
            .ok_or(StoreError::Decode),
        _ => Err(StoreError::Decode),
    }
}

fn bool_field(body: &Value, key: &str) -> bool {
    match body.get(key) {
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(number)) => number.as_i64().unwrap_or(0) != 0,
        _ => false,
    }
}

fn refs_of(row: &[Owned]) -> Vec<ScalarRef<'_>> {
    row.iter()
        .map(|value| match value {
            Owned::Text(text) => ScalarRef::Text(text),
            Owned::Int(number) => ScalarRef::Integer(*number),
        })
        .collect()
}

/// Nullable columns added after enrollment are written as null. The application
/// schema does not invent values for them. A finished migration is not reversed here.
fn pad_refs(session: &Session, refs: &mut Vec<ScalarRef<'_>>) -> Result<(), StoreError> {
    let width = session
        .endpoint()
        .tables
        .iter()
        .find(|table| table.id == session.endpoint().table)
        .map(|table| table.columns as usize)
        .ok_or(StoreError::Contract)?;
    if refs.len() > width {
        return Err(StoreError::Contract);
    }
    while refs.len() < width {
        refs.push(ScalarRef::Null);
    }
    Ok(())
}

fn request_id() -> [u8; 16] {
    *Uuid::new_v4().as_bytes()
}

fn engine(error: impl ToString) -> StoreError {
    let text = error.to_string();
    if text.contains("VAULT") {
        StoreError::Vault
    } else {
        StoreError::Engine(text)
    }
}
