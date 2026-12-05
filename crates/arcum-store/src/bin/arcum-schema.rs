use arcum_store::{ensure_invoice_schema, InvoiceSchemaStatus, ENROLL_POLICY, TABLES};
use serde_json::{json, Value};
use std::process::ExitCode;

const USAGE: &str = "usage: arcum-schema describe | invoices ABSOLUTE_SSDB_BINARY ENGINE_DIR";

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("describe") if args.next().is_none() => {
            println!("{}", schema_manifest());
            ExitCode::SUCCESS
        }
        Some("invoices") => match (args.next(), args.next(), args.next()) {
            (Some(ssdb), Some(engine), None) => initialize_invoices(ssdb, engine),
            _ => invalid_usage(),
        },
        _ => invalid_usage(),
    }
}

fn schema_manifest() -> Value {
    let tables: Vec<_> = TABLES
        .iter()
        .map(|table| {
            json!({
                "class": table.class,
                "name": table.name,
                "columns": table.columns,
            })
        })
        .collect();
    let policy: serde_json::Map<_, _> = ENROLL_POLICY
        .iter()
        .map(|(key, value)| ((*key).to_owned(), json!(value)))
        .collect();
    json!({
        "app": "arcum-terminal",
        "profile": "private",
        "enroll_policy": policy,
        "tables": tables,
    })
}

fn invalid_usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

fn initialize_invoices(ssdb: std::ffi::OsString, engine: std::ffi::OsString) -> ExitCode {
    match ensure_invoice_schema(ssdb, engine) {
        Ok(InvoiceSchemaStatus::Created) => {
            println!("invoice table created");
            ExitCode::SUCCESS
        }
        Ok(InvoiceSchemaStatus::AlreadyPresent) => {
            println!("invoice table already present");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("invoice schema: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_description_matches_the_native_specs() {
        let value = schema_manifest();
        assert_eq!(value["app"], "arcum-terminal");
        assert_eq!(value["profile"], "private");
        assert_eq!(
            value["enroll_policy"].as_object().unwrap().len(),
            ENROLL_POLICY.len()
        );
        for (key, pinned) in ENROLL_POLICY {
            assert_eq!(value["enroll_policy"][key], *pinned);
        }
        let tables = value["tables"].as_array().unwrap();
        assert_eq!(tables.len(), TABLES.len());
        for (row, table) in tables.iter().zip(TABLES) {
            assert_eq!(row["class"], table.class);
            assert_eq!(row["name"], table.name);
            assert_eq!(row["columns"], json!(table.columns));
        }
    }
}
