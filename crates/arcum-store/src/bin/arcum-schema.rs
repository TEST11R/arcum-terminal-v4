use arcum_store::{
    commercial::initialize_empty_lab_rack,
    mapper::{Protection, Purpose, RackIdentity, RackRoute, ScopeKey, Visibility},
    route_registry::RouteRegistry,
    ship_authority::bootstrap::{initialize_empty_ship_lab, Bootstrap},
};
use arcum_store::{ensure_invoice_schema, InvoiceSchemaStatus, ENROLL_POLICY, TABLES};
use libssdb::client::Endpoint;
use serde_json::{json, Value};
use std::{
    path::Path,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const USAGE: &str = "usage: arcum-schema describe | invoices ABSOLUTE_SSDB_BINARY ENGINE_DIR | native-ship-init --fresh-exclusive CONNECTION SHIP MASTER MEMBERSHIP GRANT REASON EXPIRES | native-commercial-init --fresh-exclusive CONNECTION SHIP | native-admin-init --fresh-exclusive CONNECTION SCOPE PURPOSE";

fn main() -> ExitCode {
    if std::env::args_os().skip(1).eq([std::ffi::OsString::from("--version")]) {
        println!("arcum-schema {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("describe") if args.next().is_none() => {
            println!("{}", schema_manifest());
            ExitCode::SUCCESS
        }
        Some("native-ship-init") => native_init(args.collect(), true),
        Some("native-commercial-init") => native_init(args.collect(), false),
        Some("native-admin-init") => native_admin_init(args.collect()),
        Some("invoices") => match (args.next(), args.next(), args.next()) {
            (Some(ssdb), Some(engine), None) => initialize_invoices(ssdb, engine),
            _ => invalid_usage(),
        },
        _ => invalid_usage(),
    }
}

fn native_init(args: Vec<std::ffi::OsString>, ship: bool) -> ExitCode {
    let run = || -> Result<RackRoute, Box<dyn std::error::Error>> {
        if args.len() != if ship { 8 } else { 3 } || args[0] != "--fresh-exclusive" {
            return Err("exclusive fresh provisioning required".into());
        }
        let path = Path::new(&args[1]);
        if !path.is_absolute() {
            return Err("absolute connection path required".into());
        }
        let parse = |i: usize| -> Result<Uuid, Box<dyn std::error::Error>> {
            let id = Uuid::parse_str(args[i].to_str().ok_or("invalid UUID")?)?;
            if id.is_nil() {
                return Err("nil UUID".into());
            }
            Ok(id)
        };
        let scope = ScopeKey {
            tenant: parse(2)?,
            purpose: if ship {
                Purpose::TenantAuthority
            } else {
                Purpose::ShipCommercial
            },
            policy_revision: 1,
        };
        let endpoint = Endpoint::read(path).map_err(|_| "invalid native endpoint")?;
        let route = RackRoute {
            scope,
            visibility: Visibility::Private,
            protection: Protection::Protected,
            identity: RackIdentity::from_endpoint(&endpoint),
        };
        if ship {
            let registry = RouteRegistry::validate(vec![route])?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            initialize_empty_ship_lab(
                &registry,
                scope,
                path,
                Bootstrap {
                    master: parse(3)?,
                    membership: parse(4)?,
                    visibility_grant: parse(5)?,
                    reason: parse(6)?,
                    now,
                    visibility_expires: args[7].to_str().ok_or("invalid expiry")?.parse()?,
                },
                true,
            )?;
        } else {
            let registry = RouteRegistry::validate_commercial_lab(vec![route])?;
            initialize_empty_lab_rack(&registry, scope, path, true)?;
        }
        Ok(route)
    };
    match run() {
        Ok(route) => {
            println!(
                "{}",
                serde_json::to_string(&route).expect("route serialization")
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("native bootstrap refused or uncertain: {e}");
            ExitCode::FAILURE
        }
    }
}
fn native_admin_init(args: Vec<std::ffi::OsString>) -> ExitCode {
    let run = || -> Result<RackRoute, Box<dyn std::error::Error>> {
        if args.len() != 4 || args[0] != "--fresh-exclusive" {
            return Err("exclusive fresh provisioning required".into());
        }
        let path = Path::new(&args[1]);
        if !path.is_absolute() {
            return Err("absolute connection path required".into());
        }
        let tenant = Uuid::parse_str(args[2].to_str().ok_or("invalid scope UUID")?)?;
        let purpose = match args[3].to_str() {
            Some("platform") => Purpose::Platform,
            Some("verification") => Purpose::PlatformVerification,
            Some("cases") => Purpose::PlatformCases,
            Some("accounting") => Purpose::PlatformAccounting,
            Some("capacity") => Purpose::ProviderCapacity,
            Some("audit") => Purpose::Audit,
            _ => return Err("unsupported Administration purpose".into()),
        };
        let scope = ScopeKey {
            tenant,
            purpose,
            policy_revision: 1,
        };
        let endpoint = Endpoint::read(path).map_err(|_| "invalid native endpoint")?;
        let route = RackRoute {
            scope,
            visibility: Visibility::Private,
            protection: Protection::Protected,
            identity: RackIdentity::from_endpoint(&endpoint),
        };
        let registry = RouteRegistry::validate_admin_lab(vec![route])?;
        initialize_empty_lab_rack(&registry, scope, path, true)?;
        Ok(route)
    };
    match run() {
        Ok(route) => {
            println!(
                "{}",
                serde_json::to_string(&route).expect("route serialization")
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("native Administration bootstrap refused or uncertain: {e}");
            ExitCode::FAILURE
        }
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
