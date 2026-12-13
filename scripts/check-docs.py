#!/usr/bin/env python3
"""Check Terminal docs against the pinned revision and the public surface."""

import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
rev = (ROOT / "SSDB-GRID-REV").read_text().strip()
if len(rev) != 40 or any(c not in "0123456789abcdef" for c in rev):
    sys.exit("SSDB-GRID-REV is not a 40-character hex revision")
cargo = (ROOT / "Cargo.toml").read_text()
if rev not in cargo:
    sys.exit("Cargo.toml does not pin SSDB-GRID-REV")

required = [
    ROOT / "AGENTS.md",
    ROOT / "llms.txt",
    ROOT / "CHANGELOG.md",
    ROOT / "docs" / "GLOSSARY.md",
    ROOT / "docs" / "DEVELOPER-REFERENCE.md",
    ROOT / "docs" / "versions" / "0.1.0.md",
    ROOT / "docs" / "reference" / "public-surface.json",
    ROOT / "checkpoints" / "LATEST.md",
]
for path in required:
    if not path.is_file():
        sys.exit(f"missing {path.relative_to(ROOT)}")
    if rev not in path.read_text() and path.name not in {"GLOSSARY.md", "AGENTS.md"}:
        if path.name != "llms.txt":
            sys.exit(f"{path.relative_to(ROOT)} does not name the pinned revision")

glossary = (ROOT / "docs" / "GLOSSARY.md").read_text()
for word in ("Tenant", "Enrollment", "Wake", "Match", "Projection page"):
    if word not in glossary:
        sys.exit(f"glossary missing {word}")

reference = (ROOT / "docs" / "DEVELOPER-REFERENCE.md").read_text()
for phrase in (
    "projection page",
    "integer page",
    "not a page",
    "migrate",
    "abort",
    "applied",
    "ARCUM_SSDB_CONNECTION",
):
    if phrase not in reference:
        sys.exit(f"developer reference missing {phrase}")

surface = json.loads((ROOT / "docs" / "reference" / "public-surface.json").read_text())
if surface.get("ssdb_grid_rev") != rev:
    sys.exit("public-surface.json revision drift")
routes = surface.get("routes", [])
for route in ("/v1/login", "/v1/servers/revoke", "/v1/monitoring/range", "/v1/pages"):
    if route not in routes:
        sys.exit(f"public surface missing {route}")
product_version = tomllib.loads(cargo)["workspace"]["package"]["version"]
if surface.get("version") != product_version:
    sys.exit("product version drift in public surface")
for member in tomllib.loads(cargo)["workspace"]["members"]:
    package = tomllib.loads((ROOT / member / "Cargo.toml").read_text())["package"]
    if package.get("version") != {"workspace": True}:
        sys.exit("product version must inherit workspace: " + member)
if not (ROOT / "docs" / "versions" / (product_version + ".md")).is_file():
    sys.exit("missing product version document")
if surface.get("production") is not False:
    sys.exit("public surface must keep production false")
# Canonical builder authority: no competing architecture diagrams or stale
# checkpoint narratives in the active documentation tree.
baseline = json.loads((ROOT / "docs/reference/architecture-baseline.json").read_text())
canonical = baseline["canonical_architecture"]
if canonical != ["docs/ARCHITECTURE.md", "docs/SEMI-SWITCH-MAPPER.md", "docs/OPERATIONS-WORKSPACE.md"]:
    sys.exit("canonical architecture paths drift")
if baseline.get("branch") != "main" or baseline.get("historical_design_authoritative") is not False:
    sys.exit("builder authority drift")
if baseline.get("entrypoint") != "AGENTS.md" or baseline.get("continuation") != "checkpoints/LATEST.md":
    sys.exit("builder entrypoint drift")
current = baseline["current_checkpoint"]
if not current.startswith("checkpoints/") or not (ROOT / current).is_file():
    sys.exit("missing current checkpoint")
expected = {"checkpoints/LATEST.md", current}
actual = {str(p.relative_to(ROOT)) for p in (ROOT / "checkpoints").glob("*.md")}
if actual != expected:
    sys.exit("stale or competing checkpoint narrative: " + str(sorted(actual ^ expected)))
latest = (ROOT / "checkpoints/LATEST.md").read_text()
if latest.count(Path(current).name) != 1 or "# Previous checkpoint" in latest or "# Latest checkpoint" in latest:
    sys.exit("LATEST must have one current continuation")
for rel in canonical:
    doc = ROOT / rel
    body = doc.read_text()
    if "```mermaid" not in body or "Ship" not in body or "Bridge" not in body:
        sys.exit("missing canonical architecture: " + rel)
for p in [ROOT / "README.md", ROOT / "AGENTS.md", ROOT / "llms.txt", *(ROOT / "docs").rglob("*.md"), *(ROOT / "checkpoints").rglob("*.md")]:
    if "```mermaid" in p.read_text() and str(p.relative_to(ROOT)) not in canonical:
        sys.exit("noncanonical diagram: " + str(p.relative_to(ROOT)))
for word in baseline["required_vocabulary"]:
    if word not in (ROOT / "docs/ARCHITECTURE.md").read_text() or word not in glossary:
        sys.exit("canonical vocabulary missing " + word)
if surface["target_product_model"]["builder_baseline"] != "docs/reference/architecture-baseline.json":
    sys.exit("public surface builder baseline drift")
inventory = baseline.get("inventory_model", {})
marketplace = baseline.get("marketplace_model", {})
if not all(inventory.get(k) is True for k in ("extensible_resource_types", "server_is_resource_type", "typed_relationships")):
    sys.exit("Universal Inventory model missing")
if inventory.get("drag_changes_authority") is not False or inventory.get("drag_changes_billing") is not False:
    sys.exit("drag authority/billing boundary drift")
if marketplace.get("rental_terms") != ["hourly", "monthly"] or marketplace.get("purchase_authorization_required") is not True:
    sys.exit("Marketplace rental/authorization model drift")
target = surface["target_product_model"]
if target["inventory"]["server_is_resource_type"] is not True or target["marketplace"]["rental_terms"] != marketplace["rental_terms"]:
    sys.exit("Inventory/Marketplace reference drift")
if marketplace.get("live_paid_actions_enabled") is not target["marketplace"]["live_paid_actions_enabled"]:
    sys.exit("paid action gate drift")
mapper = (ROOT / "docs/SEMI-SWITCH-MAPPER.md").read_text()
for gate in [*(f"MAP-{n:02}" for n in range(1, 13)), *(f"INV-{n:02}" for n in range(1, 4)), *(f"MKT-{n:02}" for n in range(1, 5))]:
    if f"| {gate} |" not in mapper:
        sys.exit("missing acceptance gate " + gate)
security = baseline.get("security_model", {})
for k in ("ship_is_primary_scope", "physical_rack_alias_denied", "explicit_action_grant_required", "unsupported_profiles_gated"):
    if security.get(k) is not True:
        sys.exit("security mapping drift: " + k)
for k in ("preflight_is_execution_authority", "paid_operations_enabled", "transfer_enabled"):
    if security.get(k) is not False:
        sys.exit("unqualified security operation enabled: " + k)
if target["security_preflight"]["runtime_wired"] is not False or target["security_preflight"]["paid_operations_enabled"] is not False:
    sys.exit("unqualified runtime security claim")
life = baseline.get("native_lifecycle", {})
if life.get("engine_revision") != rev or life.get("critical_default") != "SEALED" or life.get("uncertain_closure") != "QUARANTINED":
    sys.exit("native lifecycle state drift")
for k in ("engine_owned", "critical_immediate_verified_reseal", "recovery_requires_explicit_authority"):
    if life.get(k) is not True:
        sys.exit("native lifecycle requirement missing: " + k)
for k in ("critical_auto_unseal", "critical_hibernate", "hibernate_retains_usable_secrets", "public_wakes_private_origin", "ordinary_vault_access", "terminal_critical_activation_enabled", "terminal_rack_key_access"):
    if life.get(k) is not False:
        sys.exit("unsafe native lifecycle change: " + k)
native = target.get("native_lifecycle", {})
if any(native.get(k) != v for k, v in life.items()) or native.get("conceptual_contract") is not True or native.get("terminal_runtime_changed") is not False:
    sys.exit("native lifecycle reference drift")
for transition in ("[*] --> SEALED", "AUTHORIZING --> SEALED: deny or expire", "OPENING --> ACTIVE: verified activation", "ACTIVE --> DRAINING: completion or expiry", "RESEALING --> SEALED: verified closure", "RESEALING --> HIBERNATE: eligible verified closure", "RESEALING --> QUARANTINED: uncertain closure", "QUARANTINED --> RECOVERING: explicit recovery authority", "RECOVERING --> SEALED: verified recovery"):
    if transition not in mapper:
        sys.exit("native lifecycle transition missing: " + transition)
agents = (ROOT / "AGENTS.md").read_text()
for term in ("DROID", "SWITCH", "SEALED", "QUARANTINED", "RECORDER", "MAP-10"):
    if term not in agents:
        sys.exit("mandatory native builder rule missing: " + term)
if life.get("intelligence_default") != "CODE_ONLY" or life.get("droid_core_default") != "DISABLED":
    sys.exit("native default-off intelligence drift")
for k in ("ai_required", "r2d2_required", "r2d2_integration_enabled", "advice_can_override_denial"):
    if life.get(k) is not False:
        sys.exit("unsafe optional intelligence change: " + k)
if "C -->|deny| X" not in mapper or "M -->|no - default CODE_ONLY| G" not in mapper:
    sys.exit("missing deterministic default path")
mapping_ref = baseline.get("mapping_reference", {})
if mapping_ref != target.get("mapping_reference") or mapping_ref.get("target_not_deployed") is not True or mapping_ref.get("stable_ids") is not True:
    sys.exit("mapping reference drift")
if mapping_ref.get("document") != "docs/reference/INVENTORY-MAPPING.md" or mapping_ref.get("registry") != "docs/reference/inventory-mapping.json":
    sys.exit("mapping reference missing")
mapping = json.loads((ROOT / mapping_ref["registry"]).read_text())
mapping_doc = (ROOT / mapping_ref["document"]).read_text()
if mapping.get("engine_revision") != rev or mapping.get("status") != "target_logical_mapping_not_deployed" or mapping.get("server_is_type") is not True or mapping.get("ordinary_vault_access") is not False or mapping.get("code_only_default") is not True:
    sys.exit("unsafe mapping model")
if mapping.get("version") != mapping_ref["version"] or mapping.get("reference") != mapping_ref["document"]:
    sys.exit("mapping version drift")
ids = set()
for section in ("scope_map", "inventory_types", "target_tables", "relationships", "actions"):
    for entry in mapping[section]:
        ident = entry["id"]
        if ident in ids or mapping_doc.count('id="' + ident.lower() + '"') != 1:
            sys.exit("duplicate or missing stable mapping anchor: " + ident)
        ids.add(ident)
        if section == "target_tables" and entry.get("status") != "target":
            sys.exit("unqualified target table claim " + ident)
scope_ids = {e["id"] for e in mapping["scope_map"]}
if any(e["scope"] not in scope_ids for e in mapping["target_tables"]):
    sys.exit("unknown table scope")
types = {e["type_key"]: e for e in mapping["inventory_types"]}
if types.get("server", {}).get("detail_mapping") != "server_details" or not any(e["table"] == "inventory_resources" for e in mapping["target_tables"]):
    sys.exit("server type mapping drift")
if len(mapping["legacy_tables"]) != 14:
    sys.exit("legacy mapping count drift")
for anchor in mapping["sections"]:
    if mapping_doc.count('id="' + anchor + '"') != 1:
        sys.exit("missing section anchor " + anchor)
if mapping_ref["document"] not in agents or mapping_ref["registry"] not in agents:
    sys.exit("builder missing mandatory mapping reference")
# Verify every displayed table cell against its machine-readable entry.
def plain(cell):
    cell = re.sub(r'<a id="[^"]+"></a>', "", cell)
    return re.sub(r'\[([^]]+)\]\(#[^)]+\)', r'\1', cell)

def expand_ranges(cell):
    return re.sub(r'(MAPT)-(\d{3})–(\d{3})',
                  lambda m: " / ".join(m[1] + "-" + str(i).zfill(len(m[2]))
                                       for i in range(int(m[2]), int(m[3]) + 1)), cell)

doc_rows = {}
for line in mapping_doc.splitlines():
    if line.startswith("| ") and line.endswith(" |"):
        cells = [plain(c) for c in line[2:-2].split(" | ")]
        doc_rows[cells[0]] = cells
for section, fields in {
    "scope_map": "id purpose visibility protection profile_at_pin rule qualification",
    "inventory_types": "id type_key display_name subtypes detail_mapping connection specialized_data capability_examples",
    "target_tables": "id table scope fields invariant",
    "relationships": "id relationship cardinality tables rule",
    "actions": "id action authority scope rule",
    "legacy_tables": "table fields_after_id_and_tenant_id target migration",
}.items():
    for entry in mapping[section]:
        expected_cells = [expand_ranges(entry[k]) for k in fields.split()]
        if doc_rows.get(expected_cells[0]) != expected_cells:
            sys.exit("human/machine mapping row drift: " + expected_cells[0])
# Legacy fields are extracted from the actual Rust table declarations, not assumed.
schema = (ROOT / "crates/arcum-store/src/schema.rs").read_text()
legacy_rows = []
native_types = {"Text": "text", "Int": "integer", "Bool": "integer(bool)", "List": "text(list)"}
for name, field_array in re.findall(r'table\(CLASS_\w+, "([^"]+)", (\w+)\)', schema):
    declaration = re.search(r"const " + field_array + r": &\[Field\] = &\[(.*?)\];", schema, re.S)
    if declaration is None:
        sys.exit("cannot read legacy schema: " + name)
    fields = re.findall(r'key: "([^"]+)",\s*kind: Kind::(\w+)', declaration[1])
    legacy_rows.append((name, ", ".join(k + ":" + native_types[v] for k, v in fields)))
if legacy_rows != [(r["table"], r["fields_after_id_and_tenant_id"]) for r in mapping["legacy_tables"]]:
    sys.exit("legacy mapping differs from Rust schema")
for ref in re.findall(r'\]\(#([^)]+)\)', mapping_doc):
    if mapping_doc.count('id="' + ref + '"') != 1:
        sys.exit("broken mapping anchor: " + ref)
management = baseline.get("management_model", {})
if management != target.get("management_model") or management != mapping.get("management_model"):
    sys.exit("management model reference drift")
if management.get("default_mode") != "READY" or management.get("policy_modes") != ["READY", "LOCKED", "MAINTENANCE"] or management.get("critical_default") != "SEALED":
    sys.exit("management mode or critical state drift")
for key in ("active_is_operation_state", "mcp_independent_identity", "mcp_per_ship_delegation", "mcp_revalidate_each_call", "mcp_common_grants", "connector_preferred", "ssh_fallback_qualified_only"):
    if management.get(key) is not True:
        sys.exit("missing management safety rule: " + key)
for key in ("ready_grants_authority", "mcp_direct_database", "mcp_raw_credentials", "critical_activation_enabled", "live_paid_operations_enabled", "persistent_privileged_lease", "runtime_wired"):
    if management.get(key) is not False:
        sys.exit("unsafe management claim: " + key)
for n in range(1, 7):
    if f"| MCP-{n:02} |" not in mapper:
        sys.exit("missing MCP acceptance gate")
for n in range(47, 56):
    if f"MAPT-{n:03}" not in ids:
        sys.exit("missing MCP/connection mapping")
integrity = baseline.get("marketplace_integrity_model", {})
if integrity != target.get("marketplace_integrity_model") or integrity != mapping.get("marketplace_integrity_model"):
    sys.exit("marketplace integrity reference drift")
for key in ("provider_is_optional_ship_role", "underlying_resource_single_owner", "verification_independent", "idle_reserved_capacity_billable_by_contract", "immutable_contract_and_price", "balanced_ledger_required", "independent_settlement_review"):
    if integrity.get(key) is not True:
        sys.exit("missing marketplace integrity rule: " + key)
for key in ("rental_transfers_ownership", "admin_owns_all_ship_data", "admin_blanket_ship_access", "provider_self_report_authoritative", "customer_can_edit_meter", "unknown_is_verified_delivery", "posted_entries_mutable", "cross_rack_atomicity_assumed", "ai_only_financial_sanction", "live_charges_or_payouts_enabled", "runtime_wired"):
    if integrity.get(key) is not False:
        sys.exit("unsafe marketplace integrity claim: " + key)
if integrity.get("admin_modules") != ["Ship Manager", "Provider Manager", "Verification", "Anti-Cheat", "Metering", "Billing", "Settlement", "Disputes", "Audit"]:
    sys.exit("administration module drift")
for n in range(1, 9):
    if f"| FIN-{n:02} |" not in mapper:
        sys.exit("missing FIN acceptance gate")
for n in range(56, 75):
    if f"MAPT-{n:03}" not in ids:
        sys.exit("missing marketplace integrity mapping")
for n in range(12, 18):
    if f"SCP-{n:02}" not in scope_ids:
        sys.exit("missing marketplace integrity scope")
print("mapping reference ok; stable IDs and target-only status")
print("docs ok", rev[:12])
infrastructure = baseline.get("infrastructure_boundary", {})
if (infrastructure.get("rust_crate") != "arcum-infra"
        or infrastructure.get("contract_version") != 1
        or infrastructure.get("live_mini_horizon_qualified") is not False
        or infrastructure.get("inherited_gates") != 33
        or infrastructure.get("register") != "docs/MINI-HORIZON-INTEGRATION.md"
        or not (ROOT / infrastructure["register"]).is_file()):
    sys.exit("Mini Horizon integration boundary drift")
print("canonical builder baseline ok; one continuation; no obsolete diagrams")
