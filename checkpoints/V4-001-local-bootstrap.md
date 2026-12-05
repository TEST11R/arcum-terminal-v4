# V4-001 — Local implementation bootstrap

Source TEST11R/arcum-terminal-v3 458187d3cecec51501366f0b9281d8b391fcd4e8; import commit 2ea74ec959ef2a54b59c195b11f38ebbb28606c7. All 157 inherited tracked blobs verified identical prior to additive changes; evidence is historical, not V4 qualification. Engine pin c2715349e4b3fdcfb517e6e86fd7510bdac91742. No VPS or GitHub Actions used. The canonical design and stable mapping IDs remain unchanged.

## New work

- Rust economy module: capacity admission sweep over trusted complete snapshots; reservation billing with unknown/gap rejection and provider SLA credit arithmetic; balanced posting shape and <=15 entry limit. Four Rust test functions written, not executed. No durable admission, evidence verification, posting, payment or execution authority yet.
- Offline lab bundle installer: independently trusted manifest digest and exact pin, allowlisted six binary names, staging into fresh prefix, file hash validation, symlink refusal, no existing overwrite or service start. Nine synthetic fixture tests passed. No real engine bundle or production installer.

## Local evidence and blockers

Workspace: /mnt/data/arcum-terminal-v4-lab/source (temporary sandbox). Actions: /mnt/data/arcum-terminal-v4-lab/actions. Persistent copies: [environment](evidence/V4-001/environment.log) and [installer tests](evidence/V4-001/installer-tests.log). Debian 13; Python 3.13.5; rustc/cargo unavailable and network dependencies unavailable. No Rust build, native tests, Ubuntu qualification or full documentation guard run in V4. Exact new-file blob hashes verified against local source. No new MAP/INV/MKT/MCP/FIN credit.

## Resume

Read AGENTS and canonical documents. Rebuild pinned native toolchain locally. Test economy and full workspace, implement authoritative persistent Ship scopes, exact leases and connectors; qualify independent evidence and native balanced postings before any payment. Build signed actual bundles and qualify provisioning, health, upgrades, rollback and recovery. Keep live payment and CRITICAL activation gated. V3 evidence retained and previous MAP-011 narrative available in immutable import history. Version remains 0.1.0.
