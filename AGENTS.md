# Arcum Terminal agent and developer contract

This file is the permanent default development policy for
`TEST11R/arcum-terminal-v4`, branch `main`. It is not a one-time
documentation task. Every current and future developer, including AI
builders, inherits and executes these requirements automatically. No
additional owner prompt is required.

The behavioral reference is `TEST11R/arcum-terminal-build` at
`45b3ef19a44a50637934ae91c4351a8bd1614df7`. That tree is read-only.
Persistence is SSDB-GRID through the official `libssdb` client pinned in
`SSDB-GRID-REV`. Do not link `ssdb-reception`, `ssdb-storage`, or
`ssdb-authority`. Do not add PostgreSQL, SQLite, SQL, or a second database.

Normative product limits are [docs/SSDB-GAPS.md](docs/SSDB-GAPS.md) and
[docs/PARITY.md](docs/PARITY.md). Follow the mandatory start gate below; README is an overview only.

## Mandatory start gate — active architecture only

Always synchronize to the current main HEAD before reading or developing. Read this file, then [LATEST](checkpoints/LATEST.md), then the three canonical design documents in this order: [Architecture](docs/ARCHITECTURE.md), [Semi-Switch Mapper](docs/SEMI-SWITCH-MAPPER.md), [Bridge](docs/OPERATIONS-WORKSPACE.md). The machine-readable authority is [architecture-baseline.json](docs/reference/architecture-baseline.json).

These are the sole active product design sources. Do not resume obsolete branches, older checkpoint text, cached worktrees or the Python reference as architecture. Historical commits and lab evidence are verification records only. Legacy API/schema references describe compatibility, never the target design. If a previous builder has a conflicting diagram or plan, discard the conflicting design and reconcile implementation to current main before changing code. Do not delete existing data or weaken security to perform that reconciliation. New architecture diagrams belong only in the canonical files; update the baseline and validation together if the owner changes the design. Run the documentation guard before and after development. Keep LATEST as one current checkpoint pointer, not an accumulated history.

## Before development

Read [docs/GLOSSARY.md](docs/GLOSSARY.md) after the start gate, then
[docs/DEVELOPER-REFERENCE.md](docs/DEVELOPER-REFERENCE.md),
[docs/reference/public-surface.json](docs/reference/public-surface.json),
and [llms.txt](llms.txt). The engine's own contract stays in the pinned
SSDB-GRID tree. Do not invent engine behavior Terminal has not executed.

## Canonical Ship and Bridge product model

[Architecture](docs/ARCHITECTURE.md) and [Bridge](docs/OPERATIONS-WORKSPACE.md) supersede the earlier single-tenant-account product design. Use Ship, Bridge, Master and Pilot in new user-facing architecture and UI. One User can be Master of multiple Ships and Pilot in others. Roles belong to memberships, not accounts. Ship-owned groups and custom labels are supported target relationships, not automatic authority. Existing physical schema and API identifiers are compatibility names until qualified migration. No destructive rename or account merge. All new routing must preserve Ship isolation and qualified authority. V4 offline bundle staging lives in installers/ here; production distribution remains gated. Do not run the V4 laboratory on the user's VPS without explicit approval.

## Semi-Switch mapper direction

[Current Semi-Switch Mapper contract](docs/SEMI-SWITCH-MAPPER.md) is required reading before any new
storage, enrollment, connector, MCP, authority or sharing development.
Use canonical SSDB terms and separate visibility, protection and operational
activation. New code must not widen the legacy shared-RACK trust boundary.
Follow the staged mapper acceptance ledger; unsupported profiles fail closed.
Record actual evidence, blockers, workspace and resumption paths. No runtime
completion credit for design-only work.

## Documentation is part of the change

Developer documentation, vocabulary, API references, and version
compatibility are mandatory parts of the development lifecycle.

No public functionality change is complete until its documentation and
compatibility references are updated in the same commit.

A public change is any new or changed command, HTTP route, record class,
error, configuration variable, or schema rule an operator can observe.

For every public change, in the same commit:

1. Update [docs/DEVELOPER-REFERENCE.md](docs/DEVELOPER-REFERENCE.md).
2. Update [docs/reference/public-surface.json](docs/reference/public-surface.json).
3. Update [docs/versions/0.1.0.md](docs/versions/0.1.0.md) when compatibility changes. Say when a downgrade does not exist.
4. Update [CHANGELOG.md](CHANGELOG.md) and [checkpoints/LATEST.md](checkpoints/LATEST.md).
5. Keep [SSDB-GRID-REV](SSDB-GRID-REV) equal to the `libssdb` git revision.
6. Run `sh scripts/verify-docs.sh`. A green runtime test does not replace it.

## What must exist

- [AGENTS.md](AGENTS.md)
- [docs/GLOSSARY.md](docs/GLOSSARY.md)
- [docs/DEVELOPER-REFERENCE.md](docs/DEVELOPER-REFERENCE.md)
- [llms.txt](llms.txt)
- [docs/versions/](docs/versions/README.md)
- [docs/reference/public-surface.json](docs/reference/public-surface.json)
- [CHANGELOG.md](CHANGELOG.md)
- `scripts/verify-docs.sh` and `scripts/check-docs.py`

## What this policy does not do

It does not raise a completion score, close Ubuntu qualification, or mark
a version production-ready. Product patch versions advance within V4.2; the Cargo workspace version, Terminal executable versions, signed product bundle and UI must agree. The 4.2.3 candidate is laboratory-only; do not promote without acceptance. ZNT stays deferred. A match is not a page. A finished
SSDB column migration is not reversed in place.


## Universal Inventory and Marketplace — mandatory product direction

Every Ship has Universal Inventory, not a server-only list. Server is one extensible type; use registered adapters and typed resource relationships. Groups, labels and draggable layout apply to Inventory. Dragging never silently changes placement, ownership, authority or billing. Marketplace is the authorized acquisition path for hourly/monthly rentals; purchase and other usage terms are gated extensions. Provider allocation, quote, spending grant, budget, durable idempotent order, metering and expiry are separate from execution authority. Follow canonical diagrams and INV/MKT acceptance gates. No real paid operations before qualification; no extra persistence engine. Design is not runtime implementation.


## MAP-007 — security admission invariant

Use independent Ship/purpose RACK descriptors, exact current membership and explicit action/resource grants. Reject physical aliases, stale policy, foreign resources, expired allocations and read-only mutation. Layout, group assignment, management, spending, renewal, release and transfer are distinct operations. Preflight is not execution authority: qualified exact signed leases, current generation, audit and separate target/group/grant checks are required. Keep unsupported profiles, paid actions and ownership transfer gated. No request-supplied trusted authority snapshots, broad fallback, or secrets in ordinary records.


## Native Semi-Switch lifecycle — mandatory, not optional

Read pinned SSDB-GRID native request pipeline, DROID lifecycle and VAULT protection through the links in canonical Mapper. DESK, COMMAND CENTER, GUARDIAN, DROID, SWITCH and RECORDER are engine responsibilities. Keep one common libssdb; Terminal must never emulate the engine, take RACK keys, control DROID placement, or bypass native activation/closure. Crucial CRITICAL data = VAULT, SEALED by default; separate qualified native custody and authority, isolated DROID, immediate verified reseal, no auto-unseal on reboot, uncertain closure QUARANTINED until explicit verified recovery. HIBERNATE only after eligible verified closure with no usable plaintext or secrets; never for CRITICAL. Public reads must not wake private origin RACKs. Ordinary VAULT path stays refused. Never weaken MAP-10 or treat diagrams, preflight, historical markers or UI flags as actual protection. Preserve these requirements in all future canonical diagrams and builder changes.

## Optional intelligence — CODE_ONLY default

Native SSDB operation execution and SWITCH enforcement do not depend on intelligent Droids. DROID CORE and AI supervisory advice are optional, disabled by default, and may only narrow native deterministic admission. Future R2D2 Nano Droids may provide qualified management/advisory adapters; no native permit issuance, raw secrets, RACK keys or override of deterministic denial. No AI process, model, GPU or external API dependency in default mode. Preserve the distinction between native worker and optional intelligence in all builder diagrams.


## Permanent anchored mapping reference — MAP-009

Read [mapping tables](docs/reference/INVENTORY-MAPPING.md) and [machine registry](docs/reference/inventory-mapping.json) after the canonical start gate before implementing any mapped field, table, type, scope, relation, adapter or action. Cite stable mapping IDs in implementation records. Server is one Inventory Type. Human and machine references must change together; never silently reuse an ID or present proposed tables as deployed. Preserve native lifecycle and MAP/INV/MKT gates.


## MAP-010 — MCP, READY and rental binding invariant

MCP is a first-class channel, independent revocable client and per-Ship delegation, but one common authority/lease system. Revalidate every call; no default grant, direct DB access, token passthrough or raw credentials. READY is default operating policy, not native storage AlwaysOn; ACTIVE is an operation state. LOCKED/MAINTENANCE fence stale work. Prefer allocation-bound outbound connector; SSH/API alternatives need qualified host identity and credential custody. Crucial data stays SEALED except qualified native operations; no permanent privileged lease, online universal key, or invented VAULT bypass. Read mapping IDs MAPT-047–055, ACT-11–15 and MCP-01–06 before implementation. All additions gated until verified.


## MAP-011 — Administration and Marketplace integrity invariant

Provider is an optional Ship role. Underlying ownership, customer rental entitlement, controller, custodian and authoritative record writer are distinct. Administration contains Ship Manager, Provider Manager, Verification, Anti-Cheat, Metering, Billing, Settlement, Disputes and Audit with separate explicit grants, no blanket Ship/VAULT access. Use native scoped mapping v3, MAPT-056–074, SCP-12–17 and FIN-01–08. Independent verification and capacity admission; provider/customer cannot rewrite meter or ledger. Reservation/delivery/consumption clocks separate; immutable terms, UNKNOWN reconciliation, balanced integer posting, append-only corrections, no cross-RACK atomicity or AI-only financial sanctions. No live money before qualification. Preserve READY, native sealed crucial data, CODE_ONLY and all previous gates.

## V4 local development and one-click installation

V4 is the active implementation successor to V3 source 458187d3cecec51501366f0b9281d8b391fcd4e8. Preserve all inherited MAP/INV/MKT/MCP/FIN gates. Work in isolated local sandbox or owner-authorized VPS laboratory storage; no GitHub Actions, production service interference or system-drive build data. If the sandbox lacks Rust or engine dependencies, report that blocker; never call uncompiled Rust verified. Build one signed, pinned release bundle containing the control plane, connector, schema tool, MCP and separate native SSDB process. Keep engine and application data isolated from immutable binaries, fail closed on unqualified activation or migration, and never overwrite an existing deployment. Current installer is staging-only, accepts lab-only manifests with independently trusted digests, and does not provision or start services. No live payments or critical activation. Record actual command exits and evidence. Follow [V4 installer guide](installers/README.md).

## V4-002 local build and signed bundle gate

Use `sh scripts/build-local.sh V4_CHECKOUT ENGINE_CHECKOUT LAB_DIR [--fetch]` on clean local source checkouts. The optional fetch is authorized only from pinned manifests. No GitHub Actions. Require the pinned engine revision, locked Cargo builds/tests, and actual exit evidence; never infer qualification from a staged bundle. Prefer `installers/bundle.py stage` with an independently authenticated Ed25519 public key for lab installation. No production installation, activation, schema migration or financial operations until qualified. The existing digest-only staging command remains laboratory compatibility, not the production trust model.

## V4-003 milestone operation

Use [V4 delivery milestones](docs/V4-MILESTONES.md) and the [machine ledger](docs/reference/v4-milestones.json) to allocate parallel work. All 33 inherited acceptance IDs remain fixed; no gate is closed by synthetic installer tests. Work in the isolated authorized laboratory, synchronize main, preserve source hashes and action evidence, and require explicit scoped qualification before deployment. Import dependencies only from independently verified archive hashes using installers/import_dependencies.py. Fresh prefix only; the importer does not execute binaries or establish complete source/registry compatibility. The pinned private Git dependency remains separate.

## Completion-driven operation

The objective is the complete qualified V4 application, not another numbered checkpoint. Continue all safely executable implementation and test work in substantial batches; checkpoints exist for coordination and recovery, not to replace implementation. Do not repeatedly request instructions for already-authorized work. Preserve the fixed gates and report real environmental blockers, not invented acceptance. Isolated development and no GitHub Actions remain mandatory; owner authorized VPS laboratories on 2026-12-05. V4-004 adds an unwired exact-lease verifier candidate, requiring trusted current authority and atomic durable nonce/revision/audit admission before any execution. Never treat its successful signature check as an execution grant.

## V4-005 offline source and dependency operation

Use independently authenticated Git bundles, exact commit IDs and checksums through installers/import_source.py; keep private repository bundles private. Prepare locked local directory sources with installers/prepare_vendor.py and invoke scripts/build-local.sh with --vendor VENDOR_DIR. This route must preserve both Cargo.lock files and the exact SSDB pin. The generated vendor directory is trusted local build input, not a production artifact. Regenerate it for a changed checkout or lock. Fixture tests prove the preparation and refusal behavior, not actual Cargo acceptance; full locked offline compilation is required before claiming the build environment ready.

V4-010: owner-authorized Ubuntu VPS laboratories remove the local-only restriction. Native MAPT-003 fixture reader uses physical label ship-memberships, not the logical underscore identifier. It reads one bounded scoped membership snapshot and validates it with the domain. No membership writer, durable policy fencing, native read-only credential guarantee or execution authority is implied.

V4-011: the narrow MAPT-003 laboratory table now requires a reserved durable policy/allocator fence row and single-table atomic mutation intents. Use ShipAuthorityWriter for lab-only Master-authorized Pilot add/revoke. A mutation commits a new policy revision, membership and immutable local intent together; stale routes fail closed. Read reconciliation under fresh current scope; never blindly retry uncertain mutations. No Master transfer, runtime writer, native read-only credential guarantee or canonical audit projection yet. M00 build readiness verified; MAP-01 profile matrix verified on both authorized Ubuntu labs; remaining full gates stay open.

## Bulk parallel development (owner workflow)

- Work in isolated branches and isolated build directories; use the local sandbox for source preparation and fast checks wherever its dependencies are available. Use the authorized VPS laboratory for native builds when the sandbox lacks Rust or source/dependency access.
- Implement code in coherent batches across the two projects. Compile/run the implementation and fix concrete build failures before describing it as runnable; do not stop after each file for a full regression suite.
- For every implementation write, add an explicit pending check or prerequisite to `docs/reference/bulk-test-queue.json`. Group expensive regression and qualification tests at the end of the batch. Carry unresolved checks forward with their exact source revision, command, environment and evidence status.
- Preserve all existing acceptance criteria. Deferred does not mean passed, and no unqualified change is a production release. Never disable security, bypass native authority or expose a laboratory transport to make a feature appear complete.
- Keep branch publication non-forced and verify the expected head; report compile failures, unrun tests and deployment state separately.

## Continuation evidence rule (owner request)

Every development summary must include a self-contained next-builder prompt for both Terminal V4 and Mini Horizon, with exact current branch heads, actual implementation revisions, observed build/test evidence including ignored cases, workspace/log locations, concrete blockers and next unfinished implementation assignments. Verify current heads and logs before resuming. Do not equate gateway status, mocked probes or a source commit with an operational release.
