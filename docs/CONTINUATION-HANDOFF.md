# Current builder handoff

Start on the latest main revision, not a cached branch or a historical checkpoint. Follow [AGENTS.md](../AGENTS.md) and the single [current checkpoint](../checkpoints/LATEST.md). The sole architecture is [Ship and Bridge](ARCHITECTURE.md), [Semi-Switch Mapper](SEMI-SWITCH-MAPPER.md) and [Bridge workspace](OPERATIONS-WORKSPACE.md). The [machine-readable baseline](reference/architecture-baseline.json) is normative for document routing.

## Execution priority

1. Native account identity and independent Ship memberships (one primary Master per Ship; scoped Pilots). Preserve stable IDs, do not guess account links.
2. Ship-owned groups, labels and validated assignment edges; explicit grants, not implicit authority.
3. Trusted per-scope RACK provisioning/custody, fenced migration with deterministic digest reconciliation, then common authority across Bridge, MCP, modules and connector gateway.
4. Enrollment replacement, short-lived signed activation leases, actual remote PTY and file/package/service/container workers, and remaining MAP-01–12 acceptance gates.

Engine pin: c2715349e4b3fdcfb517e6e86fd7510bdac91742. Use native Rust through common libssdb, no engine crate links or other databases. Keep lab work under /mnt/arcum-lab, verify the mount, qualify Ubuntu 24.04 and 26.04. No GitHub Actions. Run cargo test --workspace, sh scripts/verify-docs.sh, and appropriate live engine and host tests. Preserve logs and exact action paths.

The 14-table runtime is legacy compatibility only, not a template for new product architecture. Existing fixture provisioning and public routes are documented in [developer reference](DEVELOPER-REFERENCE.md). Unsupported SSDB profiles remain gated. No runtime migration has occurred, no release or remote parity claim.

MAP-005: implement universal resource identity and adapters with account/Ship migration; migrate servers as one resource type. Then relations, groups, labels, layout and Marketplace quote/order/allocation/metering behind INV/MKT gates. No live spend without explicit authority and qualification.

MAP-006: use the new arcum-domain ship and inventory validators as the additive starting point for qualified persistent membership/resource adapters. Do not accept request-supplied authority snapshots. Reconcile other branch changes against current main instead of merging outdated documents or shared-RACK authority. Keep Marketplace disabled pending MKT gates.

MAP-007: persist current Ship authority and resource records through independent native RACK routes; integrate the offline route registry and preliminary safety checks only after trusted current snapshot acquisition. Build exact operation leases and qualified group mutation before enabling remote or paid operations. Do not mistake preliminary Manage admission for permission to execute.

MAP-008: preserve the native DROID/SWITCH lifecycle, sealed CRITICAL by default, qualified separate custody, immediate verified reseal and quarantine/recovery. Do not implement a substitute Terminal state machine or enable VAULT by changing ordinary routes. Continue MAP-007 persistent authority work against canonical Mapper, with MAP-10 qualification still open.

Preserve CODE_ONLY native default; DROID CORE and future R2D2 Nano Droid integration are optional and off. Do not require an inference backend or allow an agent to replace GUARDIAN/SWITCH enforcement.


MAP-009: start persistence from [mapping IDs](reference/INVENTORY-MAPPING.md#target-table-map), not guessed tables. Preserve [legacy mappings](reference/INVENTORY-MAPPING.md#legacy-table-map); qualify concrete native schema before migration.


MAP-010: implement scoped persistent authority first; then MCP identity/delegation, typed common tools, operating-mode fencing, exact leases and connector binding. Test MCP-01–06 alongside prior gates; no live paid or secret operations.


MAP-011: keep platform modules distinct from Bridge. Build qualified persistent scope, common authority and leases first; then provider capacity, independent meter, immutable accounting, settlement sandbox and FIN-01–08. No paid operations until qualified.


V4-001: continue on TEST11R/arcum-terminal-v4 main, local isolated sandbox only. Restore a Rust toolchain and pinned dependencies; run economy and existing workspace tests plus native SSDB integration before claiming runtime evidence. Build qualified persistent authority, exact leases, connectors and independent Marketplace verification/accounting in parallel without weakening prior gates. Installer path is staging only; produce and verify a real bundle, then qualify native provisioning, isolated services, health, upgrade/rollback and recovery before one-click release. No VPS or GitHub Actions unless owner explicitly changes direction.

V4-002: use the local runner and signed bundle workflow in installers/README.md. The native build requires an actual Rust toolchain and dependencies; current local DNS download attempts failed. Continue from current main without invoking GitHub Actions or VPS. Do not infer successful native build from installer fixture results. All MAP/INV/MKT/MCP/FIN and actual one-click service lifecycle remain gated.

V4-003: follow the delivery ledger in V4-MILESTONES.md. M00 remains blocked by unavailable local toolchain/source transfer. The offline importer was fixture tested; obtain the actual authenticated archives and exact source checkouts before native execution. Do not confuse fixture success with Rust or SSDB acceptance. All 33 canonical gates remain unchanged.

V4-004: exact lease candidate in arcum-domain; build and run its tests using the authenticated toolchain, then implement qualified current-snapshot acquisition, scoped signing custody, atomic nonce/revision/audit admission, and connector fencing before runtime wiring. Completion-driven bulk execution; do not treat checkpoint creation as completion.

V4-005: exact offline Git source importer and locked vendor preparer now available. Import authenticated private V4/engine bundles, import the existing toolchain/cache archives, generate directory sources and run the actual locked offline build with --vendor. Do not assume Cargo compatibility from Python fixtures. All existing release and native gates remain intact; do not substitute fixture binaries or other databases.

V4-006: the Dot cloud sandbox has a pinned checkout and verified offline dependencies for the V4 workspace and engine CLI. Workspace compilation, Rust/installer tests and lab-only staging of six built binaries passed. Do not weaken the sandbox to run SSDB; serve exits with EPERM before mapper listeners. Keep runtime qualification for an authorized environment. Review meter inputs only after scoped authority ingestion is implemented.

V4-007: call the signed meter candidate only with verification keys and epochs resolved from scoped authority. Do not use it as proof of enrollment, evidence persistence or posting authority. The v1 signing transcript has an independent regression vector.

V4-008: for an interrupted fresh stage, do not overwrite a visible prefix. Verify it against the original signed bundle and independent public key, or stage fresh when the prefix is absent. Leave abandoned private staging directories for operator review. No services or data migrations are started.

V4-010: work in authorized isolated VPS labs, no GitHub Actions. Main includes parallel V4-009 and the tested narrow MAPT-003 reader. Native Mapper and membership tests pass on Ubuntu 24.04. Preserve full existing gates; qualify persistent authority writes, durable policy fencing, broader typed tables and all runtime paths. Legacy store live failed at projection page; preserve unknown outcomes and diagnose native transport, not retry writes.

V4-011: the native fenced authority candidate has a passing Ubuntu 24 isolated live test, but first concurrent attempt failed with no confirmed winner; retain and investigate. The V4-010 full build and staged engine native smoke passed; MAP-01 verified on both hosts. Continue integration against exact current main and all remaining fixed gates; legacy store/control failure retained; no live cutover.
