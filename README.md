# Arcum Terminal V4

Native Rust control plane. The behavioral reference is `TEST11R/arcum-terminal-build` at `45b3ef19a44a50637934ae91c4351a8bd1614df7` and is not modified. Persistence is SSDB-GRID through the official `libssdb` client pinned in `SSDB-GRID-REV` (`c2715349e4b3fdcfb517e6e86fd7510bdac91742`). PostgreSQL, SQLite, and SQL are not used. The engine crates are not dependencies.

**New builders: synchronize main and follow [AGENTS.md](AGENTS.md) → [LATEST](checkpoints/LATEST.md) → the canonical Ship/Bridge design.** Older checkpoints are not active instructions.

This tree is an incomplete development line, not a production release. The development policy is [AGENTS.md](AGENTS.md). Ubuntu qualification is [docs/QUALIFICATION-UBUNTU.md](docs/QUALIFICATION-UBUNTU.md) and is not claimed here.

**Canonical architecture:** [Ship and Bridge](docs/ARCHITECTURE.md) and [Semi-Switch Mapper](docs/SEMI-SWITCH-MAPPER.md). One User, multiple Ships, Master/Pilot memberships, custom server groups and labels. One native Rust application and common libssdb integration. MAP-003 is the target design; the current shared-RACK runtime and legacy APIs remain unchanged until qualified migration.

## Existing runtime compatibility commands (not target architecture)

```sh
cargo test --workspace
# Live checks need ARCUM_SSDB_BIN and ARCUM_MAP_LAB. See docs/DEVELOPER-REFERENCE.md.
cargo run -p arcum-control --bin arcum-operations
cargo run -p arcum-control --bin arcum-admin
cargo run -p arcum-connector
```

`arcum-operations` binds `ARCUM_OPERATIONS_BIND` or `127.0.0.1:8080`. `arcum-admin` binds `ARCUM_ADMIN_BIND` or `127.0.0.1:8081`. Set `ARCUM_SSDB_CONNECTION` to the connection file from `ssdb enroll` after the native tables exist. Set `ARCUM_PLATFORM_TOKEN` to the platform login secret. Set `ARCUM_FILES_ROOT` to enable file routes. Set `ARCUM_RELEASE_PUBLIC` to the upgrade verify key (64 hex characters). If the connection is unset, `/health` stays up and `/v1/*` mutations return 503. The platform token is not written to the database; session bearers are stored as SHA-256 hashes.

`arcum-connector enroll TOKEN PUBLIC_KEY_HEX [CAP...]` spends a one-time enrollment. `arcum-connector exec SERVER_ID PROGRAM [ARG...]` runs one program on this host when a live terminal lease exists. It does not start a shell.

The enrollment must use the wake and record policy in `arcum_store::ENROLL_POLICY`. Changing `wake_maximum` later is refused by the engine. Observed limits are in [docs/SSDB-GAPS.md](docs/SSDB-GAPS.md).

Each panel serves a read-only browser view at `/`. Demo login is optional and Operations-only; configure it with a separate short-lived tenant viewer, never a platform bearer. See [developer reference](docs/DEVELOPER-REFERENCE.md#browser-panels-and-demo-credential).

For fresh schema inputs run `cargo run -p arcum-store --bin arcum-schema -- describe`. For the supported offline invoice-table upgrade and read-only MCP command, see the same developer reference.

**MAP-005 target:** Universal Inventory, nested typed relationships, draggable organization and Marketplace hourly/monthly rental into a Ship. See canonical architecture and Mapper INV/MKT gates. No live Marketplace or new runtime routes.

Native Semi-Switch design: SSDB-GRID owns DROID/SWITCH and sealed-by-default CRITICAL VAULT. Terminal uses common libssdb and cannot bypass native admission or closure. See canonical Mapper lifecycle; critical activation remains gated.


**Developer anchor:** [Inventory and native table mapping](docs/reference/INVENTORY-MAPPING.md) · [machine registry](docs/reference/inventory-mapping.json).


MAP-010 target: independent Ship-level MCP delegation, READY mode, connector-first rental connection and sealed critical custody. See docs/reference/INVENTORY-MAPPING.md#mcp-ready-map.


MAP-011 target: Administration Ship Manager, Provider Manager, verification, anti-cheat, metering, billing, settlement, disputes and audit; provider is optional Ship role. See docs/reference/INVENTORY-MAPPING.md#marketplace-integrity-map.

## V4-001 — local implementation start

The full V3 MAP-011 tree was imported at 458187d3cecec51501366f0b9281d8b391fcd4e8 with identical Git blob hashes. V3 remains unchanged; V4 is a separate implementation line. The approved architecture and mapping registry are retained. The new economy domain module contains capacity, reservation/SLA arithmetic and balanced posting candidates; none is wired to runtime, persistent authority or real payments. The sandbox had no Rust toolchain; the Rust tests are written but not run. [Offline lab bundle staging](installers/README.md) passed nine fixture tests using Python 3.13.5. It is not a runnable release or production installer. See [LATEST](checkpoints/LATEST.md) for the next gates.

## V4-002 — local build runner and signed lab bundles

Run the pinned local build/test sequence from clean checkouts with `sh scripts/build-local.sh V4_CHECKOUT ENGINE_CHECKOUT LAB_DIR --fetch` (omit `--fetch` when dependencies are cached). Add `--build-only` to compile the pinned engine and optimized V4 binaries without running installer, unit or native tests; its local artifact receipt explicitly marks tests not run. See [installer guide](installers/README.md). Signed bundle creation and independent-key verification were exercised with synthetic executable fixtures; all 18 installer tests passed locally. Real Rust/native compilation remains blocked by missing toolchain and unavailable dependency downloads in the sandbox. No production installation or deployment is claimed.

## V4-003 — milestone operation and offline dependency import

See [delivery milestones](docs/V4-MILESTONES.md). All 33 canonical acceptance gates are assigned exactly once across ten delivery workstreams, not redefined. A hash-verified, path-bounded offline importer now stages authenticated Rust and Cargo archives into a fresh local prefix. 27 synthetic tests passed; actual archives are not present locally, Rust/Cargo remain unavailable, and the full native pipeline and documentation guard remain unrun.

## V4-004 — exact operation lease candidate

`crates/arcum-domain/src/execution_authority.rs` defines fixed-width domain-separated Ed25519 lease verification against current trusted bindings, including Ship, actor, membership/delegation, grants, revisions, connector, typed tool/adapter, operation digest and job. Mode, expiry and read-only ceilings are checked; a five-minute absolute lease ceiling is a conservative candidate default. Five Rust tests are written but not compiled or run. No runtime wiring, replay protection, durable admission or acceptance closure. The local sandbox is still missing Cargo/Rust and real dependency archives; the 27 existing installer tests passed again.

## V4-005 — Offline exact source and dependency preparation

Added Git-bundle import and lock-checked directory source preparation for crates.io packages and the exact committed libssdb tree. The local build runner accepts `--vendor VENDOR_DIR` and checks source revision, lock hashes and generated configuration. All 44 local tests passed, including 17 new Git and dependency fixtures; the runner's shell syntax and missing-Cargo refusal were checked. The actual private source bundles and toolchain/cache archives have not arrived in the sandbox, so Cargo source replacement and real native builds remain unverified. See [offline build guide](installers/README.md#offline-source-and-directory-sources-v4-005).

## V4-010 — native Ship authority

Parallel V4-009 consolidated into main. Ubuntu 24.04 workspace: 107 passed; native Mapper passed; 53 installer tests passed. Added tested native read-only MAPT-003 membership snapshot adapter (9 store unit tests, 1 new native fixture); the physical label is ship-memberships. The legacy store live projection page failed with transport EAGAIN; remaining runtime and integration qualification stays open. VPS laboratories now authorized; no GitHub Actions or deployed service changes.

## V4-011 — durable native membership fencing and verified build

V4-010 on Ubuntu 24.04: 108 full workspace unit tests, compiled five Terminal bins plus existing pinned engine, actual signed bundle pack/verify/stage/verify-stage and byte comparison passed; two live tests with staged SSDB passed. Legacy baseline MCP and connector live passed; control 1/3 passed, two failed with HTTP 503 ssdb-unavailable; legacy store failed EAGAIN. Ubuntu 26.04 V4-010: 60/60 runtime blobs and 187/187 engine build inputs matched, 49 focused unit tests and two real Mapper/membership tests passed with pinned release engine; initial legacy store failed listener startup (112-byte socket path), fresh shortened-path rerun not yet qualified. V4-011 Ubuntu 24.04: 10 store unit tests and one real fenced membership fixture passed on rerun; first concurrent run had no confirmed winner, retained. No cross-process stress or production authority wiring.

The new scoped writer admits only Pilot add/revoke by a fresh authenticated Master context. Its three native changes are one same-table atomic commit: fence revision/allocator, membership and intent. First concurrent failure retained; isolated rerun verified one winner. No runtime cutover, payment, CRITICAL activation or production release.
