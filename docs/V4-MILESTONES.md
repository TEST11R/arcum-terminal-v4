# Arcum Terminal V4 — delivery milestones and local operation

This is a work allocation ledger subordinate to the canonical architecture and mapping registry, not a replacement design. All 33 inherited MAP/INV/MKT/MCP/FIN gates are assigned exactly once below; their acceptance wording remains in [Semi-Switch Mapper](SEMI-SWITCH-MAPPER.md). No inherited V3 evidence counts as new V4 qualification. Ten workstreams are not a percentage denominator. Status reflects actual V4 evidence only. Preparation and packaging tests are not native completion.

| Milestone | Workstream | Status | Exit evidence | Existing gates |
|---|---|---|---|---|
| V4-M00 | Build laboratory | PARTIAL | Complete authenticated source and toolchain import; run Rust/Cargo version checks, offline locked build, unit tests and native smoke; retain logs. | Additional delivery acceptance |
| V4-M01 | Native SSDB storage and security | OPEN | Scoped RACK routes, typed persistence, public/shared boundaries, native critical lifecycle, migration, recovery, load and limits. | MAP-01, MAP-02, MAP-03, MAP-04, MAP-09, MAP-10, MAP-11 |
| V4-M02 | Ship authority and Universal Inventory | OPEN | Account/Master/Pilot membership, enrollment fencing, read-only ceilings, typed inventory, groups, labels and layout; test cross-Ship isolation. | MAP-05, MAP-06, INV-01, INV-02, INV-03 |
| V4-M03 | Connector and remote operations | OPEN | Exact operation lease, PTY, files, package/service/container operations, scripts/deployments, cancellation, audit and actual separate processes. | MAP-07, MAP-08 |
| V4-M04 | MCP and operating policy | OPEN | Independent per-Ship delegation, common typed capabilities, READY/LOCKED/MAINTENANCE, rental binding, qualified custody and native/remote tests. | MCP-01, MCP-02, MCP-03, MCP-04, MCP-05, MCP-06 |
| V4-M05 | Marketplace and provider integrity | OPEN | Provider Ship ownership, offers/quotes, spending, durable orders and capacity reservations, independently verified allocations, expiry/reclaim. | MKT-01, MKT-02, MKT-04, FIN-01, FIN-02, FIN-03 |
| V4-M06 | Metering, anti-cheat and finance | OPEN | Verified service intervals, immutable terms, independent review, balanced append-only ledger, credits, processor sandbox and settlement reconciliation. | MKT-03, FIN-04, FIN-05, FIN-06, FIN-07 |
| V4-M07 | Bridge and Administration integration | OPEN | Actual authenticated UI, all nine admin modules, scoped views, accessibility, module workers, APIs and operational end-to-end tests; no blanket platform rights. | Additional delivery acceptance |
| V4-M08 | One-click installer and lifecycle | OPEN | Real reproducible signed bundle, private services and native enrollment, health, backup/restore, upgrade, rollback, uninstall safety; fresh installation test. | Additional delivery acceptance |
| V4-M09 | Final qualification and release decision | OPEN | All inherited gates plus M00-M08 evidence, supported Ubuntu 24/26 execution, cross-process/host failure/load tests, documented security and release review. | MAP-12, FIN-08 |

## Operation

1. Synchronize current main and inspect parallel changes. Reserve a distinct local worktree per stream, explicit source hashes, action logs and test results. Never blindly overwrite another builder or bypass a gate.
2. M00 is the immediate dependency. The local sandbox lacks Rust/Cargo and outbound DNS. The two verified dependency archives remain on srv22075 at `/mnt/arcum-lab/arcum-v4-offline-transfer/`; VPS laboratory now owner-authorized; no GitHub Actions. The source trees and exact pinned Git dependency must also be materialized independently; registry cache alone is insufficient.
3. Import authenticated archives into a new local prefix with the new importer, verify actual executable versions, then run the pinned offline build runner. Start M01-M06 source work in parallel when the toolchain and trusted source are available; integration follows actual dependency boundaries. Bridge and Administration UI must use the same qualified authority and persisted data, not mock success.
4. Run focused positive/negative tests, full workspace and real SSDB/process integration, then reconcile evidence to the gate descriptions. Each closure records source/engine revisions, commands, host, actual exits and artifacts. Unknown or unrun stays open. Update implementation, docs, mapping references and checkpoint together. Use non-forced expected-parent commits and main only after integration. Do not start production services or paid operations merely because the installer stages files.
5. M09 requires supported Ubuntu 24/26 evidence. Current Debian sandbox is development only; future isolated supported-target lab must be available for actual qualification. Do not silently substitute Debian; owner authorized isolated VPS laboratories on 2026-12-05. No live financial activation or critical activation until the required separate qualification.

Current results: 27/27 synthetic installer/import tests pass locally; Rust and native gates have no new V4 acceptance evidence. Current repository source is authoritative; the local workspace currently holds only eight source/test/runner files. No full build, full docs verification or complete source import has occurred.

V4-004: M03/M04 source progress — exact lease verifier candidate added; five unrun Rust tests. No new qualification. M00 still blocked (empty local transfer directory, no Rust/Cargo, DNS resolution failure); nine local source/test/runner files and no full checkout. 27 existing fixture tests rerun. All fixed exit requirements remain unchanged.

V4-005: M00 offline source/dependency preparation implemented and fixture-tested; M00 remains blocked by actual transfer/compiler. 44/44 local tests pass (17 new). Cargo acceptance, native build and all original gates remain unverified in V4. No acceptance requirements altered.

V4-006: M00 local offline compilation, workspace and importer tests verified; native smoke remains blocked by SSDB serve returning EPERM in the cloud sandbox. M06 pure metering evidence reconciliation passed four focused tests; no trusted runtime ingest, persistence or ledger posting. M08 byte-verified staging of all six built binaries passed under a disposable lab key; no service installation or upgrade qualification. Gate assignments and closure criteria unchanged.

V4-007: M06 signed evidence verification added. Current scoped enrollment keys and independent review are still prerequisites; runtime submission, durable replay exclusion and settlement are not implemented by this change. All 33 gate assignments and closure criteria remain unchanged.

V4-008: M08 local inert staging recovery exercised. Verified before/after-rename process interruption and exact staged contents, not service installation, rollback, host power loss or upgrades. M08 stays open and the 33 gate assignments are unchanged.

V4-009: M08 lab bundle creation can be retried after pre-publication process loss and verified without overwrite after a visible publication. Fresh service install, upgrades, rollback, physical power loss and M09 are not qualified. All 33 gate requirements are unchanged.

V4-010: native Ubuntu 24.04 workspace and real SSDB Mapper smoke pass; M00 no longer blocked by cloud sandbox permissions, partial pending complete release build/qualification. M01/M02 scoped native membership snapshot passes separate RACK/restart tests; no durable writer or runtime wiring. M08 53 fixtures pass. Legacy store full live suite failed projection-page transport EAGAIN. 33 gate definitions unchanged; no full gate closed.
