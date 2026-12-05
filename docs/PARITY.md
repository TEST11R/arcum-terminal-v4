# Feature parity (development)

Historical runtime capability ledger only, not architecture or resumption instructions. New development follows [current handoff](CONTINUATION-HANDOFF.md).

Source baseline: arcum-terminal-build `45b3ef19`. This ledger is not a production claim.

| Area | V3 state | Local verification |
|---|---|---|
| libssdb client, no engine crates | Pinned `c2715349e4b3fdcfb517e6e86fd7510bdac91742` | `cargo test --workspace` |
| Native tables, legacy book migration, restart, backup, restore, reconnect | Present | store live test |
| Contract v2 projection and integer pages | Present | store live test. Match is still not a page |
| Nullable schema migration | Present | store live test adds `?text` to `servers` and refuses a non-nullable add |
| Login, tenants, servers, users, enrollments | Present | control live test |
| Regular Operations browser panel | Tenant sign-in, inventory, owner registration, tenant audit, persisted activity, and inventory enrollment | Session and owner-route regressions; see latest checkpoint for runtime evidence |
| Key rotation, revoke, heartbeat | Present | control live test and connector live test |
| Terminal lease and local exec | Present | Not a remote PTY |
| Files under a configured root | Tenant read-only preview plus explicitly enabled create-only lab upload and folders; also private legacy root tools | No remote filesystem, no browser overwrite or deletion. Bytes are not in SSDB |
| Fleet preview and second-owner approval | Present | control live test. No host execution |
| Scripts and queued deploys | Present | `executed` is false |
| Modules install and uninstall | Present | No isolated worker |
| MCP method filter over HTTP | Present | Not a socket |
| Monitoring range page | Present | control live test |
| Host facts, package count, service-unit count | Present | connector live test. Host install, start, and stop are not performed |
| Lab package and unit files | Present | `arcum-connector pkg` and `unit` change a directory only. Not dpkg or systemd |
| Local PTY exchange | Present | One program on this host. Not a remote PTY |
| Signed file stage and byte restore | Present | control live test. Process is not replaced |
| Invoices | Present | Open or void only. Capture returns provider unavailable |
| Signed upgrade journal and file-root copy | Present | `applied` is false. That rollback does not restore bytes |
| OAuth, payment provider, host containers | Not ported | A lab container file is written only when `runtime` is `lab`. No Docker daemon. Invoices are not captured |
| Ubuntu 24.04 / 26.04 | Not run | `docs/QUALIFICATION-UBUNTU.md` |
| ZNT | Deferred | — |

| Ship/Bridge, multi-Ship account membership, Master/Pilot, custom groups and labels | MAP-003 design; runtime pending | No new implementation credit |

| Universal Inventory, drag-and-drop, Marketplace rentals | MAP-005 design only | INV/MKT gates open; no runtime claim |

| Ship membership / typed Inventory domain validators | MAP-006 additive domain code; not wired to SSDB or HTTP | See current checkpoint; MAP/INV acceptance remains open |

| Ship safety preflight and route registry | MAP-007 additive validation; not wired to runtime | Unit/native fixture evidence in current checkpoint; full authority remains open |
