# Developer reference

**Compatibility boundary:** Current commands, routes and schema names below describe the existing runtime. The canonical target product model is [Ship and Bridge](ARCHITECTURE.md): one account, multiple Ship memberships, Master/Pilot roles, custom groups and labels. Do not mistake legacy tenant roles for the new membership model. No runtime rename or migration is included in MAP-003/004. Use the [current handoff](CONTINUATION-HANDOFF.md) for new development; this reference records compatibility, not a competing design.

Laboratory line 0.1.0. Not a production release. Pinned engine
`c2715349e4b3fdcfb517e6e86fd7510bdac91742`. Terms are in
[GLOSSARY.md](GLOSSARY.md). Compatibility is
[versions/0.1.0.md](versions/0.1.0.md).

Machine-readable copy: [reference/public-surface.json](reference/public-surface.json).
`sh scripts/verify-docs.sh` checks this file against that pin.

## Processes

| Binary | Role |
|---|---|
| `arcum-operations` | Tenant panel. `ARCUM_OPERATIONS_BIND` or `127.0.0.1:8080`. |
| `arcum-admin` | Platform panel. `ARCUM_ADMIN_BIND` or `127.0.0.1:8081`. |
| `arcum-connector` | Enrollment, one leased program, a local PTY exchange, heartbeat, and host counts. |

`ARCUM_SSDB_CONNECTION` is the connection file. Unset means `/v1` mutations return 503. The file may come from a dedicated deployment or one application on a shared engine. `ARCUM_PLATFORM_TOKEN` is the platform login secret and is not written. `ARCUM_FILES_ROOT` is the local file root. `ARCUM_RELEASE_PUBLIC` is a 32-byte hex key. `ARCUM_INSTALLED` defaults to `0.1.0`.

Legacy disposable fixture provisioning only (not the Ship-scoped target layout):

```text
ssdb init DIR
ssdb enroll DIR arcum-terminal private wake_window_ms=60000 wake_maximum=1000 records=4096 request_bytes=16384 output_bytes=65536
ssdb table DIR arcum-terminal create NAME SPEC...
ssdb serve DIR
```

Create every table in `arcum_store::TABLES` before `Directory::open`. Restating the same wake values is a no-op. A different wake value is refused. `ssdb migrate DIR APP TABLE ?SPEC` adds nullable columns. `ssdb migrate DIR APP abort` rolls back only an open migration. A finished migration stays; recovery is backup and restore. Stop `serve` before backup, restore, migrate, or table create.

## Already migrated native installations

`ARCUM_SSDB_NATIVE_SCHEMA_READY=1` opens the pinned native catalog without
rerunning the legacy-book migration at every process start. Enable it only
on a fresh native installation or after a known successful legacy migration.
Omit it (or set `0`) to preserve automatic migration. Other values fail
closed. This mode validates native schema bindings before binding the
listener; it does not grant permissions, change the store's read/write API,
or prove after-start SSDB availability. Qualify an authenticated read and
mutation through the candidate before any live promotion.

## Store

`Directory` uses frozen v1 for read, locate, update, remove, match, and commit. Commit is at most 16 changes on one table. Cross-table `put_many` is several commits.

Match is not a page. `list` and `list_capped` return every match or `StoreError::Limit`. The earlier in-process JSON page chain is not a storage format and is not a fallback.

`project_page` is the contract v2 projection page in row order. It is not a tenant filter. A full page can set `next_after` when that row was the last one; the next page may be empty.

`integer_page` is the contract v2 integer page on a durable integer index. Text fields are refused before the call. A missing index is `Limit` and is not replaced by a scan. Rows from other tenants are dropped after the index read, so a page can be shorter than `limit`. `more` and `after` follow the index, not the visible subset.

Opening a vault connection returns `StoreError::Vault` before a socket is opened.

## Connector

```text
arcum-connector
arcum-connector enroll TOKEN PUBLIC_KEY_HEX [CAP...]
arcum-connector enroll-stdin PUBLIC_KEY_HEX [CAP...] < PROTECTED_TICKET_FILE
arcum-connector exec SERVER_ID PROGRAM [ARG...]
arcum-connector heartbeat SERVER_ID
arcum-connector facts SERVER_ID
arcum-connector packages SERVER_ID
arcum-connector services SERVER_ID
arcum-connector pty SERVER_ID PROGRAM [ARG...] -- TEXT
```

`exec` runs one program on the agent host while a live terminal job exists. `pty` writes TEXT to one local program and reads it back. Shell interpreters are refused. The response field `remote` is false. `facts` stores `uptime` and `mem_available` from `/proc`. `packages` counts `dpkg-query -W` lines and does not install or remove. `services` counts `*.service` files and does not start or stop a unit. `heartbeat` inserts one monitoring row. A revoked server is rejected.

## Invoices and staged files

`POST /v1/invoices` creates status `open`. `POST /v1/invoices/capture` returns 503 `provider` and does not change the row. `POST /v1/invoices/void` sets `void`. There is no paid status.

`POST /v1/stages` checks the release signature, copies the current file to `name.arcum-prev`, and writes the payload. `process_replaced` is false. `POST /v1/stages/restore` copies the previous bytes back. The file and the audit row are not one commit. `/v1/upgrades` is still a journal: `applied` is false, and its rollback does not restore bytes.

The exact `.arcum-prev` suffix identifies updater-owned retained recovery
artifacts, not ordinary stage or restore targets. Both relative target
validators refuse a component ending in that suffix before any replacement
or backup copy. This prevents nesting a second stage over the retained
original or restoring a nested rollback into it. Existing retained artifacts
(including unexpected nested historical artifacts) stay untouched for
operator reconciliation. Restoring the original target still uses its
retained prior bytes, and the plain-file tree backup still includes those
recovery files. The signature, release-version check, existing target-error
response, trusted exclusive-root requirement and rollback lifetime contract
are unchanged. This is not a production upgrade, signed activation or
automatic rollback-retirement mechanism.


## HTTP

Panels do not share sessions. Routes are listed in `public-surface.json`.

| Route | Effect | Limit |
|---|---|---|
| `POST /v1/login` | Platform session from `ARCUM_PLATFORM_TOKEN`. | Token is not stored. |
| `POST /v1/tenants` | Tenant, owner, session, audit. | Platform only. |
| `POST /v1/servers` | One server in the caller tenant. | Known capabilities only. |
| `POST /v1/servers/revoke` | Sets `revoked`. | Does not delete the row. |
| `POST /v1/servers/key` | Replaces the public key. | Refuses a revoked server. |
| `POST /v1/monitoring/range` | Integer page on `at`, then tenant filter. | `filtered_after_index` is true. |
| `POST /v1/pages` | Projection page. | Platform only. `tenant_filter` is false. |
| `POST /v1/terminals` | Job lease. | 8h, 30m idle, 32 open. Not a PTY. |
| `POST /v1/files/read` and `write` | Files under `ARCUM_FILES_ROOT`. | Relative paths. `..` is rejected. |
| `POST /v1/deployments` | Checks capability and writes `queued`. | `executed` is false. |
| `POST /v1/upgrades` | Signature and optional file-root copy. | `applied` is false. |
| `POST /v1/upgrades/rollback` | Journal state only. | `restored` is false. |
| `POST /v1/mcp` | Tenant methods `list_servers` and `get_server_status`. | Not a socket. |

## Errors

| Store | HTTP |
|---|---|
| Missing connection or engine | 503 `ssdb-unavailable` |
| Missing row | 404 |
| Tenant mismatch | 403 `tenant.boundary` |
| Match or page limit | 413 `limit` |
| Vault | 503 |

A conflict on a projection page is 503. The wire does not distinguish conflict from a refused index.

## What this line does not do

Interactive remote PTY, package and container workers, OAuth, payment capture, a second database, and in-place downgrade of a finished column migration.

## Browser panels and demo credential

Operations and Administration serve separate pages at `/`, with local assets at `/demo.js` and `/demo.css`. Operations accepts existing, expiring tenant access tokens. Paste the token into the sign-in form; the browser keeps it in memory rather than in browser storage or in a URL. A page sign-out drops the credential locally and does not revoke the underlying session. The Administration page remains read-only and separate.

| Operations route | Behavior |
|---|---|
| `GET /v1/session` | Authenticate the stored bearer and return its tenant ID, role, and expiry in Unix seconds. Operations only. |
| `GET /v1/servers` | List this tenant's registered servers. A record does not prove a connected agent or host reachability. |
| `POST /v1/user/servers` | Tenant owners register a name only, with a fixed `inventory.read` grant. Unknown fields are refused. |
| `GET /v1/user/audit` | Tenant owners read this tenant's audit records through the existing store. |
| `GET /v1/user/servers/{id}/health` | Tenant owners inspect an active inventory-enabled server's recent persisted heartbeat and host samples. This is not a reachability test. |
| `POST /v1/user/enrollment` | Tenant owners request an expiring, audited, inventory-only ticket for a new connector. Send exactly `{}`. It does not attach to a registered row. |
| `POST /v1/demo/login` | Optional shared read-only demo. |

If publishing behind HTTPS, allowlist only the Operations page, its assets, health, and the exact method and path pairs above. Keep the broader internal `POST /v1/servers`, the general audit endpoint, all other APIs, and Administration private. Private operators can provision a dedicated tenant owner through the existing Administration API. The viewer demo never inherits the owner token or permissions. This is not OAuth, remote terminal execution, or a package/service/container manager.

To enable demo access, set `ARCUM_DEMO_CREDENTIAL_FILE` for the Operations process to an absolute physical 0400/0600 file in a protected directory. The JSON fields are `username`, `password_sha256` (lowercase hex SHA-256 of a random 32-byte hex password), `tenant_id`, and `viewer_token` (an existing, expiring tenant viewer bearer). The configured viewer is revalidated against the native store before successful login; audit failure prevents disclosure. Keep this file out of the repository. Shared login is rate-limited, is not MFA or OAuth, and never accepts a platform role. Preserve TLS and a network allowlist. Restart Operations with a renewed file before token expiry; do not provision a demo tenant with real host or customer data.

## Recorded health and connector enrollment

A server record alone does not show connection or reachability. Health reports `recent`,
`stale`, or `unknown` using observed samples; a heartbeat is recent at up to 120 seconds.
The scan is bounded to the previous 15 minutes. Missing samples or an incomplete page scan
remain unknown. Legacy monitoring rows do not attest to the producer's identity.

Browser enrollment issues only `inventory.read`. The existing private connector CLI and
pin-compatible SSDB connection redeem it as a new record; this does not enroll a remote VPS
from the browser, expose the SSDB socket, or transport SSH keys. The claim compares the exact
observed enrollment row and native version and is never retried over a changed record.
SSDB has no cross-table atomic commit. If enrollment is interrupted after claim, the ticket
stays spent even if there is no server record; inspect before issuing another ticket. Older
connector builds do not implement this claim check and must not consume newly published
browser tickets. Use `enroll-stdin` with a protected input file or pipe to keep new tickets out of shell history and process arguments.

## Read-only tenant files

Set `ARCUM_FILE_BROWSER_ROOT` for Operations only to a private, service-owned
physical directory. Each authorized tenant gets one service-owned subdirectory
named by its lowercase UUID. The default is disabled. Never use the legacy
file root, a host root, a credentials directory, or a shared home directory.

`POST /v1/user/file-browser/list` accepts `{"path":""}` for a tenant root or
a relative directory. It returns at most 128 entries and a truncation marker.
`POST /v1/user/file-browser/read` accepts `{"path":"relative/name"}`, returning
at most 64 KiB as `content_hex` plus the byte count. The browser previews UTF-8
text on explicit request. Kernel-relative directory handles deny links and
mount crossings. Only successful reads and listings are returned, and only
after a tenant audit record with an opaque ID commits. These read endpoints cannot write, upload, delete, execute, or fetch from a remote host.

## Operations workspace

See [Operations workspace](OPERATIONS-WORKSPACE.md) for the original
responsive, task-focused dashboard. Browser navigation does not grant
capabilities: it groups existing scoped workflows and loads details only
when requested. Session tokens are never written to browser storage.

`GET /v1/user/jobs` returns at most 32 recorded jobs for a real Operations
tenant owner, with `id`, an optional validated same-tenant `server_id`,
known `kind` and `state`, and nullable Unix-second timestamps. Unknown
legacy rows are omitted and the native limit fails closed. The route does
not give out commands, arguments, output or approval material, and cannot
create, dispatch, claim, cancel or execute jobs. A stored record does not
prove current execution.

## Tenant file creation, lifecycle controls, and invoice history

Operations accepts create-only uploads through
`POST /v1/user/file-browser/create`, strictly `{path,content_hex}`, at most
64 KiB decoded, and single empty folders through `POST /v1/user/file-browser/mkdir`
with `{path}`. Existing entries are not overwritten. This is an opt-in
local tenant workspace, separated from the legacy file root and disabled
unless `ARCUM_FILE_BROWSER_WRITE=1` is set. The service checks up to a 256-entry
tenant limit, a 16 MiB total size limit and a 16-component depth limit while
holding the tenant directory lock. Unsupported filesystem operations fail
closed. No remote browse, host file edit, overwrite, deletion, or execution.
An intent audit precedes publication; completion is recorded after filesystem
sync. If the response reports an uncertain outcome, check the file listing
and opaque audit intent before retrying.

`POST /v1/user/session/revoke` has an empty body and affects the verified
current tenant session only. It rejects the configured shared demo and
platform sessions. Ordinary Disconnect only drops the in-memory browser token.
Revocation verifies the exact original native row and requires its version
on deletion. It does not cancel work already authorized. A confirmed revoke
may separately report `audit_recorded: false` if the final audit write fails.

`POST /v1/user/servers/revoke` accepts only `{id}`. It revokes tenant connector
authorization, not the operating system or host. Server revocation and private
key rotation compare the exact originally authorized native record and version.
On conflict, reread the server before retrying. `audit_recorded` reflects
completion evidence, separate from the confirmed native server state.

Health may display stored package counts and stored service-unit file counts,
only when the server still permits those observations. These are not available
packages, running processes, or management controls.

`GET /v1/user/invoices` returns up to 64 invoices for the tenant owner only.
Amount and due are exact stored decimal integers with no implied currency or
unit; allowed states are open and void. If the bound overflows, the request
returns `limit`, not a partial or cross-tenant page. No payment provider or
payment capture is exposed.

## Reversible tenant trash

`POST /v1/user/file-browser/trash` accepts exactly `{path}` for a regular file.
`POST /v1/user/file-browser/restore` accepts its exact `{receipt:{id,path}}`.
Both require a regular tenant owner and opt-in `ARCUM_FILE_BROWSER_TRASH=1`.
Each private tenant root must contain its own pre-provisioned service-owned
0700 `.arcum-trash` directory. Keep the receipt; there is no browser trash
listing or purge. Restore only the original path and never replace it.
Both operations share the create quota lock, use same-filesystem no-replace
moves and sync both directories before completing the audit. An uncertain
response is not a success receipt. Inspect the workspace and keep any
associated recovery receipt; do not blindly repeat the request. This is
not remote host file access or permanent deletion.

## Inventory timestamp and signing primitives

`arcum_domain::inventory_telemetry` checks a canonical, short-lived Ed25519
sample against a trusted server, tenant, key epoch, inventory capability
policy, and exact next sequence. Verification does not consume the sequence.
A later intake must atomically persist both observation and cursor under
current authorization. No intake endpoint, key provisioning, independent
connector stream, or public listener is included.

## Disposable signed handover rehearsal

The `operations_handover_lab` example in `arcum-updater` takes an empty
private scratch directory and two trusted distinct Operations binary paths
and SHA-256 pins. It uses a fixture signing key only. It launches real
temporary loopback processes without an SSDB connection to check signature
denial, failed candidate start, candidate health, and exact prior bytes
launched before retiring the candidate. It is not a production upgrade,
database-ready probe, real ingress cutover, or database migration.

## Read-only MCP

Use `arcum-mcp` with `ARCUM_SSDB_CONNECTION` and an existing tenant bearer in `ARCUM_MCP_SESSION_TOKEN`. This subprocess uses newline-framed JSON-RPC stdio, protocol revision 2025-11-25. It exposes only tenant `list_servers` (64-record bounded match, not a page) and `get_server_status` (registration state, not a reachability probe). Requests revalidate the bearer. There is no listening socket, shell, job, write, or platform tool. The read-only startup path does not migrate legacy records. The previous private HTTP adapter remains for existing callers. See the [MCP transport specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).

## Schema maintenance

`arcum-schema describe` prints the private enrollment policy and all schema table definitions as JSON without opening the engine or writing data. For an existing pre-invoice private deployment, stop that deployment's `ssdb serve` under a maintenance window and take a native backup. Then invoke `arcum-schema invoices ABSOLUTE_SSDB_BINARY ENGINE_DIR` with the trusted binary built at the pinned revision. It refuses inappropriate profiles, missing predecessor tables, and an active socket. Compatible repeat runs are no-ops. A successful offline DDL can advance a shared engine policy epoch; it does not claim uninterrupted unrelated applications. The client catalog confirms name, width and publication metadata, not same-width column type attestation. Resume serving and verify data and application health. A committed DDL is not undone by restarting the old binary.

## Session and staged files

Bearer expiry is exclusive; absent/invalid expiry or unavailable wall clock fails closed. Stage and restore use atomic file replacement in a trusted, exclusively managed directory. A retained rollback blocks a second stage. Restore preserves rollback bytes for retry; retire the retained rollback deliberately before another stage. An uncertain durability error means inspect the filesystem and recover before retrying. This is not process handover, a running upgrade, or backup/restore of the database.

### MAP-002 scoped mapper (additive lab library)

`arcum_store::mapper` exports Visibility, Protection, Purpose, ScopeKey, RecordRef, RackIdentity, RackRoute, TenantMapper and Registration. Only the tenant-authority PRIVATE/PROTECTED registration target is admitted. The native PRIVATE connection must have the expected building/flat/principal/epoch/policy epoch, exact records + servers catalog, and pinned record/request/output limits. Scope keys and connection paths originate in trusted provisioning, not request bodies. The mapper returns ID/name/revoked and has no mutation/activation API. Existing application routes are unchanged; no native read-only credential or complete tenant custody claim. See [MAP-002 laboratory evidence](../checkpoints/evidence/MAP-002/).

## MAP-005 target design compatibility

Universal Inventory replaces the server-only target abstraction, not the existing physical schema. Resource adapters, layout, acquisition orders, allocations and usage models are specified in canonical architecture. Existing server IDs and legacy routes remain; no provider/payment APIs or migration.

## MAP-006 additive domain validators

`arcum_domain::ship` exports ShipRole, ShipMembership, ShipMemberships, ShipContext and ShipError. Validate a complete authoritative per-Ship snapshot with a nonzero policy revision, unique membership IDs, unique active User memberships, exactly one active Master and no foreign rows. Select a context only for an already authenticated User. Revalidate against current authoritative snapshot (Ship, active user, role, membership ID/revision and policy revision); require_master is restricted to a current primary Master. Selection is not authentication and grants no resource operations.

`arcum_domain::inventory` exports ResourceType, InventoryResource, ResourceRelation, RelationKind, RelationRule, InventoryError and validate_inventory. The trusted adapter registry supplies versioned types and allowed edge kinds/source/target pairs. Validate complete per-Ship resources and relations, stable IDs, revisions, registered types, scope, edge endpoints, uniqueness and acyclic Hosts/Runs containment (iterative topological traversal). AttachedTo/DependsOn are not containment. This is input/domain validation only, not an adapter execution service, persistent graph, group/label implementation, layout, authentication or authorization. Never expose these as direct untrusted request-body snapshot APIs. Native SSDB remains the persistence target; no in-memory database was introduced.


## MAP-007 security preflight

arcum_domain::safety exports Action, GrantTarget, Grant, ResourceState, SafetyError and check_resource_action. This is a preliminary policy decision using trusted current storage snapshots. It is not authentication, an exact capability/lease, a group mutation, a provider order or execution authorization. It refuses expired/revoked/foreign grants, stale membership/policy, read-only management, inactive or expired allocations and all paid/transfer actions. ShipContext::policy_revision exposes the already selected revision.

arcum_store::route_registry::RouteRegistry validates trusted descriptor sets; resolve returns only exact ScopeKey. Only existing PRIVATE/PROTECTED registration purpose admitted at the pinned engine. Duplicate logical scope, physical RACK or principal rejected. The existing TenantMapper remains compatibility code, and direct open is not globally prevented. No persisted authority or credential registry. The extended mapper_live test uses validated routes against actual SSDB.

## MAP-008 native lifecycle compatibility

The canonical Mapper and Architecture now explicitly include the pinned native DROID/SWITCH lifecycle. This is documentation only: no new libssdb capability, RACK key export, native state API, activation command or VAULT route. DESK remains available; CRITICAL is sealed by default by design and the ordinary client refuses VAULT. Do not use a historical marker as current native state. Refer to the pinned engine's conceptual contract and actual qualification evidence separately.

Native CODE_ONLY remains the default. DROID CORE is optional, disabled by default; the pinned advisory backend accepts bounded typed metadata only. No R2D2, AI model, inference, native key or new provider adapter is integrated in Terminal by MAP-008.


MAP-009: [anchored mapping reference](reference/INVENTORY-MAPPING.md) distinguishes actual legacy native fields from target logical tables, adapters and per-scope placement. No runtime API or schema change.


MAP-010 adds target mapping IDs MAPT-047–055, REL-13–16 and ACT-11–15. Existing read-only MCP stdio and two tools are unchanged; no new remote endpoint, credentials, signer or operating policy API.


MAP-011 mapping v3 adds MAPT-056–074 and SCP-12–17; no new native schema, payment route or admin API.

## V4-001 offline bundle staging and domain candidates

See [installer guide](../installers/README.md). Command: `python3 installers/install.py BUNDLE PREFIX MANIFEST_SHA256`. Only a complete lab-only bundle with an independently trusted manifest SHA-256 and exact native engine pin is accepted. Fresh user-controlled prefix only; no services started, no migration or payment. Rust economy candidates are not compiled or wired. Existing runtime commands and routes remain unchanged. Nine Python fixture tests passed; inherited V3 qualification is historical only.

## V4-002 local build and signed staging

See [installer guide](../installers/README.md) for the local locked build runner and Ed25519 signed lab bundle commands. All 18 synthetic installer tests passed. The full native build/test runner was not executed (missing Cargo); no new runtime route, schema, or production qualification. Signed staging verifies a separately trusted publisher key and existing lab manifest constraints, not provenance or OS compatibility by itself.

## V4-003 delivery and offline dependency bootstrap

See [milestone ledger](V4-MILESTONES.md) and [offline import](../installers/README.md#offline-dependency-import-v4-003). 27 synthetic installer and import tests passed locally. Actual dependency archives, full source and pinned Cargo Git source still need transfer; no runtime or native qualification claim.

## V4-004 internal exact-lease candidate

`execution_authority::{Binding, Lease, CurrentAuthority, verify_exact_lease}` is an internal source candidate, not a network API. Uses fixed-width domain-separated bytes, Ed25519 strict verification and SHA-256 operation digest; exact current scope/generation/grant/tool/adapter/parameter binding, half-open time interval and operating-mode ceiling. Trusted current authority must be independently assembled and revalidated; do not accept caller-supplied snapshots. A 300-second maximum candidate lease TTL may be narrowed by policy. Verification does not consume nonce, audit, reserve concurrency, execute a tool, or revoke running work. Atomic durable admission and actual connector fencing must be implemented and tested before wiring; five Rust tests are unrun. Existing API and storage unchanged.

## V4-005 offline source preparation

See [installer guide](../installers/README.md#offline-source-and-directory-sources-v4-005). The two new Python tools materialize exact Git bundle commits and lock-checked directory sources including the pinned libssdb tree. Local build runner supports --vendor VENDOR_DIR. 44 fixture tests pass, not native or Cargo source-replacement qualification; the actual private source bundles and compiler are unavailable locally. No runtime API, schema, or engine pin change.

## V4-006 local metering and native fixture

The pure reservation reconciler consumes already authenticated reports. Each report must match the full allocation, Ship pair, resource, quote and immutable rate. Four principals must be distinct. Duplicate evidence, overlapping reports or impossible consumption are refused. Gaps and unknown time remain pending. Reserved, fully delivered and consumed time are separate. This function neither authenticates, persists, posts nor authorizes payment.

The native build runner creates a short private temporary root for Unix sockets and explicitly provisions the mapper fixture directory. Mapper uses ARCUM_SSDB_BIN, with legacy SSDB_BIN as a fallback for direct calls. A subprocess exit before startup is reported with its stderr.

## V4-007 signed meter evidence

Use the public reconcile_signed_reservation entry point with current distinct pinned meter and reviewer Ed25519 keys and nonzero epochs resolved from scoped authority. The fixed-width big-endian v1 report signs the allocation, both Ships, resource, quote, actual rate/SLA, actors, evidence identifier, measurement interval, service verdict, consumption and both epochs. The separately tagged review signs that exact transcript and the exact meter signature. Matching identifiers or cryptographic integrity alone do not establish independent enrollment or custody. The function neither admits evidence to persistent storage nor grants posting or payment authority. Deduplication across calls requires the native authoritative store.

## V4-008 inert stage interruption

A new cooperative stager locks the trusted real parent via Linux flock; do not mix legacy stagers in that parent. Staging synchronizes binary bytes/modes, metadata and directories before renaming. A failed parent sync after renaming is reported as uncertain instead of deleting or replacing the prefix. Use the independently pinned verification key and original signed bundle to check any visible prefix with bundle.py verify-stage. No content is edited and no service activation follows verification.

## V4-009 signed pack interruption

Pack and stage now share the trusted-parent Linux flock. Pack synchronizes binary bytes and modes, metadata, signature and staging directory before rename, then synchronizes the parent. An uncertain post-rename sync preserves the visible bundle; verify-bundle verifies its independently authenticated manifest, fixed file set and exact binary bytes without installing anything. An absent destination may be packed again after process loss. Legacy pack and stage must not run concurrently in that parent.

## V4-010 scoped Ship membership snapshot

Logical MAPT-003 ship_memberships maps to native lab table ship-memberships (native label grammar excludes underscore). Exact fixture column order: unique text membership_id, text ship_id, text user_id, text role (MASTER/PILOT), text state (ACTIVE/REVOKED), integer revision. ShipAuthorityReader resolves a trusted route registry and exact PRIVATE/PROTECTED identity; requires a narrow two-table catalog including default records. One bounded Match rejects at the result ceiling; typed decode and domain validation reject malformed or ambiguous membership sets. The route policy revision is a trusted descriptor, not yet durable policy fencing. No writes exposed by the reader, but the underlying credential is not proven read-only. No migration or runtime authority wiring. Native test on Ubuntu 24 passed after correcting fixture label and row numbers; store projection-page legacy suite failed EAGAIN independently.

## V4-011 fenced MAPT-003 physical support rows

The existing lab ship-memberships table retains six columns and requires a reserved row 1. Its unique id is @authority-fence-v1, ship_id is the real Ship, user_id is a canonical decimal next physical row, role FENCE, state ACTIVE, integer revision the current policy revision. Membership rows start at 2; the reader obtains members and fence in one bounded native Match and rejects missing, stale, malformed or oversized sets. Audit-intent support rows use @intent/<request UUID> as the unique id, @intent/<Ship UUID> as the discriminator in column 1, actor UUID, ADD_PILOT or REVOKE_PILOT, target membership:user UUID pair and resulting policy revision. They are not logical membership rows or canonical SCP-08 audit events. A Master-only mutation applies exactly three native Commit changes in ascending row order: expected fence native version update, membership insert/update, unique intent insert. Native rejection/unknown outcome is not automatically retried; reconcile under the newly current scope and Master context. Returned scope is not an automatic credential or route issuance. Native records and Match bounds are explicit; no cross-table atomicity, no Master transfer, no runtime wiring, no durable cross-process custody qualification, no canonical audit projection. The underlying enrollment remains trusted and has native write grants; API narrowing alone is not a read-only credential.

V4-011 reconciliation hardening (Ubuntu 24.04): reject physical intent rows at/beyond the authorized next-row fence, reserved row 1, row 0 and zero native versions. 11 store unit tests and the real native fenced membership fixture passed, including direct injection of an otherwise valid out-of-fence intent, valid intent reconciliation, concurrent CAS, restart and cross-Ship isolation. No additional full gate closure or runtime wiring. See [checkpoint evidence](../checkpoints/evidence/V4-011/intent-reconciliation.md).

V4-011 Inventory organization implementation (INV-03, MAPT-016–020): internal Rust organization engine now supports create/rename/delete of groups and labels, resource assignment/removal, personal/shared layout move/removal, deterministic ordering, unique scoped identities, exact membership-bound resource/target grants and optimistic revisions. Group assignment/removal and group deletion produce a new policy revision; labels and layout do not change execution, ownership, enrollment, or billing. The replacement candidate requires a native transactional writer and authenticated Bridge integration; no new HTTP routes, persistent organization writes or gate closure.

V4-011 native Inventory organization adapter (INV-03, MAPT-016–019, SCP-02): added internal ShipOrganizationStore with typed group/label/assignment support rows in the lab ship-memberships physical table. Active rows use @org/<Ship UUID> as discriminator, retired IDs remain unique, and an atomic native Commit updates the shared allocator/policy fence, affected organization rows and a unique @org-intent request record with the typed-operation v1 digest. Bounded snapshots re-read the fence after the organization Match. Group assignment changes fence old membership scope. Group deletion is denied until layout references in SCP-03 can be checked; layout mutation is not stored in SCP-02. Internal trusted resources and grants must be supplied against the same fence; qualified resource/grant loading and authenticated Bridge wiring remain required. This is a physical lab candidate, not a replacement canonical logical mapping or a deployed migration. Ubuntu 24.04 cargo check --offline --locked -p arcum-store passed; native execution was not exercised in this change. No additional gate closure.

V4-011 bulk authority, enrollment and commercial implementation: added common_authority (MAPT-021/047–055) for member/MCP grants, signed exact request proofs, per-Ship delegation, typed operation/connection pins and lease preparation; enrollment (MAPT-022/023) for device-key-bound one-time tickets, signed claim, generation replacement and idempotent receipt; marketplace (MAPT-032–037) for immutable quotes, scoped spending, shared underlying capacity, reservation/order candidates, unknown outcomes, verified allocations and release fencing; finance (MAPT-064/066–069/073) for balanced append-only posting candidates, exact corrections, independent review/appeal, separate settlement approval and sandbox-only reconciliation. Added native ShipPolicyStore and ShipEnrollmentStore in the existing lab authority table: mode transitions initialize LOCKED, ticket issuance/spend, generation replacement/revocation, shared allocator CAS and immutable local intents. All native additions use official pinned libssdb. Internal typed records and trusted same-fence inputs only; no public routes, native commercial posting, processor send, production activation, new gate closure or claim of runtime integration. Ubuntu 24.04 cargo check --offline --locked -p arcum-store passed; full unit/live suites not run. Scope layout and exact native commercial placement remain canonical and unchanged.

V4-011 native access/admission implementation (MAPT-021/024/026/048/049): ShipAccessStore adds native member grant creation/revocation, exact parent-grant delegation, device-signed MCP session registration/revocation, native one-time challenges and request intents. ShipLeaseStore resolves the actual native membership, organization, grant/source, operating mode and enrollment generation against a common fence; checks the independently supplied trusted tool/issuer/resource/connection inputs and exact signed lease; atomically stores unique job/nonce and an active concurrency slot. Dispatch is claimed once with current authority revalidation (a new MCP challenge for dispatch), cancellation retains slots for uncertain/running work, and terminal reporting verifies the original device signature plus independently confirmed terminal closure. No automated resend or expiry-based slot release. Supports finite lab record/wake/response budgets and fails closed on exhaustion; retention/compaction, credential custody, actual executor, authoritative registry loaders, canonical audit/work placement and public runtime/Bridge integration remain gated. Stored grant/lease JSON is typed internal metadata, not an authority claim accepted from a client. Ubuntu 24.04 cargo check --offline --locked -p arcum-store passed; no unit/live suite or native execution was run in this batch, no additional gate closure, no production service activation.

V4-011 native runtime registry and bounded read execution batch (MAPT-006/015/050/051/054/055): ShipRuntimeRegistry persists stable brought-in resource metadata, qualified connector bindings and bounded read execution policies with native allocator CAS and intent records. Native relation adapter validates complete typed graphs, both endpoint grants, containment cycles and revision fences; no destructive host actions. Current device generation, independent host identity observation and signature, active issuer/tool catalog, resource and policy revisions are checked before resolving member/MCP read leases. Added typed host-facts and bounded file-read contracts, dispatch envelopes and connector-side execution requiring separate pinned dispatch and lease signatures, current local authority, local host/generation pins, durable per-device nonce consumption and Linux openat2 beneath/no-symlink/no-mount traversal. Added separate opt-in NativeBridge Axum router for /v4/ship and grant-filtered /v4/ship/inventory (including visible nested relations), with account identity supplied only by authenticated middleware; never legacy tenant header/bearer conversion. Native qualification is not claimed. No authenticated middleware, qualified platform catalog loader, independent host observer/dispatch signing custody, separate-process transport, real remote writes, full Bridge UI, or production service cutover is enabled. Native records remain lab physical candidates; canonical placement and storage limits unchanged. Ubuntu 24.04 cargo check --offline --locked -p arcum-store -p arcum-connector -p arcum-control passed; no live or full test suite run; no additional acceptance gate closure.

V4-011 signed read delivery and Bridge batch (MAPT-024/026/050): typed read dispatch is now persisted atomically with the native job dispatch claim; new bounded framed request/reply protocol checks exact lease, operation, job, generation, nonce, dispatch digest, time and output digest. Connector one-shot worker executes through the existing local read adapter, with independent current-authority and device signer interfaces, and can use a protected Unix socket with peer UID and I/O timeouts. Controller coordinator performs one positive native claim, separate dispatch signing, one delivery attempt, signed receipt verification, independent terminal-closure check and native completion. Completion writes receipt metadata, terminal state, event and slot release atomically; identical already-committed receipts reconcile without releasing twice. Result bytes are ephemeral and not persisted in the authority RACK. Unknown/missing replies, cancellation races and uncertain commits retain the appropriate unresolved state; stored dispatch never permits resend. Native Bridge read-only page, styles and script now display current Ship, grant-filtered Inventory/relationships and own operation history from native APIs, with no legacy fallback or mock data. Current member grant and own-job projections are bounded and fence checked. The existing serde_json version is now a direct domain dependency; the SSDB pin and logical mapping remain unchanged. Ubuntu 24.04 cargo check --offline --locked -p arcum-store -p arcum-connector -p arcum-control passed. No live/full suite, no production activation or new gate closure. The worker/coordinator require authenticated confidential transport, qualified local authority retrieval, independent observer and signing custody; there is no deployed cross-host listener or complete account-auth middleware. Connector journal still retains nonce only, so a lost reply before receipt persistence cannot be reconstructed from that journal. Write/PTY, commercial persistence, full Bridge/Admin and installer lifecycle remain gated.

Inventory-type capability rule (user clarification): Bridge is the Ship control plane; operational tools belong to specific versioned Inventory types and qualified adapters, never universal Ship actions. Server PTY/files/packages/services are examples for eligible server adapters; containers, databases, storage, network, applications, agents and custom types expose only their declared typed operations. A group, nesting relation, ownership, or paid allocation does not create operational authority. Commercial persistence belongs to Terminal/Marketplace and authorized Ship/provider commercial scopes, not arbitrary resource tools. Platform Administration and product installer lifecycle are separate surfaces; resource-specific install/deploy actions are separately typed. Implemented exact resource-type/version pins on ReadTool and common Tool, checks at runtime binding creation, operation resolution, common authority and connector execution, and typed-request digest v2 binding both types. Old v1 request digests must not authorize new dispatch; outstanding jobs require reconciliation, not replay. UI capability discovery must use effective type/adapter, instance, grant, mode and allocation constraints. Existing read-only Bridge remains unchanged; write/PTY and other type-specific adapters are not implemented by this correction. Canonical mapping unchanged. Cargo check for store, connector and control passed; no full tests or deployment.

V4-011 Inventory-type workspace batch: added a native resource-specific capability discovery projection and authenticated opt-in GET /v4/ship/workspace. It checks selected Inventory visibility, exact registered resource type/version, matching member grants and group revisions, binding, enrolled generation, issuer, execution policy and operating mode against the common fence. Results are discovery candidates only; fresh host evidence, concurrency, lease, allocation and dispatch admission remain required. Rental execution is marked unqualified in this view until an entitlement loader exists. Added separately catalog-pinned FileStat and DirectoryList typed read operations to the bounded connector and wire contract; file metadata is size/mtime only, directory preview is names only (max 32, scan capped at 256, explicit truncation/omission), rooted below the qualified directory without symlink or mount traversal. Connector local authority now also pins the exact ReadTool kind; HostFacts is server-specific. Bridge HTML/CSS/JS now uses a plasma violet/cyan control-plane layout with Inventory type filters, resource search, selected resource workspace, operation eligibility/reason cards and resource-specific own-job history. No universal PTY/write controls or synthetic data. No execution action is exposed by this read-only interface. Native placement, SSDB pin and canonical type registry preserved. Ubuntu 24.04 cargo check --offline --locked -p arcum-store -p arcum-connector -p arcum-control passed; full tests, live execution, browser validation and deployment not performed. No new acceptance gate closure.

V4-011 native commercial storage batch: explicit opt-in commercial lab routes preserve PRIVATE/PROTECTED SCP-06 Ship commercial, SCP-12 provider capacity and SCP-16 accounting scope separation, rejecting physical/principal aliases. Dedicated commercial-v1 table, offline empty-table fence initialization, bounded typed rows and allocator CAS via pinned libssdb. ShipCommercial persists immutable quotes and actor/grant/quote-pinned acquisition intents with idempotent reconciliation (not accepted orders or spend permits). CapacityWriter registers independently qualified underlying pools, atomically reserves non-overlapping/divisible capacity with unique hold and customer/order keys across offers, blocks new admissions for overdue unresolved holds and records independently verified release evidence. Ledger appends balanced accounting manifest and separate immutable lines in one native commit, checks prior event/idempotency/line/reversal identities, and reconciles exact persisted lines. All are internal lab adapters; trusted current account, membership, grant, provider/evidence custody must be supplied by qualified services, not browser claims. No cross-RACK atomicity, no budget debit/credit, provider send, allocation activation, live payment or settlement. No actual commercial RACK provisioned or native live workflow exercised. Full coordinator, qualified budget/hold protocol, public catalog, billing projections, processor custody and runtime activation remain gated. Ubuntu 24.04 cargo check --offline --locked -p arcum-store -p arcum-control passed, no full tests or deployment, no acceptance gate closure. Canonical mapping and pinned engine unchanged.

V4-011 integrated native runtime and commercial lifecycle batch: synchronized the parallel commercial persistence parent 603c879. Added Ship-commercial budget funding receipt, atomic budget hold/order creation, independent capacity lookup before one-time provider dispatch claim, unknown-state retention, verified allocation, own-order projection, expiry/release and independently confirmed rejected-order refund. Released orders retain funds until qualified ledger reconciliation; no processor/provider send or live money. Added explicit loopback native Bridge listener to arcum-operations (ARCUM_NATIVE_BRIDGE_CONFIG), protected operator-provisioned short-lived account token verification on every request, HTTPS-origin-checked browser sign-in and secure HttpOnly SameSite cookie, sign-out and optional separately routed own-acquisitions projection. Session verifier file is lab operator provisioning, not canonical SCP-01 account persistence or OIDC. Typed operation catalog now supports exact server/storage FileCreate (<=2048 bytes, separate payload digest, no overwrite, private qualified write root, durable nonce and rename-no-replace); previous read-only entry points reject mutations. Connector and controller wire carry ephemeral payload only, not raw file content in the native authority record. Bridge discovery shows type-specific operations; no public execution route is activated. Added exclusive fresh native Ship bootstrap (one commit for Master, LOCKED mode, explicit visibility-only grant and intent), commercial bootstrap CLI and signed-bundle Linux x86_64 foreground lab install/run supervisor with independent RACKs, protected session provisioning, dedicated child cleanup and no legacy fallback. New code has workspace cargo check and JS/Python syntax checks only; no actual install/live run/full test suite, production deployment or acceptance gate closure. Cross-host transport/independent signer and authority custody, continuously fenced PTY, other specialized operations, verified provider/processor integration, canonical platform Admin modules, native account/work/audit placement, backup/restore/upgrade/migration and qualification remain unresolved. The installer is a fresh-lab candidate, not a qualified production release.

V4-011 native Administration batch (MAPT-056/061/064/067/068/069/072/073, SCP-01/12/13/15/16 and separate Audit): added explicit signed exact operator grants with immutable issuance/revocation events, protected platform/verification/case/audit lab route profiles, verified directory metadata, independent signed verification attestations, bounded complete signed metering reconciliation with replay index, anti-cheat observation/review/appeal, dispute review/appeal, redacted billing and capacity projections, sandbox settlement proposal/approval/unique processor claim/unknown/reconciliation, append-only redacted audit metadata. Settlement reserves one posted ledger transaction and blocks generic reversal of reserved source; no live money, provider send or processor call. Added separate loopback native arcum-admin listener, independently provisioned operator sessions, origin-checked browser login, signed grant import, scoped read-only data APIs and plasma UI navigation for all nine modules. No Ship account token or legacy platform token conversion. Native grant verification on each data request and revalidation after cross-RACK reads; internal cross-RACK writers are not public mutation routes and require separately qualified current evidence/actor custody, not atomic cross-RACK authorization. The UI is nine scoped record views, not complete operator write workflows; directory/verification/audit/case ingestion workers, qualified provider/processor and external signers still require integration. Added fresh-exclusive native Administration RACK initializer and operator session provisioning script (installer tooling only). Cargo check --offline --locked --workspace passed; JavaScript and installer Python syntax passed. No live/full tests, production deployment or acceptance gate closure. No new database or engine change; canonical mapping unchanged.

V4-011 Server Inventory batch: preserved the deployed laboratory Bridge design (navy/cyan/plasma Ship visualization, Inventory boxes, Servers list/inspector, resource quick menus and server-specific tabs) and form-compatible same-origin Referrer-Policy. Added MAPT-007 typed native server description with exact enrolled-device Ed25519 signature, host identity, resource/generation/revision fencing, and immutable import intent in the existing SCP-02 authority table. Import accepts only a completed ServerDescribe job whose committed receipt, output digest and exact native dispatch agree; independent host match and explicit RegistryGrant remain trusted internal inputs. The workspace returns static kernel/architecture/logical CPU/RAM details and current versus historical generation, enrollment and binding state; none means live telemetry. Added three server-only typed operations ServerDescribe, ServerMetrics and ServiceStatus using the existing InventoryRead capability and separately qualified tool IDs. Linux metrics read bounded procfs files (CPU cumulative ticks, memory, load, uptime); service status reads three systemd fields with exact unit syntax, no shell, bounded output and two-second timeout. ServerDescribe worker signs the typed description and terminal receipt. Existing file operations retain independent grants and the adapter-specific root. Server tabs filter registered operations exactly; related resource links come only from the visible relationship projection. No public execution or enrollment mutation route, live telemetry persistence (SCP-04), PTY or service mutation activation. No fabricated data. Existing live demo service left running; this batch is development source, not deployed. Native production qualification and full tests remain open. SSDB pin unchanged.

V4-011 server enrollment batch (MAPT-006/007/022/023, ACT-05): added native-enroll local operator registration and exact device-key-pinned first-ticket issuance, separate loopback HTTPS reverse-proxy gateway at POST /v4/enrollment/ticket and /v4/enrollment/claim, and arcum-enroll non-root Rust client with locally generated Ed25519 identity, bounded confidential HTTPS via system curl, protected persistent request/receipt state and no SSDB access. Master custody is explicitly configured; local RegistryGrant and IssueGrant remain trusted operator inputs, not browser grants. Ticket expiry 600s; read-only InventoryRead ceiling; no automatic replacement, no raw ticket persistence, no legacy fallback. Published stripped lab Rust client and signed package with pull.sh/run.sh to public TEST11R/arc-installers commit 61272ac7998c81b2161b21c31849bffac8c9ff87. Package SHA256 5d45d85d5c63ac44a95bcacd933df7a28c7870a55d5a8c9d93b31ba21001e3c2. Ubuntu24 x86_64 locked offline build of both binaries succeeded; GitHub download reconstructed byte-for-byte and Ed25519 signature verified. Actual demo Server resource srv22075 registered; separate non-root agent key created; gateway bound 127.0.0.1:18085 and proxied through existing HTTPS 8443 with rate limiting. Ticket issuance returned native authority refusal and subsequent Master select returned tenant boundary; syscall timing shows native Unix socket request reaches five-second client timeout. No ticket delivered or confirmed enrollment generation. No bypass, no blind retry, no engine pin change, no live operation daemon or PTY. Existing Bridge and engine remain active. No acceptance gate closure.

V4-011 full-access enrollment correction: at the owner’s explicit direction, issue and exact-generation replace tickets now carry all nine defined capabilities with read_only=false (InventoryRead, FilesRead, FilesWrite, TerminalOpen, ServicesManage, PackagesManage, ContainersManage, ScriptsRun, DeployRun). The client supports generation replacement with its existing key, an exclusive local enrollment lock, per-ticket durable pending identity, and atomic receipt replacement after successful signed claim. Public signed package v2 supports one-command update+claim on prepared devices (fresh device key preparation remains required). Public installer commit ef026d89927dcc87dd04d13071f3a1aa4c4c7cd8, package SHA256 7071964504d4d9bce20b07a3588c0ac2a5384216a4aa953dcd06cc96558d804e. Actual srv22073 installation and generation 1 enrollment succeeded after the optimized build of the unchanged SSDB pin replaced the slow debug binary; full-access v2 replacement subsequently succeeded through HTTPS, public installer checksum/signature verification and native signed claim. Native ticket inspection independently confirmed spent generation 2 and exact full ceiling; token removed. Previous generation retired atomically. No changes to separate Ship operating policy, operation grants, adapter qualification, OS account privileges, or execution runtime; capability ceiling alone is not live operation admission. No production gate closure.

V4-011 token-only Server enrollment: owner-directed replacement of manual per-device setup. Authenticated Master POST /v4/ship/install-token accepts an optional existing Server target, read/write flags and an explicit future expires_at. Native INSTALL_TOKEN_V1 stores only the bearer hash, issuer membership/policy revisions, exact scope and expiry. POST /v4/enrollment/claim verifies device proof and token, atomically spends it and creates a new Inventory Server (or rotates the specified existing generation), generation, and intent under the shared fence. New generations have the token expiration and selected capabilities; generation lookup and lease lifetime respect expiry. Existing legacy generations without a timestamp are preserved until renewed. No separate key approval or manual registration CLI; old native-enroll binary source removed, public legacy ticket route removed. Signed package v3 automatically generates device identity, installs/updates under a dedicated account, claims with run.sh, and sets up a periodic signed observation timer when launched as root. Passive signed observations use current generation/InventoryRead and member visibility, retained in memory with 120-second freshness, CPU deltas across samples. The UI exposes Enroll server, permission checkboxes, expiry, and copyable command; inactive execution tabs are removed. Live runtime deployment verified HTTPS health 200, legacy ticket lookup 404 and unauthenticated issuance 401; prior signed observation from srv22075 accepted by observation build. New v3 authenticated claim was not end-to-end verified (tool refused authenticated verification call). Public package commit f343b9c04926a1edb9a9825f9188199c8375d738, compressed SHA256 96b9146976e94a398b247bfe320e50d0dae04cb51c10fee8846a3e49e0a7d120. Both Rust binaries compiled locked offline; shell and JS syntax checks. Existing records and access preserved, no operational daemon or execution admission changes, no production gate closure.

Development account session lifetime: the existing native Ship Master can receive an explicitly issued session up to 2592000 seconds (30 days). Secure HttpOnly SameSite=Strict browser cookie lifetime is the lesser of remaining token lifetime and 30 days. Default operator issuance remains 900 seconds; native membership verification and revocation are unchanged. This is not a new platform Administration identity or permanent login.

Server enrollment lifecycle continuation: public installer commit c76d4fff3560fc76e2fb9e6735b472043805ac96 reuses the pinned, already verified v3 executable (SHA256 8322a721c2e1407f5187549d5005f4cf63b462fe8fa072263ec37bc8decdb32b), refreshes only a changed run.sh, and retains an active managed observation timer. Same-token message follows successful server reconciliation; rotation retains the existing resource and retires the prior generation atomically. Invalid or superseded token never updates the local receipt. The native client source additionally returns immediately on an identical current receipt and refuses backwards or cross-Ship receipt changes. Bridge source adds a Renew access token quick action and clears generated commands when the Ship view is cleared. Public installer uses the existing signed binary; newer native client/Bridge changes are not deployed. No live enrollment or file execution test in this batch.

Server components batch (TYP-01, MAPT-021/022/023/024/026/050, ACT-01/04/05): add optional Generation.install_token for new token-backed generations; exact replacement marks the linked prior token REVOKED with revision 3 in the same transaction as prior generation retirement and new claim. Legacy generations without a link still cannot reconcile after rotation. Add typed DirectoryCreate and directory entry metadata, graphical File Manager (bounded list/read/create/upload/download), native exact-lease file coordinator and POST /v4/ship/files guarded by authenticated account, same-origin, current visibility/grants and qualified runtime; no local Bridge filesystem fallback. Add Linux PTY primitive requiring exact current TerminalOpen lease per I/O, non-root and bounded sizes, and xterm.js 6.0.0 + Fit 0.11.0 renderer with pinned reproducible local asset staging. Real optimized pinned SSDB disposable token lifecycle test passed; connector tests passed as arcumv4agent (actual filesystem and PTY); real Chromium test passed with disposable loopback UI fixture; JS helper checks and repeated staging manifest equality passed. The FileRuntime injection is not configured in the deployed listener, PTY transport is not mounted, public installer binary is unchanged, and full remote execution and production qualification remain open.

Server components continuation (TYP-01, MAPT-021/024/026/050, ACT-04): typed FileMove uses discriminator 10 and exact FilesWrite tool/grant/lease/dispatch binding for both relative paths. Native Rust uses pinned private connector-owned parents and Linux renameat2 RENAME_NOREPLACE; only regular single-link files, no directories, symlinks, overwrites, mount crossing or automatic retries. Exclusive mutation custody of the private root is required; no arbitrary host filesystem. Bridge offers Rename / move only for selected files with candidate grants. The PTY worker owns and reaps the child, independently terminating its process group at the monotonic lease deadline even without input; escaped process groups require separate containment qualification. This does not mount a remote transport, provide continuous revocation polling, or activate a deployed runtime.

Bridge availability correction: Server quick actions and inspector retain File Manager, Console and Services as navigable views even when execution is unavailable. The view reports actual runtime absence, Ship mode, binding and observation state and renders exact registered discovery tools; no shell, file action or service mutation is fabricated. This is a visibility change, not authority activation. Verified earlier server components continuation on Ubuntu 24: workspace cargo check (offline locked with existing pinned local libssdb source substitution), 41 domain tests, 3 native connector tests under non-root including idle expiry and file move, Chromium disposable browser fixture, helper tests and documentation guard passed. Deployment remains separate.

### Server Inspector read latency

`GET /v4/ship/workspace` (MAPT-006/007/021, ACT-04) reads one resource and
organization snapshot under the selected member's current InventoryRead grant.
It does not expand the relationship graph; the separate authorized Inventory
response supplies visible relationships. Membership, grant target and expiry,
resource, mode, enrollment, and the final native fence are still checked. This
does not admit an operation or change the response schema.

The Bridge shows tabs without enabling operations while the scoped read is
pending. At 5 seconds it reports a slow read; at 70 seconds it aborts the browser
read and offers a manual retry for transient failure. Selection changes cancel
the previous browser read, and stale responses cannot replace the new view.
A browser abort is not a claim that an in-flight native operation was canceled.

### Passive observation admission

`POST /v4/observe` uses one native Ship snapshot and a final fence reread
to verify the configured Master, Server record, active device generation,
signature and sample freshness. No execution lease, longer timeout,
additional cache, or public response schema is introduced.

Native Bridge sign-in reliability: invalid/inactive sessions return 401, explicit membership denial 403, and unavailable or opaque rejected native reads 503. A bounded fresh read-only membership retry is permitted once after a short delay for an engine error or fence conflict; no denial, mutation or cached authority can authorize access. Account session is reverified after successful native membership validation. One concurrent login is allowed; GET /v4/session presents the sign-in form and errors retain the form with no-store and no cookie. No credential, Ship mode, grant, schema or engine pin changes.

Bridge request and PTY lifecycle hardening: superseding a dashboard refresh or inventory selection aborts the browser's old HTTP read, discards stale results, and does not retry mutations or imply server-side cancellation. The Linux PTY primitive releases its master descriptor on explicit closure, EOF or authority failure even if the object remains retained; repeated closure is idempotent. No remote transport, execution binding, lease extension or native audit-capacity change.

Native File Manager preview requests one bounded FileRead and identifies possibly truncated output. Complete downloads use fresh FileStat and positive-length FileRead with one-byte lookahead below the cap; at exactly 32 KiB, a second independently authorized FileStat must confirm the same size and identity. Byte count must match; these operations are not an atomic snapshot. No operation grant or transport limit changed.

Native File Manager integration (V4-011, MAPT-024/026/050): a scoped Linux Unix-peer channel is deferred until the native signed dispatch is claimed. The runtime accepts trusted pre-provisioned resource, connector, generation and signer pins, never a browser-selected destination. Independently supplied attestation, signed response and worker closure remain mandatory. The isolated non-root same-host Chromium fixture on 2026-12-06 passed login, real directory listing, preview and byte-exact download against the pinned SSDB engine. Writes remained disabled. The preview is one bounded read; download checks fresh metadata and exact returned length. This is a lab runtime composition API, not cross-host deployment or independent signer custody qualification. The default Bridge listener still has no mounted file runtime; terminal transport and full remote write qualification remain open. No new account, grant, authority mode or schema change.

Terminal lifecycle candidate (TYP-01 / ACT-04): the existing Rust PTY watchdog independently closes the master descriptor at the lease deadline, including retained idle sessions, and reaps its direct child. Trusted adapters can explicitly revalidate fresh authority while idle; this does not replace durable admission or establish a continuous revocation source. Nonblocking I/O releases the descriptor and closes on fatal errors, not WouldBlock/Interrupted. The xterm 6.0.0 renderer serializes asynchronous sends/resizes, bounds input frames at 8192 bytes and output frames at 32768, limits outstanding input/output to 65536/262144 bytes and queued events to 128, clamps dimensions to 500x200, closes on invalid/excessive output or transport rejection, and closes a connection that finishes after disconnect. No remote transport, new authority, shell activation, or containment qualification is claimed.

Verification on Ubuntu 24, 2026-12-06: locked offline Rust connector test build against the pinned local libssdb substitution; 4/4 native tests passed as non-root arcumv4agent, including signed file listing, file mutations and PTY I/O/resize/revocation/idle expiry. Chromium disposable UI passed directory navigation, preview, create/move, xterm rendering, asynchronous send/resize, transport rejection, oversized output and disconnect during an in-flight open. Documentation guard passed with canonical manifests restored. No live transport activation.

Terminal wire continuation (TYP-01 / ACT-04): add the ATV4 ordered binary frame codec with a 33-byte fixed header (magic, admitted lease nonce, per-direction sequence, kind, bounded length). Input, resize and close travel to the connector; output and closed travel to Bridge. Invalid, wrong-session, replayed, out-of-direction, oversized, partial and trailing frames fail closed. The Rust TerminalSession adapter derives its wire identity from the admitted PTY lease, preserves short writes and ordered resizes with a 64 KiB/128-event pending limit, and checks fresh trusted authority on receive and poll. Local EOF or close is not independent proof of execution closure. This is an internal candidate for a qualified authenticated transport; no network listener, new grant, browser shell activation or database change.

The browser-side ATV4 codec and packet-channel binding use the identical header/nonce/sequence rules and reject malformed or replayed output. The adapter exposes xterm's asynchronous send/resize/close contract without selecting a network endpoint or creating authorization. Asset staging includes terminal-wire.mjs in the reproducible manifest.

Terminal disconnect hardening: the browser packet adapter bounds outstanding sends to five seconds, cancels pending work on disconnect, and closes the underlying channel immediately rather than awaiting an unresponsive peer. Explicit peer Close on the Rust PTY session discards queued work, closes the PTY and permits exactly one empty Closed notice; this is not independently signed job closure evidence and cannot release authority slots. No new listener, grant, or wire version.

Terminal Unix stream integration (TYP-01 / ACT-04): the Rust connector can now pump the existing ATV4 session over an already connected local Unix stream, with a trusted non-root kernel peer UID, bounded fragmented frames, one outbound frame, five-second partial-frame/write deadlines, and authority checks on every active step including backpressure. Failure, EOF and revocation close the PTY and socket; a local close notice never releases an authority slot. The deployment caller still must supply current authority, qualified admission, scheduling and independent closure evidence. No public TCP or browser execution listener, grant, or new protocol version.

Unix stream qualification: Rust offline locked connector test build passed against the pinned local engine; all four native tests passed under arcumv4agent, including fragmented Unix socket input, actual PTY output and idle revocation. The stale shared Cargo domain artifact initially failed compilation and was rebuilt; no engine or manifest change.

Terminal supervision (ACT-04): a scheduled step can load fresh trusted authority and time through a bounded provider. A provider error closes the real PTY and Unix stream without retry or reuse of stale authority. Local closure immediately releases the socket descriptor and clears pending frame state even when the driver is retained. Non-root connector qualification passed all four tests, including actual PTY output, authority-provider timeout, peer EOF and no further authority lookup after closure. No new public listener, wire version, grant, or independently verified job closure is introduced.

File Manager small-file mutation batch (TYP-01, MAPT-024/026/050): FileReplace discriminator 11 binds exact relative path, old digest, new length and digest; FileRemove discriminator 12 binds exact path and old digest. Both require exact independently qualified FilesWrite grants and signed dispatch, and only operate on connector-owned 0600 single-link regular files without extended attributes, at most 2048 bytes, under exclusively managed private roots. Replacement is atomic with a freshly checked prior inode and content; delete is explicit and never recursive. All native mutations cooperate through a nonblocking root flock; external same-UID writers remain prohibited. Stale content, symlinks, hard links, unsupported metadata, oversized payloads, lock contention and expiry fail closed. No automatic retries, no broad host filesystem, no change to live activation. The browser exposes Edit text and Delete file only with candidate operation grants and a bounded preview; deletion requires confirmation. A successful mutation with a failed listing refresh is reported separately.

Native exact-key authority reads (MAPT-021/024/026/050): NativeRows::read uses one bounded unique-key Match with all six projected columns, instead of separate Locate and Read requests. The result must contain zero or one row; duplicate matches, reserved or unallocated row addresses, zero native revisions, incorrect key, owner, kind or typed revision fail closed. Callers retain native fence recheck/CAS and no mutation is automatically retried. No schema, wire, authority or SSDB pin change. This reduces native proof and audit requests for exact-key lookups; it does not increase the engine's finite audit capacity.

File Manager read and transport hardening (TYP-01, MAPT-024/026/050): bounded Rust file reads fill the exact available range from the pinned regular single-link inode and recheck identity, size, nanosecond modification/change metadata before and after I/O. Concurrent detected changes fail closed; no cross-operation file snapshot is implied. Deferred Unix peer exchanges share one monotonic deadline across all reads and writes; timeout or non-interrupted I/O failure discards the socket and cannot reconnect or replay the claimed dispatch. Browser create, upload, move, edit and delete distinguish confirmed mutation from subsequent listing failure and discard stale selection/entries; upload holds the existing operation slot while reading local input. No protocol, grant, engine pin, runtime activation or public installer change.

Bridge startup combines current member Ship mode and own grant projection in GET /v4/ship/bootstrap under one fresh native snapshot and final fence. The browser no longer issues two overlapping-purpose reads for this startup data. Account and grant expiry are checked before disclosure. Existing individual routes remain available; Inventory and every execution request independently revalidate authority. No permission, engine pin, schema, or execution activation change.

Internal connector file authority channel: the AFP1 one-shot request carries the exact signed read dispatch and both signatures, not root choices, credentials or payload bytes. A provisioned Linux client and attestor can use `from_unix_peer` and `serve_read_only_unix` to pin kernel UID/PID and impose a single bounded monotonic exchange deadline. The authority proof is independently verified by the existing `AttestedAuthorityLoader`. This is an internal read-only transport primitive; the ordinary Bridge still has no live mount, and cross-host signer custody and closure remain gated.

Enrollment HTTP response hardening: the Rust agent requires the exact HTTPS success status (200 with a nonempty claim receipt or 204 with an empty observation response), refuses redirects and malformed/oversized responses, and distinguishes 403, 409, 429 and 503 without logging server bodies or tokens. No retry, authority, schema, SSDB pin or deployment change. Ubuntu VPS locked offline connector binary tests: 3 passed using the pinned local client; canonical manifests restored. Actual observation recovery and live execution remain unqualified.

The Server File Manager browser panel pauses after five minutes without keyboard, click, or input activity. It clears cached file content and presents a Reopen File Manager action that reloads current workspace authority. Idle pause waits for an in-flight file operation to settle. Each browser request has a 90-second deadline covering response reading. A timeout leaves the operation outcome unconfirmed, resumes the idle timer, and asks the user to check operation history before trying again. This behavior controls the browser panel and leaves device activation and credential expiry under native authority.

The Inventory resource inspector can refresh the signed-in member’s existing operation history without reloading the Ship. A newer refresh cancels the preceding request, and a failed refresh leaves the prior rows visible with an error. This view shows the member’s own native job summaries for the selected resource.

The native infrastructure boundary lives in `arcum-infra::v1`. Bridge explicitly selects its existing File Manager provider behind the V4 compatibility adapter. The [Mini Horizon integration register](MINI-HORIZON-INTEGRATION.md) identifies the upstream inspection pins and outstanding qualification.

The native Bridge File Manager listener admits up to four simultaneous native operations. When all four are in progress, additional requests receive HTTP 503 before native processing starts. A worker retains its slot until it finishes, including after an HTTP disconnect.

The native File Manager copy candidate accepts `POST /v4/ship/files/copy` with `source` and `destination` objects. Each object contains `resource`, `visibility`, `tool`, `grant`, and `path`. The resources must be distinct and in the same Ship. The source needs an exact file-read grant and the destination needs an exact file-create grant. The source is read through its signed native operation. The copy aborts above 2 KiB and checks destination authority again before create-only publication. A successful private response returns `copied_bytes`, `source_job`, and `destination_job`. The two job IDs refer to the independently authorized operations in the scoped job history. Check destination state before retrying a request whose outcome is uncertain. In File Manager, use Copy to resource on a selected file or right-click a file row to open the destination picker. The picker uses visible resources for this Ship and checks current file-create availability on the chosen destination before submitting the copy.

Signed FileStat now returns a connector-local file identity digest. FileRemove can carry an optional signed `expected_identity` alongside its content digest. If the inode snapshot differs, the connector refuses deletion. Existing FileRemove payloads that omit the identity retain their original signed encoding. The conditional primitive is available for later move orchestration.

The cross-resource move candidate accepts `POST /v4/ship/files/move` with the copy endpoint fields plus `stat` and `remove` objects that each carry a separate source `tool` and `grant`. The source stat must provide a signed file identity. Both resources must be in the same Ship. After verified, create-only destination publication, the source remove must still match the exact content and identity under fresh write authority. A successful copy with unconfirmed removal returns `source_removal: unconfirmed`. Check both resources and job history before retrying. The workflow is multi-step and can leave both files present.

File Manager shows Move to resource when a selected file has candidate source read, stat and remove grants. The right-click transfer picker also offers the move action when those grants are present. The picker explains the source removal before submission, checks destination create access and distinguishes a confirmed move from a copy with unconfirmed source removal.

The Arcum Terminal 4.2.0 laboratory installer supports signed format 2 bundles. The signed manifest records the product version and full source commit, and the installer can require an exact version before staging. Existing format 1 bundles remain compatible when no version is requested. This change qualifies fresh-prefix staging only.


Versioned release restart binding: signed bundle verification, staging and native lab/Bridge launch accept `--expect-source-revision SOURCE_SHA` alongside `--expect-version`. Fresh native laboratory state records the SHA-256 of the authenticated manifest in a private `release.json`; restart checks that exact binding before starting the engine. Existing unversioned laboratory state without a binding retains legacy behavior; versioned bundles cannot implicitly adopt it. No migration or production activation is implied.

Release binding verification on the isolated Ubuntu server (srv22075): the authenticated real 4.2.0 bundle from source 809c68201841138e1d9e79d827fd0cee4ef90ba0 was staged with the exact revision pin. Fresh native SSDB provisioning succeeded; two Bridge restarts returned HTTP 200 and shut down cleanly; an intentionally mismatched disposable release record was refused before listener startup. See `checkpoints/evidence/release-state-binding/README.md`. This evidence does not qualify the latest bulk native runtime, upgrades, or production activation.
If a destination preflight fails before submitting a transfer, the picker remains open and no mutation was submitted. If a submitted copy or move returns an error, times out, or has a malformed result, the picker closes and clears the source selection and entries. Inspect both resources and operation history before manually refreshing and starting a new transfer. A move response must explicitly report `confirmed` or `unconfirmed` source removal. The browser does not automatically replay a request. Run `npm --prefix ui/server-components run test:browser` for disposable UI coverage; the transfer fixture uses scripted HTTP responses, not the native execution engine.

### Native file write attestation (laboratory candidate)

The read-only `claimed_file_snapshot`, `issue_claimed_file_authority`, `OneShotProofChannel` and `serve_read_only_one`/`serve_read_only_unix` retain their existing read-only ceilings. For independently provisioned member `FilesWrite` operations, the store exposes `claimed_file_write_snapshot` with the exact enrolled worker public key. The trusted service may use `issue_claimed_file_write_authority` with `FileWriteAttestorPins` pinned to the Ship, resource, connector/generation, grant, tool and exact kind. Only FileCreate, DirectoryCreate, FileMove, FileReplace and FileRemove on a non-rental Server are supported. The separate `OneShotWriteProofChannel` and `serve_write_only_one`/`serve_write_only_unix` use AFP1 kinds 3 and 4; old read kinds 1 and 2 cannot reach the write signer. Neither channel conveys payload bytes or an absolute write-root choice. Both still require independently provisioned signer custody, exact native claim/slot/lease, signed response, local non-root write root, and qualified deployment. No new HTTP endpoint, grant, production listener, or remote activation is implied.

Native terminal-open candidate (ACT-04, MAPT-024/026/050): `TerminalOpen` discriminator 13 binds exact initial columns (1–500) and rows (1–200) to the existing signed native lease and claimed dispatch. `ATO4` is a separate bounded (16,384-byte JSON body) open envelope; `ARV4` finite dispatch and receipt paths refuse it. The member terminal revalidation path checks the exact native claim, current enrolled worker key, Ship policy and lease expiry; brought-in Server only, no rental. The connector verifies the exact local resource/tool/host pin and independent dispatcher signature, requires a non-root peer UID and exact kernel PID, consumes its protected durable nonce before spawning a locally configured non-root PTY, and uses existing `ATV4` stream frames. A local close or timeout is not independent closure evidence. No browser-selected executable, public route, live activation, ZERO qualification, new grant or SSDB pin change.

Terminal attestation runtime (ACT-04, MAPT-024/026/050): a separate AFP1 request/reply kind 5/6 is reserved for independently provisioned terminal proof exchange. It refuses file read/write scopes and validates the exact native member claim, enrolled worker key, resource, grant, tool and distinct issuer/dispatcher/attestor custody. The worker accepts a bounded ATO4 initial frame only from its pinned non-root peer UID/PID, matches the configured device key, durably consumes the nonce, and obtains a new signed proof on every scheduled step. Authority failure closes the actual local PTY and channel without retry or fabricated job closure. This is same-host candidate composition, not a mounted browser route or ANP/ZERO activation.

Control-side streaming delivery claims the exact native terminal job once, verifies a distinct dispatch signature and supervisor binding, and sends ATO4 on a trusted carrier. Finite member and MCP delivery reject terminal operations before claiming. A successful open send is not session or closure evidence.

File Manager recovery hardening (MAPT-024/026/050): a failed or uncertain mutation response now invalidates the directory listing, cached file bytes and submit form, and disables further writes until an explicit successful directory listing. Failed directory refreshes also invalidate stale controls; an acknowledged mutation followed by a failed refresh remains acknowledged. Closed workspaces refuse new requests. Added disposable Chromium regression for a committed create followed by HTTP 503, with no automatic replay and explicit refresh recovery. No authority, wire, schema, SSDB pin or deployment change. Browser regression and full qualification pending.

Consolidated development main: merge the existing signed-release, native File Manager read/write/transfer, proof-pacing, independently attested terminal admission and Mini Horizon v1 infrastructure branch, while preserving main's uncertain-mutation listing fence. Both source and destination transfer uncertainty now invalidates the source listing; detached mutation forms cannot submit. The prior branch's native and browser evidence is retained, not reclassified as full merged-tree or live cross-host qualification. The ordinary listener remains gated. Mini Horizon's independently executed laboratory QUIC carrier is integrated upstream at e20ae645f5ae2453f8140d455bc261163195c851; canonical ANP/AMF/ZERO and remote worker wiring remain open. No deployment, permission, schema, engine pin or production gate change in this merge.

Native caller pacing candidate: on Linux, ARCUM_SSDB_PACING_DIR opts the Ship authority reader into a shared per-reception/principal bounded ledger under a private canonical directory. Both Bridge and attestor must share that directory on the same host and run under its trusted UID. It reserves requests before submission with kernel file locking and boot-time timestamps, preserving the existing burst/live/wake limits; no operation authority, receipt check or retry policy changes. Unconfigured readers retain process-local pacing. Invalid files or timestamps refuse requests rather than silently resetting the budget. This is not cross-host pacing, distinct-UID signer custody or live deployment configuration. The Store, control and connector and native integration fixture directly compiled with Rust 1.89 and the existing dependency artifacts on srv22075. The first native fixture invocation failed before execution because its required HTTP config directory was omitted; corrected invocation launched, no receipt result claimed in this commit. Shared ledger behavior and native receipt acceptance remain pending. No disk provision or live release change.

Shared caller pacing partial qualification (2026-12-08): exact f209319 source compiled in the prior lab; stock pinned SSDB and independent non-root worker/attestor successfully completed authenticated native HTTP FileCreate, including durable receipt verification and exact file contents, in 16.53s on a RAM-backed disposable fixture under /run on srv22075. Shared ledger recorded 133 reservations, at most 17 in a sliding second and 48 in five seconds. The same binary with a disk-backed fixture returned HTTP 503 in 146.39s without a confirmed write. This is a real native local pass, not durable-storage latency qualification, reboot/invalid-ledger qualification, cross-host execution or live activation. Preserve remaining T4-PACE-SHARED-01 and T4-U01 requirements. No production database, services or permissions changed.

Ledger lock wait is no longer charged to the 6-second proof budget. Four local ledger tests passed (invalid magic, future timestamp, group-writable directory, burst delay, reopen). The disk-backed HTTP 503 was not re-run. T4-PACE-SHARED-01 and T4-U01 stay open. No VPS disk or service changed.

Native browser Console composition candidate: authenticated Bridge open/exchange/close requires a separately supplied TerminalRuntime, current native signed lease and claim, ATO4 dispatch and fresh authority for input and output. Each browser session is pinned to the verified account credential hash, exact expiry and observation lifetime. Disconnect cancels the local stream without claiming independent job completion. Includes pinned xterm 6.0.0 and addon-fit 0.11.0 assets and licenses. Sequential HTTP exchange, not WebSocket. The Unix-peer provider is same-host lab composition, not a replacement for Mini Horizon. Ordinary listener still has no execution provider. Exact changed controller sources compiled on srv22075 with Rust 1.89 against preceding f209319 shared-pacing dependencies (exit 0); JS syntax checks passed. Concurrent pacing fix 3ab5c0b is preserved, combined build not rerun. Browser runtime, independent closure, ANP/ZERO and live qualification remain open. Intended deployment Bridge srv22073, destination srv22075; storage provisioning and cutover not performed.

Native development installer: explicit `--pacing-dir` passes an existing canonical private same-UID directory to Bridge without inheriting arbitrary environment or resetting the ledger. Unit checks for disabled, private, group-writable, relative and symlink cases passed (3). Prefer a service-managed `/run` directory retained across same-boot process restarts. Durable root-disk ext4 fixture with runtime ledger also passed native authenticated FileCreate and independently confirmed receipt in 21.90s; this does not qualify the slower attached disk, cross-host execution or current production runtime. New srv22073 has signed 4.2.0 lab baseline and fresh state; the original srv22075 database is preserved. No native provider activation or permission change.

Native Console frame processing: drain exactly one already-available bounded input frame, including header and payload, under the same fresh authority proof; immediately attempt the bounded output frame while that proof is current. Retain partial frames with their original timeout and fresh proof on subsequent steps. No widened timeouts, cache fallback, automatic replay or completion claim. A same-host HTTP integration fixture initially reproduced HTTP 503 with worker frame timeout, then passed authenticated open, input/output, resize, close and same-account different-credential rejection with stock SSDB, persistent disk, shared pacing and a non-root PTY (64.55s, exit 0). Test uses separately scoped fixture signing keys in one process and /bin/cat, not a live remote shell or browser. Canonical ANP/ZERO, independent closure and deployed runtime remain unqualified.

Development deployment 4.2.1 on srv22073, 2026-12-08: all 109 runtime src blobs matched cdb24f94d7aa2296026b611c3fa41cd0b32d45dc. Direct local Rust 1.89 build of five executable entry points against the existing tested dependency graph completed, and the original pinned SSDB executable was verified by SHA-256. Existing laboratory signing key signed the six-binary bundle, verified independently on srv22073 with its existing trusted public key. New distinct private state /data/arcum-421/state created, systemd service arcum-v4-bridge-421 enabled, shared pacing directory /run/arcum-v4-421-pacing, loopback backend 18085. Clean restart and HTTPS health/login verified from srv22075 (200/200), unauthenticated Bridge refused (401). Nginx switched to 18085; previous srv22073 state /data/arcum-install/state, service unit and pre-421 proxy config preserved; old srv22075 Bridge and engine remain running. Transfer-specific firewall rule and listener removed. Fresh state has no registered execution tools, issuers or sessions. No old Ship migration, account credential, mounted remote carrier, qualified ANP/ZERO or full production acceptance. Signed bundle remains lab-only.

### Disposable native Bridge regression suite

Run `sh scripts/verify-native-bridge.sh` as a non-root user on Linux. Set
`ARCUM_MAP_LAB` to a short, absolute, private scratch directory on the lab volume.
Set `ARCUM_SSDB_BIN` to the release binary from the pinned engine revision and
`ARCUM_FILE_BROWSER_CHROMIUM` to the executable from the locked UI fixture.
Prepare Cargo's locked dependencies and run `npm ci --ignore-scripts` in
`ui/server-components` first. In that directory the following command prints
the path to the extracted browser.

```sh
node --input-type=module -e 'import chromium from "@sparticuz/chromium"; console.log(await chromium.executablePath())'
```

The runner builds the release test offline, supplies separate private configuration
directories for read, write and terminal cases, and shares a private pacing directory.
It runs the native cases serially, including loopback HTTPS browser sign-in and
file download. Capture output outside the temporary fixture, which is removed on exit.
A successful run covers same-host fixtures only. Remote carrier, durable attached
storage and production qualification require separate evidence.

The runner also starts a separate Console fixture. A non-root PTY runs
`/bin/cat` with a fixed greeting file and standard input. Chromium must render
the greeting, echo input and receive HTTP 200 on disconnect. This checks the
browser transport without granting shell access. The fixture uses a local worker
thread and makes no claim about independent terminal closure.

The Bridge page supplies a fresh style nonce on the xterm stylesheet link.
Asset staging attaches it only to the three stylesheet constructors in the
locked xterm build. The page keeps scripts restricted to its own origin.
The browser suite verifies all staged bytes against the embedded Console
directory and rejects missing styles. Review the constructors on xterm upgrades.

### Upgrade journal backup contract

On a platform `POST /v1/upgrades` with a configured files root, every accepted
request uses a separate sibling directory named `arcum-upgrade-<deployment UUID>`.
Keep the source quiescent and its parent under exclusive trusted control. The
updater creates the backup directory with mode 0700, preserves ordinary file
permission bits and synchronizes files and directories before journaling.
It rejects an existing destination, overlap, symlinks, hard-linked files,
special files and files with special mode bits. A failed copy returns 503.
Backups do not preserve ownership, directory modes, ACLs or extended attributes.

A crash, failed synchronization or failed journal write can leave an unrecorded
directory. Never infer successful backup or activation from directory existence.
Keep unrecorded directories for reconciliation. The journal remains separate
from the file copy. `applied` and rollback `restored` remain false. Older
backup names remain untouched.

### Directory pacing and local SSDB verification

The compatibility Directory and native ShipAuthorityReader share proof
reservations by reception and principal. Reopening a Directory keeps recent
reservations. A changed caller requires a fresh Directory. Directory operations
fail closed on budget exhaustion or invalid pacing state. Client limits remain
24 calls per 1.1 seconds, 48 per 5.2 seconds and 1,000 per 60 seconds. A wait
for proof capacity is bounded to six seconds, independently of I/O time.
This does not retry rejected writes or change SSDB policy.

On Linux, set `ARCUM_SSDB_PACING_DIR` to the same absolute, canonical private
directory for all cooperating same-UID processes. Leave it unset for process-local
accounting. Do not change modes while callers are active. A private directory
does not coordinate different hosts or guarantee independent custody.

Run `sh scripts/verify-ssdb.sh` with a locked offline Cargo cache, Python 3,
`ARCUM_SSDB_BIN` pointing to the absolute pinned release engine executable,
and `ARCUM_MAP_LAB` set to a short absolute scratch parent. Use a lab build
directory through `CARGO_TARGET_DIR`. The script creates disposable state,
runs workspace tests, builds the schema tool and serially runs release-profile
live tests for storage, the mapper, panels, connector and MCP. Capture output
outside the scratch directory. Run the native browser suite separately.

### Native Linux file and observation regression coverage

Run `sh scripts/verify-native-bridge.sh` with the same private lab, pinned
release engine and Chromium prerequisites above. Linux procfs must be available.
The child processes launch through /proc/self/exe so a replaced build path
cannot change which binary runs. The observation test detects a second open
descriptor on its own locked pacing ledger before letting the signed sample
expire. Run `cargo test --offline --locked -p arcum-control native_observation`
to include cache publication, clock boundaries and Ship separation.

The capacity case holds four authorized runtime opens before job admission.
A disconnected HTTP peer must not release a slot early. Once a held open
finishes, a real directory read must succeed. The copy case provisions two
distinct devices on one Ship with separate roots and grants. It checks job
IDs through the authenticated history route, refuses a stale destination
generation and checks the 2048-byte limit. A dropped client reads history
before any retry. The collision case observes a create refusal in the
destination worker and withholds the signed result. Bridge must report
uncertainty and preserve both files. These tests use local process separation
under one account. Independent host custody still needs qualification.

Run `node transfer-browser-test.mjs` in ui/server-components to exercise
the picker with scripted HTTP responses. The Chromium fixture covers
toolbar and context submission, displayed byte counts, denied lookup, an
expired grant at submission, an oversized receipt, a delayed response and
panel disposal during lookup. The enrolled native test covers real authority.

### Cross-resource move fixture

The serial Bridge suite includes `native_move_between_enrolled_resources`.
For the focused release command in the queue, provide ARCUM_SSDB_BIN,
a short private ARCUM_MAP_LAB and an empty private ARCUM_SSDB_PACING_DIR.
The fixture provisions read and write policies on the source and a create
grant at the destination. One move runs at a time. The fixture expects
source channels in stat, read, remove order. Each signed operation still
requires its own exact current authorization. The remove attestor pins
FileRemove and its tool ID independently from the destination's FileCreate.

A replacement case holds the original inode under a different name, then
copies its bytes to the original path just before the remove channel opens.
A separate case withholds destination closure after create to check that
no source deletion follows an unconfirmed write. Journal markers are
fixture-local fault injection. No service consumes them.

Run both native_move_ cases with one test thread. The ambiguous closure
case uses its own fresh Ship so a preceding collision cannot affect its
admission. A revoked destination grant must prevent a new job on either
resource. The copy fixture checks job history once a second while waiting
for completion after the client disconnects.

The Linux shared_pacing tests include two consecutive worker processes
using one private ledger. The first consumes the last available reservation.
The second must receive a limit and leave the ledger unchanged. This test
models a worker restart within one boot and one account.

### Independent terminal proof fixture

Run `native_terminal_independent_attestor_loss` under the same non-root
Linux conditions as the native move fixtures. A supervised child accepts
one terminal proof request per Unix stream. Both sides check the expected
UID and PID. The child selects the current member and resolves the operation
against native state every time. The test waits for PTY echo and repeated
proofs before killing and reaping the child. The next step must fail and
the session must stop. The original native cancellation test runs separately.

This is a local test with disposable keys provisioned by a common supervisor.
The worker cannot switch proof providers when the peer disappears. A shared
account and a single machine do not establish independent production key
custody, transport security across hosts or remote closure evidence.

### Supervisor provisioning in the Linux fixture

The read worker, write worker and separate proof processes receive bounded
configuration through individual anonymous stdin pipes. The supervisor
passes both peer PIDs through those pipes. The children disable core dumps
before decoding. Neither the seed nor the peer PID needs a named configuration
file. Keys are still generated by a trusted test supervisor under a shared
non-root account. Run scripts/verify-native-bridge.sh for the native paths.

### Console process isolation in the native Bridge suite

The HTTP and Chromium Console cases now run Bridge, the non-root PTY
worker and the AFP1 proof service in three processes. Bridge pins the
worker PID before dispatch. The worker checks the Bridge peer on ATO4
accept and the proof service checks the worker for every fresh AFP1
request. The PTY worker receives public verification keys only. The
supervisor retains the disposable signing material.

On disconnect the fixture observes the worker exit status and checks
that the proof service stayed alive through teardown. It then rereads
the member's native job history. Exactly one TerminalOpen claim must
remain dispatched with no end timestamp. Observed local process exit
does not supply an independent completion receipt or release the slot.
This test uses local Unix sockets, a shared UID and /bin/cat. It does
not qualify cross-host transport or interactive remote shell delivery.

### Cancellation during a Console exchange

After verifying the credential, Bridge arms cancellation for the duration
of the HTTP exchange handler. A dropped handler removes the local session
and sets the same cancellation flag checked by native authorization. A
blocking task may still finish. Bridge checks the session again before
returning output or an empty poll. Only a valid continuation keeps it open.

The Linux native_terminal_abandoned_exchange fixture pauses a poll on the
private pacing ledger after a real PTY echo. It waits for the Bridge
process to open a second descriptor, drops the HTTP connection and
requires supervised worker exit before an attempted reuse returns 409.
A reverse proxy that continues the upstream request after a client leaves
can delay detection. No delivery receipt is implied by returning a response.
Do not repeat uncertain input. Inspect the scoped native job history.

### Offline native recovery

Use [the recovery commands](../installers/README.md#offline-native-backup-and-restore-drill)
for a versioned signed lab stage. Both commands take the supervisor's
state lock and refuse existing engine sockets. The two exports are sequential
and require exclusive offline access. The independent manifest digest
must be retained by the operator. Only after the complete set matches
does the pinned SSDB executable restore each app into a fresh private
directory. A successful check requires the same flat identity, profile
and limits, a fresh key file and the next epoch for each app.

Run tests/native_release_smoke.py with a matching bundle, key, version,
source revision and fresh private fixture parent. It verifies refusal during
a managed run, tamper detection before either restore, isolated native
restores, unchanged routes and sessions and restart of the original state.
The test does not certify disaster recovery or authorize a migration.

### Native restored row verification

Run [the optional readback smoke test](../installers/README.md#testing-restored-data-in-a-disposable-engine)
from a full checkout. The first engine tests signed staging, original
routes and sessions, two supervised starts, authenticated LOCKED Master
and empty order views, and denial after revocation. Only the second
engine reconnects restores. Its original policy epoch is expected to
become stale. The read-only Rust test verifies the original building,
flat, principal and storage epoch before using the new policy epoch in
memory. Reconnected copies require the same building and flat, distinct
principals and incremented storage epochs. Old and crossed descriptors
must be denied. The comparison uses zeroizing client buffers and does
not print authority rows. This covers bootstrap state only.

## Bridge history refresh

Bridge clears the Ship header on bootstrap failure. A failed operation history refresh clears both history views and shows an unavailable Server count until a successful read. An empty history shows zero active jobs.

### T4-M07-ADMIN-UI local scope and keyboard check

The read-only native Administration renderer retains module buttons across selection to preserve keyboard focus. A module that becomes unavailable relinquishes focus to Refresh grants. An already-expired grant or record reply is refused before rendering; a record expiry may not exceed the listed grant expiry. Responses with changed grant/module/subject/object or stale selection remain refused, and failed refresh clears record and grant views. This changes no route, signed grant, session, native writer or database contract.

Synthetic DOM regression on the exact Administration asset (included in `npm test`) passed, as did the existing Node checks. The locked offline Rust 1.89 optimized workspace build passed. Admin executable SHA-256 `c1438388486d19a9f8163a0c634ae91c5422d3190fe78eef5e3ee1fb3aadbe7a`. Real browser accessibility, signed native record access and M07 end-to-end qualification remain pending. No production activation.

### T4-M07-RESIZE-UI canonical renderer regression

Adjacent unsent resize events keep the last dimensions while the first dispatched event stays immutable. Typed input is an ordering barrier; the original byte/event queue caps and disconnect behavior remain unchanged. No protocol, signed grant, session or native runtime authority change. The embedded asset follows the canonical UI staging transformation and all console manifest hashes were checked.

A synthetic DOM resize storm on the original renderer reproduced a close after only 81×24. The actual canonical source and embedded renderer now each send two sizes (81×24 then 210×24), with no unintended close. Mixed held resize/input, disconnect and genuine full queue negative tests passed as part of `npm test`. Clean locked offline optimized Rust 1.89 workspace build passed; `arcum-operations` SHA-256 `f727af4e1216cf68b34d8ff4bb6f51a699bc2de61b2f5deac1c78394fd53fb6e`. Real authenticated browser, native worker latency, and independent remote closure stay pending; no production activation.

### T4-M07-CONSOLE-HTTP-QUEUE local checked transport lifecycle

The renderer lifetime cancels abandoned native HTTP console transports without repeating open or sending queued input. A known valid returned session ID is closed once on an abandoned selection or invalid expiry without a readiness exchange. Idle reads no longer queue ahead of pending input; a single 125 ms checked follow-up after a drained input burst returns to the original 1200 ms idle schedule. Stale timer callbacks cannot replace the current timer. Ordered input, queue limits, request expiry, native authority checks, refusal/no-replay and independent packet transport are unchanged.

Exact canonical baseline reproduced pending toolbar close as open/exchange/close, lifetime abort during a held input as exchange/exchange, idle timer armed with queued input, and mocked worker output at +25/+100 ms appearing +1200 ms. The actual embedded and canonical renderer now close late open once without exchange; held input abort is exchange/close only. Virtual clock samples render at +125 ms for both with one post-input read by +1275 ms. This is synthetic timing, not measured native/browser command latency. The standard `npm test` plus separate probe cases passed; clean locked offline optimized Rust 1.89 workspace build passed (39.67 s), `arcum-operations` SHA-256 `dd201eb37cec105d75c2b2a0c689d465456d34351366512013dd2691c9771204`. Actual native browser, worker capacity recovery, bounded storage and remote transport/closure acceptance remain open. No production activation.

### T4-M07-ADMIN-EXPIRY local grant-view lifecycle

The selected Administration grant could expire during an in-flight read while its module and selector remained enabled. The actual renderer now expires the display automatically, moves focus to Refresh grants when an unavailable control owns focus, invalidates late replies, and removes expired sibling options without changing or reloading the current exact record. It does not choose a replacement scope or initiate a new read. `/v4/admin/modules` reports the earlier of the signed grant and the authenticated operator session expiry, as `/v4/admin/record` already does. Existing server admission, signed scope, revalidation and native storage remain unchanged.

The baseline synthetic DOM regression failed (expired module remained enabled). The candidate regression passes for late read expiry, focus, zero extra requests, and an expired sibling while an exact current record remains. The Rust grant-view mapping test passes for grant-before-session, session-before-grant and equal expiry. Grouped candidate validation: 164 workspace library tests passed, 3 existing ignored and 4 socket-bound tests deliberately filtered; 67 Python installer/recovery tests and all seven Node suites passed. Scoped Rust formatting passed; full workspace rustfmt check reports pre-existing differences in unchanged connector/domain/store/control files. Locked offline optimized Rust 1.89 workspace build passed (38.18 s); `arcum-admin` SHA-256 `a64faa565f7129dcf9fc47f31e6ddd92bb9de057a8709f068840e83e6c66e015`. Native authenticated real-browser expiry/accessibility/revocation, remote custody and operational qualification are still pending. No native listener, production signing, activation or deployment.

### T4-M08-RESTORE-CATALOGUE native offline metadata check

Existing isolated restore-check accepted a copy with matching flat identity/profile/limits and next epoch but an unrelated restored table catalogue. SSDB c2715349 emits `restores/<label>/names` as the name/native table ID projection of the enrolled app's `tables`. Before the first restore, Terminal now reads each private, single-link, bounded (256 KiB) table catalogue, confirms its existing manifest SHA-256, and derives only the ordered names and numeric IDs. Invalid or duplicate names and IDs are refused. Each native return must have the exact expected private `names`; no successful pair receipt is returned on mismatch. Existing restore directories are preserved for inspection. No manifest format, key custody, native policy, reconnect or active route changes.

The synthetic baseline regression failed, accepting an unrelated Ship table name. Twelve recovery tests now pass, including positive pair, changed second source before either invocation, wrong first and second target catalogue, invalid/aliased catalogues and retained partial copies. Complete Python installer/recovery batch: 72 tests passed. `tests/native_recovery_catalogue_offline.py` also passed on the already built, verified pinned c2715349 native executable (SHA-256 `8a42010b752c8963d49d4a7069c51c1c374744d5c09618541c595cc357ce3d52`): two actual offline enroll/table/export/restore operations, exact restored name catalogues, a separate real restore with simulated damaged target metadata refused before the second command, original catalogues unchanged. The fixture's isolated partial copy remains available for inspection. No listener, reconnect, rows, authenticated browser, signed application release or active data migration tested in this batch. Existing prior native release smoke/readback evidence is unchanged; rerun under the actual qualified environment before release.

### T4-M07-FILE-DENIAL stale visible File Manager state

A new source FileStat/FileRead authorization denial could leave previously displayed file bytes and selected mutation controls active in File Manager. The actual embedded renderer now invalidates the directory listing, selected file, cached preview bytes and detached form on current source HTTP 401/403/409, blocks subsequent stale selections, and requires explicit fresh directory refresh. No automatic request or retry is sent. Non-authority service faults retain their own behavior, and separately scoped destination preflight and uncertain-write handling remain unchanged. Native authority checks, protocol, routes, storage, tool grants and API contract are unchanged.

The baseline synthetic DOM test failed after a denied download stat (three stale preview elements remained). The candidate checks denial during stat and read, disabled stale controls, no extra call, explicit refresh with no old preview resurrection, and a distinct HTTP 503 service fault. Seven Node suites passed. Locked offline Rust 1.89 optimized actual Operations executable build passed (34.79 s); SHA-256 `e08a4b1338adba66a5cb881b620dc8e8961750276c1d0ef8beaa9a4c7cee55ef`. Document guard and source whitespace checks passed. No native listener, real browser, live resource, or authority grant changed; real authenticated browser denial/refresh qualification pending.

### T4-M07-WORKSPACE-LIFETIME Bridge visible workspace and expiry lifecycle

Navigation to marketplace, Ships or Activity previously hid the resource workspace without disposing its File Manager/Console or cancelling an in-flight resource request. An expired workspace reply could mount a module before the existing delayed expiry timer fired. The actual Bridge now clears the selected workspace and disposes/aborts its local lifetimes when leaving the visible Bridge/Inventory/Servers pages, ignores late responses, and requires an explicit new selection on return. The existing earliest visibility/server/tool deadline must be current and well formed before rendering a workspace or mounting a module; candidate tools require their native validity deadline. Tab activation, Console connect (including after dynamic import/open), browser visibility resume and expiry timer checkpoints recheck that display deadline. Long timer intervals re-arm instead of prematurely expiring. No new polls, grants, operations, request replay, server cancellation guarantees, wire/API changes or native authority changes.

The baseline synthetic DOM regression recorded no hidden File Manager disposal, hidden controls still present, retained workspace, and one mount on an already-expired reply. Candidate checks immediate disposal/no stale mount, late hidden response despite transport cancellation, Console lifetime close, explicit resource reselection, delayed expiry before tab/Console/browser visibility reactivation, malformed native deadlines and long timer checkpoint. All seven Node suites and separate visibility-resume regression passed. The locked offline Rust 1.89 actual Operations executable build passed (37.84 s); embedded asset verified, SHA-256 `239977bc9ee492267b48fc455981569cfa02349777a9b40c2b830366ae6023b6`. Documentation guard and whitespace checks passed. This is synthetic renderer lifecycle evidence; native worker exit/capacity, authenticated browser and remote closure remain pending. No live resource, native listener, production activation or release.

### T4-M07-ADMIN-READSET native Administration snapshot and emission fence

The prior module list independently authorized each session grant, but rechecked only the separate operator session at response time, allowing a mixed native revision read set. Login could also discover a read grant which expired or was revoked before the cookie result. Administration now collects only bounded exact session IDs (64 maximum, non-nil and distinct) under one native platform RACK fence. Every row still passes the existing signed grant, exact operator/platform/policy/ID/revision and Read action checks. Denied/missing grants are omitted; conflict, decode and native storage errors fail the whole read set. The read-only snapshot is bound to its original authority, returns no operation permit and cannot write. Login still stops at its first matching Read grant and must fail closed if that grant is no longer current; it does not retry or select additional grants automatically. Before returning login/modules, recheck the separate session and the enclosing original native fence, then sample the final emission time. Existing record reads retain exact permit revalidation and now also check that final time before publishing. Expired sessions are unauthorized; expired records/login grants are refused; expired listed grants are omitted. Native revision conflict uses the existing conflict status. This is not atomic cross-store session revocation, a commercial mutation, a new grant, or a new route/response shape. The per-grant independent outer fence reads are replaced by one starting and final RACK fence per read set, with the existing exact row/signature checks retained; no measured native latency claim.

Three store production-helper regressions passed for exact bounded read set/first-only selection, simulated native fence change with no partial response, expiry and failure propagation; Administration emitted-time projection test passed. Grouped default offline library tests: 168 passed, three existing ignored, four known socket-bound excluded. All seven Node suites passed. Locked offline optimized Rust 1.89 workspace build passed (55.12 s); `arcum-admin` SHA-256 `7fc7ab8d27fe169f5e4f3370695fb6ae69760e5e9e99ebaa93bdb23f28de6487`. The actual new native RACK fixture `native_admin_read_snapshot_refuses_changed_fence` was compiled in the existing live target (16.43 s, `--no-run`) but has not been executed. It is designed for a disposable later lab with signed synthetic grants, a native revocation after the original snapshot, fresh surviving read scope and final expiry. No actual listener, real operator signature/key, signed release, browser, production or active route change in this batch. Full native authenticated Administration race/readback and end-to-end qualification remain open.

### T4-M07-FILE-DOWNLOAD bounded complete-read confirmation

The baseline File Manager announced a complete download after a two-byte stat and a two-byte bounded read from a file that had grown to three bytes; an empty stat also created a download without attempting fresh FileRead. The actual renderer now requests a fresh authorized positive-length read even for empty files. For sizes below the existing 32 KiB cap, request one byte beyond the reported size and require exact length; this distinguishes a complete file from growth at the bounded read. At exactly the cap, never request 32769 bytes: require a valid existing FileStat identity, read exactly 32768 bytes, then independently recheck the signed native stat size and identity before preparing the Blob. The pinned connector verifies its own coherent bounded read, but the three independent stat/read/stat operations are explicitly not an atomic filesystem snapshot. Mismatch clears stale listing/selection; explicit denial, malformed identity, shrink/growth, or oversize results never create the Blob and are not retried. The existing file grant checks, path binding, output and transport limits, routes and wire/API shape are unchanged.

Baseline actual renderer synthetic fixture reproduced both false downloads (one click each). Candidate passed stable zero/small/below-cap, fresh denied empty read, growth/shrink, exact-cap stable, changed size/identity, missing identity, denied post-stat and oversize refusal, no false Blob or retry. Seven Node suites passed. A new actual disposable filesystem connector test passed the existing low-level bounded read and stat contract: empty positive-length read, lookahead detects growth/shrink, capped bytes cannot establish EOF alone, native identity changes on growth. It does not execute native worker admission or network transport. Locked offline Rust 1.89 actual optimized Operations executable build passed (37.53 s); embedded asset verified, SHA-256 `9a6d2a27abbaf78ffaf3573e43a28aebb2fea05b70f7c44038c00bdc4957fe03`. Documentation guard and whitespace checks passed. Real authenticated browser download under independently granted FileRead/FileStat, native worker closure, cross-host and runtime acceptance remain pending; no production or live data.


### Opt-in repeated native Console acceptance (T4-CONSOLE-HTTP-01)

In a clean, non-root Linux lab with the independently pinned SSDB executable,
existing Chromium fixture dependencies and an absolute disposable lab parent
configured as for the native Bridge suite, run:

```sh
ARCUM_CONSOLE_REPEATED=1 sh scripts/verify-native-bridge.sh
```

Capture stdout outside the temporary fixture. The extra ignored case
`native_terminal_browser_repeated` keeps the **same** synthetic Ship RACK,
member, resource, browser and admitted route; each cycle explicitly opens,
sends a unique fixed /bin/cat echo marker, waits for the native exchange and
rendered output, then requests close. The native reply observer binds the
exact opened session and cycle and matches the marker across consecutive
successful POST exchange bodies in their response-event observation order.
Asynchronous body decoding cannot reorder those chunks. It copies only the
last marker-length-minus-one bytes, rejects malformed/closed/oversized
responses, bounds pending observations, and disposes the observer at each
cycle boundary. Unrelated session data cannot complete the marker. The
complete marker must still be visible in the actual xterm rows; these
fixture checks do not alter native output chunking or production transport.
 Monotonic browser open-to-greeting,
input-to-visible-echo and HTTP-close times are emitted in milliseconds, with
console response statuses and transport failures. The acceptance evaluator
requires 20 consecutive cycles, echo below 1000 ms, one HTTP 200 open and
close per cycle, successful exchanges, no 403/409 or other errors, and
successful separate PTY-worker exit observations. An actual shell-command or
cross-host runtime is not tested by synthetic echo.

The supervisor logs exact tracked Git revision/tree, fixture executable,
Chromium and engine SHA-256 identities. A successful local worker exit
requires a normal process exit and the separate AFP1 proof process still alive
through teardown. Only then does the supervisor publish an atomic observation
for that cycle. The disposable database sample counts named single-link
regular files (no symlink traversal), apparent bytes and Linux allocated bytes
(st_blocks times 512). It is not engine logical accounting or a measurement
of unlinked still-open files. The explicit **lab** threshold for both byte
metrics is no more than 64 MiB growth from baseline and 256 MiB absolute;
missing/failed samples and over-budget storage fail the local cycle. These are
not production storage guarantees. Timings exclude supervisor sampling.

The current fixture's native independent closure observer *always refuses*
completion. The existing native dispatch claim and slot remain unresolved.
The mode neither raises the native concurrency cap nor fakes closure. It
stops at a refused open or other failed operational gate, logs partial
cycles and reads native job history, and always exits nonzero pending a
qualified independent closure observer. The final report distinguishes
browser target evidence from unresolved native claims; even 20 successful
local echoes would not establish slot recovery or full qualification.
Keep the original single-cycle and abandonment evidence distinct. This
opt-in fixture does not start production services or modify native authority.


### Native Bridge read emission and abandoned-open admission lifetime

The local eight-session Console cap also counts a blocking native open if
its HTTP handler is dropped. The existing semaphore permit belongs to
that blocking task while it opens; a successful result couples its
Session and permit until registration in the local entry. If the
abandoned result is dropped, the Session cancels/closes its local carrier
before the permit is released. An open error or unwind releases the
local permit only after that work ends. This does not cancel every
already-dispatched operation, return a native completion receipt or
reclaim the native slot. The existing native leases, authority checks,
eight-session local cap, 120-second lease bound, statuses and wire are
unchanged.

The native Inventory projection keeps the exact authorized member,
Ship, resource and group filtering, active typed relations, selected
grant and one final native RACK fence recheck. After building the
projection, the store retains its original visibility expiry and read
start; only a display projection (not a grant) may cross the blocking
task boundary. The HTTP handler samples time after that task returns:
an expired account remains 401, and a rolled-back clock or exact
visibility expiry reached at response time refuses with the existing
409 conflict, without returning resource data. This uses the same
native snapshot and does not add another storage roundtrip, expose new
fields, cache authority or establish atomic cross-store revocation.
The existing deterministic store read signatures remain compatible.

These changes close local logical defects. Qualified native transport,
dropped-open behavior at the real HTTP boundary, actual RACK expiry,
independent worker closure and the repeated browser gate need their
own live disposable evidence.


### Client Inventory visibility and derived module lifetime

Bridge retains the exact InventoryRead grant identifier and positive
bootstrap expiry for its current display projection. Invalid or expired
bootstrap deadlines are not selectable. A scheduled expiration checkpoint,
browser visibility resume, resource selection and delayed Inventory or
workspace reply all check that same scope. A selected expired scope is
cleared: resource cards, type/relationship lists, derived counts,
workspace and File Manager/Console lifetimes are discarded, outstanding
display reads aborted and stale detached actions ignored. Renewal choices
derived from the invalidated list are also dismissed. No server-side
enrollment revocation is implied. Remaining current sibling grants are
still offered for explicit selection; no silent selection change, new
Inventory query or operation replay. Expiry of an unrelated sibling does
not discard a current view. Long timer intervals re-arm at the platform
limit. These are display fences, not new authority or a synchronized
server-side revocation notification.

The actual File Manager and Console mounts receive the enclosing
workspace lifetime check. File Manager checks before native fetch and
after both response and body awaits, so an expired delayed response
cannot repopulate a disposed view or prepare a download; detached
controls cannot issue a new request. Console additionally checks the
enclosing scope and native session deadline before and after an exchange.
Late returned output is discarded, queued input is not replayed, and a
known late-open session receives only the existing best-effort local
close, without a readiness exchange. The existing safe Console input
queue limits, polling cadence, route/authentication, transfer bounds,
native grant admission and independent closure requirements are unchanged.
The synthetic tests prove local renderer behavior, not native
cancellation or independent worker completion.


### Paired offline recovery source and output consistency (M08)

The pinned c2715349 engine exports and authenticates one native recovery
point at a time; the Terminal pair is sequential, not transactional.
A stopped supervisor and all other writers remain required. The original
format-1 manifest still binds the exact release, tenant, source metadata and
export SHA-256 digests. Before either export or restore, snapshot the
already specified identities, epochs and catalogue hashes for both private
app directories and compute an opaque hash of each committed root. Repeat
that observation after every native command and before backup manifest
publication. An observed source change, alias, or unstable named file
refuses the pair; the prior native output remains isolated for inspection.

Each export is fingerprinted at native return. Both final export hashes
must agree with those observed individual values and no unexpected output
file can be included in a successful manifest. Before the first restore
and after each native return, recompute the complete expected backup set
against the independent digest. Restore still checks the original exact
table catalogue, profile, limits and next epoch. It proceeds to the second
native operation only if both original source observations and the complete
backup set remain stable. No format change, source key reading, native
generation derivation, ciphertext parsing, placement or activation was
introduced. The original committed-root fingerprint is transient and not
a substitute for the engine's independently authenticated recovery point.
Exclusive offline access is still necessary: comparing snapshots is not
a cross-RACK lock, atomic global backup, or guarantee against an unrelated
writer restoring a prior observed state.


### Native Administration Audit committed-source consistency (MAPT-043 / MAPT-072, SCP-08)

An existing Audit append commits the immutable redacted AUDIT_RECORD and
unique AUDIT_SOURCE index together in one native protected Audit RACK
CAS. An authorized Audit read or idempotent replay now requires both
records to agree under that same original native fence. The display
record must have exact granted object and subject, revision 1, nonzero
source event/actor, nonzero committed timestamp not in the future at the
read and nonzero digest, as already required at append. The only added
lookup is its exact existing `@audit-source/{subject}/{source_event}`
key with kind AUDIT_SOURCE, which must have revision 1 and refer to that
same Audit record ID. Missing, crossed, malformed or inconsistent pairs
fail closed; a native lookup conflict/transport failure cannot return a
partial display or acknowledge an idempotent write. The existing fence
recheck and exact signed Administration grant revalidation remain; the
idempotent path also revalidates its existing grant after checking the
pair, but performs no additional append.

The source index proves consistency of the already persisted local pair,
not that an unqualified external event really happened. Independent
source-projector verification remains mandatory and the atomic new
append operation is unchanged. No raw evidence, secret, broad query,
new write capability, schema, route or response shape was introduced.
The native grants, different-RACK boundaries and actual projector,
browser and immutable-source custody qualification remain separate.

### T4-M07-ADMIN-SIGNAL-HISTORY exact committed decision projection

Signal review reads and subsequent existing review/appeal transitions now
require their exact native immutable decision event in the same Cases RACK
fence. An upheld or dismissed current decision must equal its event, including
the row revision. An appealed current record must retain the immediately
preceding decision, its subject and reviewer, and new nonzero evidence.
Reviews occupy odd positive revisions; appeals occupy even positive revisions.
Missing, mismatched, crossed or impossible records fail closed, and storage
errors are propagated. The existing appeal request ID is not present in the
current record, so this guard verifies the retained predecessor, not the
appeal request receipt or an independent human's source evidence.
No new grant, route, record class, native schema, sanction or authority
transition is introduced.

### T4-M07-ADMIN-VERIFIED-METADATA exact persisted directory and verification records

Directory readback and the existing update/predecessor guard require the
exact Ship and positive revision with a valid committed verification time
(nonzero, not in the future). Signed resource Verification readback now
shares the intrinsic metadata rule with the existing writer: nonnil exact
identity, distinct provider/verifier/reviewer, bounded nonempty resource type
with a positive version, nonzero evidence and measurement within the
recorded interval and not in the future. Both signatures and their existing
separate keys and key expiry bounds are still verified. Legitimate historical
expired attestations remain readable as evidence, not active permission.
No changes to grant scope, authority custody, signing formats, schema,
routes, or external signer provenance. Malformed existing records fail
closed; do not rewrite or silently repair them.

### T4-M08-RESTORED-PAIR retained checked target observations

The existing offline paired restore now retains each isolated target's
observed committed-root digest and private key file metadata, without reading
or hashing key material. After each native restore, after the existing source
and external snapshot digest checks, revalidate all restored targets already
checked: exact storage identity, source epoch plus one, expected table names,
unchanged opaque committed root and unchanged key file metadata. A changed
first target during the second restore cannot produce a successful pair
receipt. Keep both isolated targets for inspection on failure, do not retry
or activate either. Snapshot format, labels, native engine generation,
signed-stage checks and authority remain unchanged. This is offline observed
consistency, not an atomic snapshot, independent native row readback,
key integrity proof or protection against concurrent unauthorized writers.
Exclusive stopped writers and a separately qualified reconnect remain required.

### T4-M08-VENDOR-CUSTODY exact committed lock plan and receipt

Offline vendor preparation now captures the clean Terminal and engine
revisions first, reads the exact committed pin and lockfile bytes from Git,
and checks those regular checkout files agree. Package resolution consumes
those captured bytes, and the existing manifest hashes the same bytes
(including original line endings), not a later mutable path. Both clean
revisions and exact pinned files are rechecked after planning and before
publication. An observed new clean commit or changed lockfile refuses the
candidate and publishes no mislabeled vendor tree. The existing native
libssdb export remains pinned to its exact engine revision. The caller must
still keep checkout sources exclusively managed; these are observations,
not a lock on other developers or independent authenticity of untrusted Git
material. No manifest format, dependency-source rule, signature or runtime
authority change. Full pinned production-source import and locked build
qualification remain separately required.

### T4-M08-BUILD-ONLY explicit optimized local artifacts

The existing local runner supports an opt-in --build-only mode in addition
to cached dependencies, explicit --fetch or --vendor VENDOR_DIR. Both modes
verify the exact committed pin and lock bytes and source revisions, correct
the vendor lock-plan caller to use exact bytes, and recheck source/vendor
metadata before builds, between stages and before completion. The original
default documentation, installer, engine, unit/live and optimized build
sequence remains; an actual failing test is not silently skipped.
Build-only invokes both original locked offline optimized build commands
and writes six local regular ELF output observations (absolute path,
byte size, SHA-256, header class and machine), exact revisions and lock
hashes to artifacts.json in its fresh run. It creates no native fixture
directory and explicitly records all tests not run. This is local lab
build evidence only, not a package signature, install/stage input, platform
qualification, native browser pass or service activation. No versioned
manifest format or native authority change.

### T4-M08-CACHE-GAPS deterministic exact-lock registry observations

The existing offline vendor tool supports a non-mutating --check-cache
diagnostic, using the same captured exact clean source revisions, committed
engine pin and lock bytes and shared deduplicated package plan as the
existing fail-closed destination operation. It checks every required
ordinary archive by locked SHA-256, refuses alias and special-file reads,
bounds package count, key length, lock sizes and archive bytes, and emits
only sorted gap filename, expected digest and reason, counts, revisions and
lock hashes. Conflicting checksums or archive keys, invalid origins and
observed source moves refuse the report. Exit 0 is complete observed
registry checksum coverage, 3 indicates gaps, and 1 refuses input.
No network, credential use, extraction, export, Cargo, source/cache
mutation or vendor output. Even a complete report marks build_ready false.
Actual authenticated full source import and compiler/vendor/build
qualification are independent, unchanged gates.

### T4-M07-BROWSER-PREFLIGHT native browser prerequisites before Cargo

The existing native browser runner now performs a no-launch preflight before
allocating any native fixture or invoking Cargo. The actual resolved Node
must satisfy the intersection of the locked Puppeteer Core and Sparticuz
Chromium requirements: ^22.17.0 || ^24.0.0 || >=26.0.0, without
prereleases. The checker binds package.json, the lockfile, the installed
package name/version/engine metadata and actual module resolution inside
the expected local node_modules package directory. It imports both locked
modules through the same require.resolve plus dynamic import pattern as the
native browser fixture, and checks the expected launch function and
Chromium argument array without invoking either browser. No global or
parent module substitution. Current pins remain Puppeteer Core 26.0.0 and
Sparticuz Chromium 158.0.0; a changed engine rule requires a new qualified
preflight. The supplied regular executable is opened only to inspect its
header: a direct ELF machine/class/endianness mismatch with a known host is
refused; supported shebang wrappers remain eligible with architecture
explicitly unverified. Browser version is not probed because that would
execute the supplied program. No binary is launched; success is a
prerequisite observation, never native/browser qualification.

Use the explicit diagnostic without an engine, Cargo or native lab:

    ARCUM_FILE_BROWSER_CHROMIUM=TRUSTED_EXECUTABLE sh scripts/verify-native-bridge.sh --preflight-only

Normal native verification first runs the same check, then follows its
existing Linux non-root, pinned engine, private lab, File/Console and opt-in
repeated Console paths. No launch policy, package lock, Node pure-test
requirement, acceptance threshold, authority or closure gate change. The
preflight is not independent package authenticity or browser launch proof.

### T4-M07-CONSOLE-SUPERVISOR-RECEIPT optional incomplete observation export

The native verification wrapper supports an optional fresh caller-selected
absolute receipt destination. For the existing explicitly repeated Console
lane, the EXIT handler observes the current known supervisor identity file
and at most 20 numbered supervisor records after the Cargo invocation has
returned and before normal disposable lab cleanup:

    ARCUM_CONSOLE_REPEATED=1 sh scripts/verify-native-bridge.sh --receipt ABSOLUTE_FRESH_PATH

No native claim, independent closure or browser-cycle result is inferred.
Only these existing bounded exact-schema records and original wrapper exit
status are exported; the native final summary and browser-cycle timing
records currently exist only on stdout and are explicitly not persisted.
No copying stdout, session data, commands, token, raw browser output,
environment, DB, other files or arbitrary paths. The diagnostic records
missing/refused identity and refused numbered records; only when a valid
identity exists can valid numbered observations be retained. No new grant,
worker budget, closure, launch policy or acceptance threshold change.

The output parent must be an existing caller-owned real directory with no
group/other write permission, the destination must be fresh and separate
from the disposable run. Schema checking rejects extra or duplicate keys,
invalid types/enum/hex values, inconsistent storage budget, oversized
records, aliased paths and special files. The tool reads only fixed names
under held private directory descriptors and publishes a private mode-0600
receipt by synchronized exclusive no-replace publication. Filesystem support
for safe hard-link publication is required; failures are explicit. Original
wrapper exit is preserved, including export failure, and normal lab cleanup
still occurs. A successful export only means sanitized observations saved,
not successful native execution or qualified closure; if no receipt is
requested, normal cleanup still retains nothing.

### Repeated Console browser evaluation

The repeated lane reads the supervisor's original storage_baseline once from
console-acceptance/identity.json. Each cycle requires one successful open,
one or more successful exchanges and one successful close in that order.
Missing or malformed measurements fail evaluation. Apparent and allocated
bytes must each remain within 256 MiB and grow by at most 64 MiB relative
to that initial sample, even if the supervisor reports a positive budget flag.
The browser result never qualifies independent closure or slot recovery.

### Fixed operation in the repeated Console fixture

The repeated lane retains the echo smoke test. Each newly opened PTY runs
one test-only Rust responder, with the supervisor's numbered cycle. After
echo, the browser sends a fresh 16-digit lowercase hexadecimal challenge.
The responder accepts one fixed line for that cycle and emits the digits
in reverse order with a distinct completion prefix. No shell or executable
selection is available. Single-cycle and non-browser fixtures retain cat.

Each cycle requires both echo_ms and operation_ms below 1000 ms. The latter
runs from keyboard input through matching same-session exchange output
and visible completion after the echo in xterm. This measures a fixed
local operation only. Independent closure, slot recovery, remote execution
and general command performance require separate evidence.

### Reuse prepared offline dependencies in the native browser lab

From the clean V4 root, use the same clean engine checkout and trusted,
exclusive vendor directory used for the local build. Keep the lab outside
both checkouts. Set the existing browser prerequisites, including the
separately verified ARCUM_SSDB_BIN, ARCUM_FILE_BROWSER_CHROMIUM and
ARCUM_MAP_LAB. For example, with absolute paths in the variables below:

    sh scripts/build-local.sh "$PWD" "$ENGINE" "$BUILD_LAB" --build-only --vendor "$VENDOR"
    ARCUM_CONSOLE_REPEATED=1 sh scripts/verify-native-bridge.sh --vendor "$ENGINE" "$VENDOR" --receipt "$FRESH_RECEIPT"

Omit --receipt and its path for disposable evidence only. Omit
ARCUM_CONSOLE_REPEATED for the ordinary two stages. Run --preflight-only
separately, without vendor arguments. The wrapper checks both clean HEADs,
the pinned revision, raw committed lock hashes, manifest and exact generated
config before Cargo and after each successful call. Recreate the vendor
directory with prepare_vendor.py at a fresh path if either revision changes.
All stages use the same --config path and remain locked and offline. Vendor verification alone does not check the engine executable.
Use the build receipt option below to bind the executable to the local build.

### Bind the native browser fixture to a local SSDB build

Use a fresh, trusted build-only run from the preceding command. Set RUN to
the absolute v4-build-* directory printed by that run, choosing the exact
directory explicitly. Keep the checkout, receipt and lab in exclusive local
custody. Use real absolute paths without symlinks and a private executable
lab filesystem with room for a disposable copy of SSDB.

    ARCUM_SSDB_BIN="$RUN/target/release/ssdb" ARCUM_CONSOLE_REPEATED=1 \
      sh scripts/verify-native-bridge.sh --vendor "$ENGINE" "$VENDOR" \
      --build-receipt "$RUN/artifacts.json" --receipt "$FRESH_RECEIPT"

The optional --build-receipt input follows --vendor. The optional --receipt
output remains a separate fresh supervisor observation file. The wrapper
matches both clean source revisions, engine pin and raw lock hashes, checks
the six-entry build-only format and verifies the staged SSDB size, ELF
metadata and SHA-256 before Cargo. It passes only the private copy to the
fixture, rechecks that copy and the original receipt between stages, then
cleans the lab. The fixture uses SSDB directly for tables. It does not
launch arcum-schema or verify the bytes of other build products. Runtime
identity observation and independent closure requirements still apply.

This unsigned record cannot establish its own authenticity or freshness.
Do not accept an untrusted build directory. Without --build-receipt the
existing commands retain their original external executable trust model.
