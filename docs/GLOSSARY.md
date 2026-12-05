# Glossary

Canonical Arcum Terminal vocabulary. SSDB-GRID terms retain the engine's meaning.

| Term | Meaning |
|---|---|
| Ship | Organizational ownership and security scope; formerly Tenant. |
| Bridge | User dashboard with accessible Ship selector and selected Ship workspace. |
| Master | Primary owner of a particular Ship, not a global account role. |
| Pilot | Delegated member of a particular Ship with explicit grants. |
| User | One account identity with zero or more independent Ship memberships. Target model; legacy user rows remain single-tenant. |
| Ship membership | Versioned relation between User and Ship, role and state. |
| Server group | Ship-owned custom grouping of servers, not an implicit permission. |
| Label | Ship-owned custom metadata assigned to servers, not authority. |
| Tenant | Legacy storage/API compatibility term for Ship; existing tenant_id remains until migration. |
| Session | Existing hashed bearer; target session uses authenticated account and validated Ship context. |
| Enrollment | One-time connector ticket; hash only, capability ceiling and generation fencing. |
| Server | One authoritative managed host identity owned by a Ship. |
| Wake | Permits per pinned enrollment window; Terminal baseline 1000 per 60 seconds. |
| Match | Full filter or rejection, not a page. |
| Projection page | Contract v2 row-order page; not tenant-filtered. |
| Integer page | Durable integer-index page; legacy Terminal filters after read. |
| Activation lease | Target signed, exact, short-lived OS execution authority; not a database permit. |
| Invoice | Existing open/void billing record; capture does not mark paid. |
| Stage | Signed file replacement with retained rollback bytes. |
| Journal | Durable operation or migration state; applied false means no binary replacement. |
| Connection file | Engine-published application credential descriptor; no RACK key. |
| ScopeKey | Logical Ship/purpose/policy revision (legacy mapper uses tenant); never authentication itself. |
| RackRoute | Trusted route to pinned native enrollment and target policy. |
| RecordRef | Scoped opaque record ID, not native reference or authority. |
| TenantMapper | Existing MAP-002 Rust type for registration projection; legacy identifier, not a separate SDK. |
| Inventory | Universal collection of manageable resources assigned to a Ship. |
| Resource | Stable typed Inventory identity; server is one type. |
| ResourceType | Versioned adapter contract for management and observation. |
| ResourceRelation | Typed scoped edge such as hosts, runs, attached_to or depends_on. |
| InventoryLayout | Visual ordering/position; never execution, ownership or purchase authority. |
| Marketplace | Catalog and authorized resource acquisition. |
| Provider | Verified infrastructure supplier using a scoped adapter. |
| Offer | Published safe commercial metadata and terms. |
| Quote | Immutable time-limited price/term snapshot. |
| AcquisitionOrder | Durable authorized rental/purchase intent with Ship and idempotency identity. |
| Allocation | Verified provider entitlement assigned to a Ship, not hardware ownership. |
| UsageEvent | Deduplicated metering evidence. |

| DESK | Native SSDB authenticated intake. |
| COMMAND CENTER | Native request validation, planning and budgeting. |
| GUARDIAN | Native scoped authority, grants, permits and wake policy. |
| DROID | Native engine worker executing an admitted RACK operation; not a Terminal connector or agent. |
| SWITCH | Native protected activation, closure and release-fencing lifecycle; not a UI switch or power control. |
| RECORDER | Required native evidence and release checks according to policy. |
| VAULT | CRITICAL native profile; never PUBLIC; ordinary client refuses before connecting. |
| SEALED | Conceptual protected inactive state, not machine shutdown. |
| HIBERNATE | Eligible verified closure without usable secrets/plaintext; not CRITICAL. |
| QUARANTINED | Uncertain native activation/durability/closure; explicit recovery needed. |

| DROID SUPERVISOR | Deterministic checks and optional bounded advice; never native key authority. |
| DROID CORE | Optional intelligence sidecar, disabled by default. |
| CODE_ONLY | Native deterministic default; no AI dependency. |
| R2D2 Nano Droids | Future optional management/advice integration; not native SSDB authorization. |


| MCP client | Independently registered and revocable management service identity. |
| MCP delegation | Explicit per-Ship bounded delegation using common grants. |
| READY | Default qualified Ship admission policy; services reachable, authority checked per operation. |
| LOCKED | Policy suspending new management with narrowly scoped control/recovery exceptions. |
| MAINTENANCE | Explicit restricted operation policy. |
| Connection binding | Verified resource/adapter/generation association, not raw credentials. |
| Credential reference | Opaque nonsecret custody locator, not authority or key material. |


| Ship Manager | Platform-scoped successor to legacy Tenant Manager, not global Ship ownership. |
| Provider Ship | A Ship with optional verified Marketplace provider role. |
| Delivered service | Independently verified contract-specific service intervals, distinct from reservation and consumption. |
| Anti-Cheat | Evidence-based fraud detection and scoped review, not automatic punishment. |
| Settlement | Reconciled authoritative accounting and processor-confirmed payouts, gated until qualified. |
