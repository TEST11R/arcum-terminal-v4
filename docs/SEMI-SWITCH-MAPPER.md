# Semi-Switch Mapper — Ship-scoped architecture (MAP-005)

**Normative target, not yet fully implemented.** Supersedes the active MAP-001 diagrams and single-tenant account assumption. Native Rust through one common libssdb integration, engine pin `c2715349e4b3fdcfb517e6e86fd7510bdac91742`, laboratory version 0.1.0. No engine redesign, SQL or second database.

## Product model

[Architecture](ARCHITECTURE.md) is the canonical product diagram and ER model. Ship replaces Tenant as product vocabulary; Bridge replaces Operations dashboard; Master is the primary Ship owner; Pilot is a delegated Ship member. One User account has many memberships, each independently authorized. A User may be Master of several Ships and Pilot of others. Platform Administration retains its separate operator authority. The old `tenant_id`, `TenantOwner`, `TenantViewer` and single-tenant session semantics remain explicitly legacy compatibility names until a qualified migration; do not map every viewer to an unrestricted Pilot.

## Mapping and physical boundaries

Visibility (PUBLIC/SHARED/PRIVATE), protection (STANDARD/PROTECTED/CRITICAL) and operational activation are independent dimensions. CRITICAL = VAULT, never PUBLIC. UNIT is optional policy grouping, not a separate key boundary. Native RACK placement stays GRID → REGION → STATION → SECTOR → RACK → optional UNIT → RECORD. Standalone by default; distributed GRID remains off without qualified signed catalog.

```mermaid
flowchart TD
    U["Authenticated User"] --> B["Bridge Ship selector"]
    B --> H["Verify active Ship membership and revision"]
    H --> M["Mapper: trusted route resolution"]
    M --> L["One libssdb integration"]
    L --> E["SSDB-GRID DESK / COMMAND CENTER"]
    E --> G["GUARDIAN - native scoped admission"]
    G --> DS["DROID / SWITCH - admitted protected operation"]
    DS --> P["Account / platform authority - PRIVATE"]
    DS --> A["Ship A scoped RACKs - PRIVATE"]
    DS --> Z["Ship B scoped RACKs - PRIVATE"]
    G --> C["PUBLIC safe catalog - gated"]
    G --> S["SHARED resource grants - gated"]
    G --> V["CRITICAL VAULT - SEALED, separate activation gated"]
    DS --> RZ["Required closure and RECORDER evidence"]
    G -->|denied| DENY["DENY"]
    A --> R["Authority / observation / work / audit"]
    Z --> T["Independent Ship scope"]
```

| Logical scope | Visibility | Target protection | Contents |
|---|---|---|---|
| public catalog | PUBLIC | STANDARD | Whitelisted published module/artifact and Marketplace offer metadata only |
| account and platform authority | PRIVATE | PROTECTED | Account identities, membership discovery, platform principals, Ship directory and billing metadata; no blanket access to Ship content |
| Ship observation | PRIVATE | STANDARD | Monitoring and non-sensitive telemetry |
| Ship authority | PRIVATE | PROTECTED | Ship membership authority, Inventory identity, typed resource relationships, enrollment generation, groups/labels/assignments, grants and leases |
| Ship work | PRIVATE | PROTECTED | Inventory layouts, jobs, scripts, deployments, private modules and artifacts |
| shared resources | SHARED | PROTECTED | Explicit owner-authorized, recipient-specific grants with expiry and revocation |
| audit | PRIVATE | PROTECTED | Scoped intents/outcomes; separate platform and Ship readers |
| Ship critical | PRIVATE | CRITICAL | Credential and recovery secrets only through qualified custody |

An account/membership discovery index is not itself authority: validate current membership in the authoritative Ship scope before returning private content or permitting execution. A typed logical route uses Ship ID, purpose and policy revision; platform/account routes use a distinct scope type. Resolve only against trusted provisioned mappings, not a supplied path. Independent enrolled identities, keys and isolated worker custody are required; a process holding all seeds is still a broad compromise domain. RACKs are physical boundaries, not per-table names or per-user SDKs. Never introduce enrollments to bypass wake policy. Unsupported profile combinations, dynamic provisioning, native references and GRID remain gated as recorded in MAP-002. No fake VAULT or native SHARED claim. PUBLIC must never leak private names, identifiers, existence or counts.

## Native SWITCH and DROID lifecycle — mandatory contract

The lifecycle below is reproduced from the pinned [SSDB-GRID DROID lifecycle](https://github.com/TEST11R/ssdb-grid/blob/c2715349e4b3fdcfb517e6e86fd7510bdac91742/docs/architecture/07-DROID-LIFECYCLE.md). It is conceptual engine architecture, not a Terminal state machine or new client API. Protected operation state is not the same as server power, resource availability, rental lifecycle, or a Terminal OS execution lease.

```mermaid
stateDiagram-v2
  [*] --> SEALED
  SEALED --> AUTHORIZING: fresh request
  AUTHORIZING --> SEALED: deny or expire
  AUTHORIZING --> OPENING: scoped permit
  OPENING --> ACTIVE: verified activation
  ACTIVE --> DRAINING: completion or expiry
  DRAINING --> COMMITTING: permitted commit or abort
  COMMITTING --> RESEALING
  RESEALING --> SEALED: verified closure
  RESEALING --> HIBERNATE: eligible verified closure
  HIBERNATE --> AUTHORIZING: fresh request
  HIBERNATE --> SEALED: expiry or restart
  OPENING --> QUARANTINED: failure
  ACTIVE --> QUARANTINED: uncertain failure
  COMMITTING --> QUARANTINED: uncertain durability
  RESEALING --> QUARANTINED: uncertain closure
  QUARANTINED --> RECOVERING: explicit recovery authority
  RECOVERING --> SEALED: verified recovery
```

For eligible ordinary protection only, HIBERNATE requires verified closure and must retain no usable secret or plaintext. CRITICAL requires immediate verified reseal; it never uses the hibernation shortcut and never auto-unseals on reboot. On failure or uncertainty, fail closed and require explicit recovery authority; do not infer a current lifecycle state from a historical marker. Apply native release fencing, cancellation, deadline, wake budget and required RECORDER checks according to the qualified contract. Do not claim a specific ordering of response release versus closure beyond evidence for the native path.

### Crucial data and separate authority

```mermaid
flowchart TD
    T["Terminal request for a critical operation"] --> A["Current Ship authority and exact purpose"]
    A --> K{"Qualified separate native path?"}
    K -->|not qualified at current pin| N["DENY - ordinary libssdb refuses VAULT"]
    K -->|future qualified native path| G["GUARDIAN native Rust VAULT"]
    G --> Q{"Required independent custody and human quorum"}
    Q -->|unavailable / denied| N
    Q -->|authorized| D["Scoped permit / isolated DROID"]
    D --> S["SWITCH - immediate verified reseal"]
    S -->|verified| V["SEALED"]
    S -->|uncertain| X["QUARANTINED"]
    G -.-> R["RECORDER / independent witness"]
    S -.-> R
```

This follows the pinned [native VAULT protection contract](https://github.com/TEST11R/ssdb-grid/blob/c2715349e4b3fdcfb517e6e86fd7510bdac91742/docs/architecture/05-VAULT-PROTECTION.md). Credentials require CRITICAL; VAULT is generic and is never PUBLIC. PRIVATE is the default; SHARED only if separately qualified and authorized. Required independent custody and human quorum are engine target policy, not a currently integrated Terminal feature. A Master, Pilot, provider adapter, MCP client, or Terminal administrator cannot bypass it. No RACK keys in Terminal, no ordinary connection to VAULT, no secret copies in inventory, layout, public projections, audit or caches; backup/recovery must preserve the native protection boundary. Never simulate closure by flipping a UI flag. If the native critical-operation route is unavailable, deny; do not export secrets to ordinary storage to work around the gap.

Native DROID/SWITCH are not Terminal's remote execution system. An authorized SSDB operation is not an OS operation permit, and a signed Terminal lease cannot wake VAULT by itself. Engine remains the authority for lifecycle; Bridge may display only verified current state or explicitly label unknown/unavailable. Current tested slice: ordinary VAULT refusal, independent native RACK registration and restart. Full on-demand activation, key custody, immediate closure and interrupted-operation recovery are not yet qualified for Terminal.

## Universal Inventory and Marketplace mapping

Resolve ResourceRef by Ship, stable resource ID, type/version and policy revision. All group, label, layout and typed edge operations must remain in the authorized Ship. Drag-and-drop changes layout or explicitly requested assignment metadata with revision checks. It never silently relocates workloads, transfers ownership, changes billing, enrolls a device or activates an operation. Group-grant effects require separately authorized changes; stale authority fails closed.

Marketplace offers use qualified public-safe catalog publication. Private provider identity, quote snapshots, orders, allocations, budgets and billing reconciliation use protected scopes; secrets stay separately gated. An order is not an OS lease and payment authorization is not management authority.

```mermaid
flowchart TD
    B["Bridge / MCP / module"] --> H["Current Ship membership and grants"]
    H --> Q{"Requested action"}
    Q -->|layout| L["Validate layout revision"]
    Q -->|group assignment| G["Validate resource and group authority"]
    Q -->|manage| R["Resolve type adapter and capabilities"]
    Q -->|rent| O["Validate quote / spend grant / budget"]
    L --> M["Semi-Switch Mapper"]
    G --> M
    R --> M
    O --> M
    M --> S["Common libssdb"]
    S --> E["Qualified SSDB RACKs"]
    O --> J["Durable order intent"]
    J --> P["Scoped provider adapter"]
    P --> V["Verified allocation receipt"]
    V --> M
```

Persist durable intent, budget reservation, provider request identity, receipt and reconciliation before publishing management authority; no cross-table atomicity assumption. Lifecycle: quoted, authorized, provisioning, allocated, verified, active, ending, released; failed and uncertain/reconciling states are explicit. Authenticate scoped provider callbacks, reject replay and match immutable order. Expiry fences new leases and bounds cleanup, then reconcile final charges. No real spend or live provider provisioning until authorization, limits and settlement tests pass.

## Relationship and authority mapping

```mermaid
flowchart LR
    U["User / MCP / module / automation"] --> H["Current Ship membership or scoped service grant"]
    H --> G["Explicit capability and resource grant"]
    R["Inventory resource or authorized group target"] --> G
    N["Current enrollment generation and ceiling"] --> X["Intersect grants, host policy and exact operation"]
    G --> X
    X -->|allow| L["Signed expiring activation lease"]
    X -->|deny| D["Reject and audit"]
    L --> C["Connector independently verifies"]
    C --> O["Execute, close, expire or fence"]
    O --> A["Scoped audit outcome"]
```

Target types: UserRef, ShipRef, ShipMembership, GroupRef, LabelRef, GroupAssignment, LabelAssignment, ScopeKey, RackRoute, RecordRef, PrincipalRef, ResourceRef, CapabilityGrant, EnrollmentGeneration, ActivationLease, AuditIntent, OutcomeReceipt. Stable opaque IDs, owner Ship, actor, operation, resource target, constraints, expiry, version, revocation and audit correlation are required for grants. Labels never grant authority. Group grants must bind a stable group ID and revalidate membership/assignment revision; moving a resource between groups or removing a Pilot must invalidate affected authority, not silently widen access. All cross-Ship writes denied unless a separately qualified explicit operation authorizes them. Cross-scope locators checked at both ends; no native reference or cross-RACK transaction claim.

A signed lease binds actor, Ship, membership/grant revision, resource ID/type, connector or adapter identity/generation, policy revision, exact operation/parameter digest, nonce/job ID, expiry and issuer signature. Effective authority is the intersection of current membership, grant, enrollment ceiling, resource and host policy, live lease. Database permits do not authorize OS commands. Read-only cannot invoke shell, privileged reads or writes; full sudo is an explicit ceiling, not a permanent session. Root PTY requires explicit short lease, expiry and process-tree termination. Deny new privileged operations if freshness cannot be established. Test bounded disconnect and revoke behavior; do not claim reversal of completed OS actions.

## Enrollment

```mermaid
flowchart TD
    M["Master or delegated Pilot selects Ship"] --> T["Issue read-only or full-sudo ticket"]
    T --> I["One-line verified Rust connector installer"]
    I --> P["Device identity proof"]
    P --> Q{"Existing registration?"}
    Q -->|same token and active| N["No-op - already enrolled and active"]
    Q -->|new valid token| F["Validate authority and fence old generation"]
    Q -->|new device| C["Claim unused ticket"]
    F --> J["Durable recoverable transition"]
    C --> J
    J --> S["Publish one active registration in Ship"]
    S --> G["Authenticated connector gateway"]
```

Installer distribution: TEST11R/arc-installers/arcum-terminal-v3. One-line enrollment is a target, not published functionality. Ticket fingerprint and machine private key stay local; no raw token logging or storage. Invalid replacement leaves existing registration intact; interrupted fencing never permits two active generations. Different Ship reassignment requires explicitly authorized transfer and machine proof; a new ticket alone cannot steal a server. No database credentials on managed machines. TLS and signed observations; MCP uses the same Ship authority, not a direct database or arbitrary command route.

## Migration and execution sequence

1. Retain MAP-002 capability evidence; unsupported dimensions stay disabled. Build independent per-scope custody on mounted /mnt/arcum-lab. No GitHub Actions.
2. Implement account identity and Ship membership authority before multi-Ship selectors become functional. Migrate stable legacy tenant IDs to Ship IDs and preserve server/record IDs; do not merge accounts by matching name, email or password hash. Existing owner maps to Master only when ownership is proven; ambiguous owners and orphan rows quarantine. Viewers map to least-privilege Pilot memberships. Legacy sessions must be revoked or explicitly reissued with a validated Ship context.
3. Add Universal Inventory with stable resource IDs, versioned adapters, typed relationships, layout, Ship-owned groups and labels. Migrate existing server IDs as one resource type. No implicit group rights, no exposure of other Ships. Add grants and revision fencing. Provision per-purpose RACKs only where engine supports the policy; no broad runtime fallback.
4. Offline/fenced migration: encrypted backup, counts and canonical digests by class/Ship, stable ID and relationship reconciliation, durable idempotent journal, one authoritative writer, restart and recovery. Before cutover rollback restores old authority; after new writes use qualified reverse transfer or explicit data-loss boundary. No real user-data copy without appropriate authorization.
5. Port Bridge, Administration, MCP, modules and gateway to the common authority checks. Implement signed enrollment generation replacement, remote PTY and file/package/service/container workers. Commit <=16 changes on one table; no cross-table atomicity assumption. Persist intent/fence/outcome for multi-step changes.
6. Implement Marketplace quote, spend grant, budget reservation, durable order, provider adapter, allocation, metering and rental release in synthetic/provider sandbox fixtures. Live paid operations stay gated.
7. Independently qualify visibility, protection, VAULT closure, secrets/cache/log/backup negatives and tenant fairness. Test actual separate processes/hosts on Ubuntu 24.04 and 26.04. Keep evidence, errors, source/pin, commands, exits and exact workspace paths. No completion without evidence.

## Acceptance ledger — requirements retained from MAP-001

| Gate | Evidence required |
|---|---|
| MAP-01 | Pinned engine profile support matrix with positive and negative results |
| MAP-02 | Distinct tenant enrollments/keys; tenant A cannot read B via direct libssdb or any app API; no broad fallback |
| MAP-03 | PUBLIC whitelist; SHARED explicit grants and revoke; hidden resource existence/count/output leakage tested |
| MAP-04 | Native same-RACK relate/traverse tests; reject stale/foreign refs; authorized cross-scope locator checks |
| MAP-05 | Idempotent same device enrollment; different authorized token replaces and fences; replay, theft, concurrent and interrupted claims denied/recovered |
| MAP-06 | Read-only ceiling cannot gain write via browser, MCP, module, connector, direct requests or retry |
| MAP-07 | Signed exact lease, expiry, replay, stale generation, revocation and reconnect tests; no privileged action before/after valid authority |
| MAP-08 | Actual remote operations and PTY with bounded cancellation and audit, not local PTY or simulated container |
| MAP-09 | Backup, migration, restart, crash/recovery, digest reconciliation and documented rollback limits |
| MAP-10 | CRITICAL SEALED by default; ordinary refusal; native DROID/SWITCH admission, isolated custody, immediate verified reseal on completion/expiry, no auto-unseal on restart, uncertain closure quarantine and explicit recovery; no plaintext secret in log/cache/backup output; qualified critical path before enabling |
| MAP-11 | Load/limits (wake 1000/60s pinned baseline, pages <=64, commit <=16 one table), tenant fairness and failed-audit policy; no pin bypass |
| MAP-12 | Ubuntu 24/26 real host evidence and documentation verification; no unsupported release claim |

MAP-002 support discovery is verified; all remaining gates are open or partial. See [MAP-002 laboratory evidence](../checkpoints/evidence/MAP-002/). MAP-003 adds multi-Ship acceptance requirements below; no new gate credit.

For each gate record expected/actual, source SHA, pin, environment, artifact path and exit status. Keep failed tests and blockers. Every public change updates the developer reference, public-surface JSON, glossary if vocabulary changes, version compatibility, changelog and checkpoint in the same commit. Keep this design versioned; supersede it explicitly rather than silently rewriting past evidence.


### Additional required acceptance under the new product model

- One account Master of two Ships and Pilot in a third, with no duplicated account and no global role elevation.
- Independent sessions/selected Ship context, cross-Ship ID substitution denied in Bridge, MCP, modules, connectors and direct store attempts; removed membership immediately denies new access.
- Unique primary Master, explicit ownership transfer, seat assignment and revocation; no orphan Ship or accidental account merging.
- Custom group/label create/rename/assign/remove with same-Ship checks; duplicate and foreign assignments rejected; grouping alone cannot elevate privileges.
- Legacy migration count/digest reconciliation, session fencing, restart and interruption recovery; no loss of ownership or server identity.
- All prior MAP-01–12 evidence requirements remain mandatory.

### Universal Inventory and Marketplace acceptance (all OPEN)

| Gate | Evidence required |
|---|---|
| INV-01 | Stable server IDs migrate losslessly; second resource type via adapter without core redesign; unknown types fail closed. |
| INV-02 | Typed nested relations, uniqueness, cycle rejection, ownership and cross-Ship isolation across channels. |
| INV-03 | Drag/reorder/group/label persistence, keyboard alternative, concurrent revisions, unauthorized assignments denied; no implicit ownership, execution or spend change. |
| MKT-01 | Verified provider, safe offers, quote expiry/version, hourly/monthly terms, spending authority and no private metadata leak. |
| MKT-02 | Durable idempotent orders, concurrent budget reservation, timeout reconciliation, duplicate callback/allocation prevention and correct Ship attachment. |
| MKT-03 | Deduplicated usage, fixed-term/metered billing, immutable terms/currency, invoice reconciliation, cancellation, renewal consent, failed-payment/refund cases. |
| MKT-04 | Expiry/revocation fencing, bounded release, credential cleanup, no deletion of brought-in resources; provider sandbox and Ubuntu targets where applicable. |

No gate closes from diagrams or mock prices. Production Marketplace and live payments remain gated.

## Current implementation

MAP-002 verified a registration-only mapper against separate private native RACKs on both Ubuntu targets. The existing 14-table legacy schema, Rust API names and live routes are unchanged by MAP-003/004/005. No account membership tables, grouping endpoints, Bridge selector, migration, remote enrollment replacement or VAULT activation have been deployed. See [current checkpoint](../checkpoints/LATEST.md) and [SSDB gaps](SSDB-GAPS.md).

Universal Inventory and Marketplace are normative target additions; no new native tables, provider APIs or live billing were added.

MAP-006 begins domain validation for complete trusted Ship snapshots and registered resource-type/relationship rules. The current snapshot must be acquired through qualified SSDB routing before these validators can authorize any operation; they alone do not prove MAP/INV gates. No runtime cutover.


## MAP-007 — Security placement and admission contract

The following table refines, rather than replaces, the existing logical scopes. It is target policy; use only engine profiles actually qualified at the pin.

| Information | Visibility | Protection | Authority |
|---|---|---|---|
| Published Marketplace offers | PUBLIC | STANDARD | Qualified publication whitelist; no private identifiers, credentials or usage |
| Account / platform identity and billing directory | PRIVATE | PROTECTED | Separate platform/account custody; no blanket Ship-content access |
| Ship membership, grants, resource identity, relationships, groups/labels | PRIVATE | PROTECTED | Current authoritative Ship and resource revisions |
| Inventory layout and jobs/scripts/deployments | PRIVATE | PROTECTED | Distinct layout, assignment and exact work grants |
| Monitoring and telemetry | PRIVATE | STANDARD | Scoped observation, signed freshness; unsupported profile stays disabled |
| Orders, provider allocation, usage and billing | PRIVATE | PROTECTED | Explicit spend/renew/release grants, durable budget and quote checks |
| Explicit resource shares | SHARED | PROTECTED | Recipient, scope, expiry and revocation; unsupported native SHARED stays gated |
| Credential and recovery secrets | PRIVATE | CRITICAL (VAULT) | Qualified separate activation/custody only; ordinary path denied |
| Audit intents/outcomes | PRIVATE | PROTECTED | Ship and platform readers independently scoped; no raw secrets |

```mermaid
flowchart TD
    S["Ship + purpose + current policy revision"] --> R["Trusted offline route registry"]
    R --> I{"Unique logical scope and physical RACK?"}
    I -->|duplicate / alias / stale| D["Deny"]
    I -->|valid| P{"Qualified profile and catalog?"}
    P -->|unsupported / critical| D
    P -->|registration only at current pin| M["Pinned mapper session"]
    M --> E["Common libssdb"]
    E --> A["Independent native Ship RACK"]
```

RouteRegistry rejects duplicate logical Ship/purpose entries even with different policy revisions, reused physical STATION/RACK identity (legacy endpoint building/flat fields), reused principal, malformed zero identities, and unsupported profile/purpose. It resolves only the exact registered ScopeKey. This is a trusted in-memory descriptor validation layer, not a durable registry, credential custody or proof that every legacy caller uses it. The existing native registration mapper pins the endpoint/catalog and checks row scope; the extended lab test routes actual registrations via the registry.

Preflight safety checks accept only a complete current trusted membership snapshot, resource record, grant set and adapter state. Both Master and Pilot need a matching explicit non-revoked grant for the selected action, actor, Ship, policy revision, target and expiry. Observe/manage requires active resource, nonzero generation, and an unexpired allocation when rented. Read-only ceiling rejects Manage. Layout does not imply group assignment or host management. GroupAssignment preflight is not authorization to mutate an actual group; the target-group grant/revision remains separately required. Spend, Renew, Release and Transfer always refuse until qualified. Manage is deliberately only a coarse preflight category: exact operation and parameter binding, capability intersection, signed lease, audit, replay and live revocation must still be checked by the future executor. Do not use success as an OS permit, payment authorization or mutation permission. No raw user-supplied authority snapshots.

All prior MAP/INV/MKT acceptance gates remain unchanged. Persist authoritative membership, resource, grants and revision data through scoped native SSDB before wiring these validators to routes. Reject stale snapshots; qualify durable replay and fencing, separate worker custody, safe migrations and all-channel authorization. No claims of full protection or completed security from unit tests.


### Optional Droid intelligence and R2D2 future integration

The owner amendment in the pinned [SSDB builder specification](https://github.com/TEST11R/ssdb-grid/blob/c2715349e4b3fdcfb517e6e86fd7510bdac91742/docs/BUILDER_PROMPT.md) mandates CODE_ONLY by default. Native DROID denotes a bounded execution worker, not AI. DROID SUPERVISOR deterministic checks and GUARDIAN remain mandatory; optional DROID CORE advice can only narrow a deterministic allow. Disabled means no model loading, inference calls, AI process or external API dependency. ON_DEMAND is the default if explicitly enabled; HIBERNATE and ALWAYS_ON are separately qualified opt-in model lifecycle modes, not CRITICAL data states.

```mermaid
flowchart TD
    Q["Typed request"] --> C["Native deterministic checks"]
    C -->|deny| X["DENY - no model call"]
    C -->|allow| M{"Optional intelligence enabled?"}
    M -->|no - default CODE_ONLY| G["GUARDIAN - native authority"]
    M -->|explicit opt-in| S["DROID CORE / future R2D2 advisory adapter"]
    S -->|bounded allow advice| G
    S -->|deny / unavailable / invalid| X
    G -->|authorized scoped permit| D["Native operation executor - DROID"]
    G -->|denied| X
    D --> W["SWITCH - activation / verified closure"]
    W --> R["RECORDER - required evidence"]
```

The pinned Rust DroidCoreBackend accepts typed action and policy generation metadata only, cannot issue a permit, and is disabled by default. Deterministic denial does not invoke the backend. Required audit failure withholds acceptance. See [default-off advice evidence](https://github.com/TEST11R/ssdb-grid/blob/c2715349e4b3fdcfb517e6e86fd7510bdac91742/checkpoints/218-droid-core-advice-boundary.md) and [native adapter source](https://github.com/TEST11R/ssdb-grid/blob/c2715349e4b3fdcfb517e6e86fd7510bdac91742/crates/ssdb-authority/src/droid_core.rs). R2D2 Nano Droids are future optional management/advisory adapters, not integrated now; typed intents undergo the same Ship and native policy checks. No raw secrets or private record bodies in model context. Native key custody, permits, SWITCH, mandatory evidence and recovery remain independent of intelligence. Never require R2D2, SLM, LLM, GPU, AI network or model files for normal operation.


Use [native placement](reference/INVENTORY-MAPPING.md#scope-map), [authority mapping](reference/INVENTORY-MAPPING.md#authority-map), [relationships](reference/INVENTORY-MAPPING.md#relationship-map) and [lifecycle](reference/INVENTORY-MAPPING.md#lifecycle-map). The subordinate mapping reference cannot widen native or Terminal qualification gates.



## MAP-010 — MCP authority and operational availability

Read [MAPT-047 through MAPT-055 and ACT-11 through ACT-15](reference/INVENTORY-MAPPING.md#mcp-ready-map). Client identity, Ship delegation, session and typed tool registry map to the existing common grants and leases. Scope subject is membership or explicit service delegation, not a global role. Every call rechecks authenticated issuer/audience/client, current delegator authority, delegation and policy revision, exact tool/arguments, target, resource lifecycle, allocation expiry and adapter/connector generation. A tool listing is not authorization. The MCP gateway never holds raw customer credentials or a broad SSDB connection identity; trusted scoped store workers mediate all reads. No raw bearer passthrough, arbitrary shell by default or secret output. Separate spending, root terminal and critical actions require explicit grants and additional qualified policy; no bypass through MCP.

```mermaid
sequenceDiagram
    participant M as MCP client
    participant G as MCP gateway
    participant A as Common Ship authority
    participant S as Scoped native store worker
    participant C as Connector
    M->>G: Authenticated typed tool request
    G->>A: Client, Ship, delegation and exact intent
    A->>S: Current scoped membership, grant, policy and binding
    S-->>A: Verified authority snapshot
    Note over S: Native protected lifecycle on demand; VAULT sealed
    A->>A: Verify mode, tool, generation and allocation
    A->>C: Qualified exact signed expiring lease
    C->>C: Independently verify policy, nonce and ceiling
    C-->>A: Scoped signed outcome
    A-->>G: Required audit and bounded result
    G-->>M: Authorized redacted response
```

READY is a Terminal admission policy, not SSDB AlwaysOn or an automatic permit. LOCKED denies new management except narrowly authorized recovery/control; MAINTENANCE applies explicit maintenance allowlist. Mode transition increments policy revision, fences stale leases and bounds cancellation/closure of applicable work. Gateway and heartbeat availability is independent. ACTIVE is observed operation state only. If storage, signer, policy freshness or required approval unavailable, fail closed. No continuous privileged session. Device identity and isolated scope-limited operational signer custody are distinct from native CRITICAL data; no RACK keys or universal online decrypt/sign authority. SSH/private provider secrets remain separately protected CRITICAL; ordinary path refused. No credential material in MCP, logs, layout or caches. A live connector may manage under a qualified exact lease without unsealing customer VAULT. Any actual crucial operation requires the separately qualified native path and verified immediate reseal. Do not claim unsupported PRIVATE/STANDARD telemetry or SHARED native access.

### Additional acceptance requirements (all OPEN)

| Gate | Evidence required |
|---|---|
| MCP-01 | Independent client authentication, issuer/audience/Ship binding, per-call delegation and delegator revocation, cross-Ship isolation, no credential passthrough |
| MCP-02 | Common tool/capability authorization, exact lease/adapter ceiling, read-only and denied tool tests, audit, replay/reconnect and bounded output |
| MCP-03 | READY/LOCKED/MAINTENANCE revision fencing, connector/gateway reachability independent of authority, stale/unavailable authority refusal, bounded active-work closure |
| MCP-04 | Connector-first verified rental binding, allocation-specific identity, host pinning, expiry/revoke/reclaim, provider sandbox and no cross-customer access |
| MCP-05 | Qualified isolated device/issuer custody and SSH/API credential mediation; no raw secrets; ordinary VAULT refusal, native critical admission and immediate reseal evidence before enabling |
| MCP-06 | Actual separate process/host MCP-to-connector workflow on Ubuntu 24.04 and 26.04, including failure/expiry and storage/wake budgets |

These refine existing MAP/INV/MKT gates, not substitute or close them. Current main MCP remains legacy read-only stdio and two tools. No live rental, remote MCP or READY security qualification is added by this design.



## MAP-011 — Marketplace custody, verification and accounting

See [scope/ownership mapping](reference/INVENTORY-MAPPING.md#marketplace-integrity-map). Independent placement targets SCP-12 through SCP-17 separate provider capacity, platform verification, customer service evidence, case review, accounting/settlement and provider earnings. Native purpose identity includes owner scope kind/ID, purpose, principal and current policy. No physical alias, broad platform principal or automatic Ship authority. Provider-owned VAULT remains scoped to provider Ship; platform integration VAULT separate.

```mermaid
flowchart TD
    A["Scoped platform operator"] --> G["Explicit separate admin grant"]
    G --> M["Semi-Switch Mapper / common libssdb"]
    M --> S["SSDB-GRID - qualified native routes"]
    S --> P["SCP-12 Provider Ship capacity"]
    S --> V["SCP-13 Independent verification"]
    S --> E["SCP-14 Renting Ship service evidence"]
    S --> F["SCP-15 Anti-cheat / disputes"]
    S --> L["SCP-16 Accounting and settlement"]
    S --> R["SCP-17 Provider Ship earnings"]
    S --> K["SCP-11 Platform critical - SEALED"]
    S --> C["SCP-09 Separate Ship critical - SEALED"]
    V --> E
    V --> F
    E --> L
    F --> L
    L --> R
```

Evidence arrows represent authorized typed workflow/projection, not direct RACK access or cross-RACK atomic transactions. Independent signed measurements, nonces/sequences/generations, immutable price/SLA, attribution and interval reconciliation are required. Provider host telemetry alone is insufficient. Unknown outcomes enter reconciliation; never invent delivered time, blame, charge or successful payment. Capacity admission independently serialized/fenced. Ledger uses balanced same-currency integer entries with qualified atomic visibility within native single-table limits; manifest, projection, processor state and external side effects reconciled explicitly. Separate reviewer/settlement authority, no mutable posted entries or provider self-approved payout. No native profile changes, no secret downgrade; all new scopes remain gated.

### Marketplace integrity acceptance (all OPEN)

| Gate | Evidence required |
|---|---|
| FIN-01 | Provider Ship and customer ownership/entitlement separation; explicit operator role scope; cross-Ship and provider self-certification denied |
| FIN-02 | Independent verification, spoofed capacity/identity/uptime, bounded safe tests, evidence provenance and replay rejection |
| FIN-03 | Concurrent capacity reservation, exclusive overlap and divisible capacity limits, unknown outcome recovery |
| FIN-04 | Reservation/delivery/consumption clocks, immutable rate/SLA, deduplicated nonoverlap intervals, unknown/maintenance/customer/provider attribution and credits |
| FIN-05 | Balanced integer ledger, idempotent posting, native single-table ceiling, crash/restore reconciliation, immutable entries and scoped projections |
| FIN-06 | Fraud review, evidence-limited access, appeal, no AI-only sanction, safe reputation publication |
| FIN-07 | Processor sandbox, separate settlement approval, payout/credit/hold reconciliation, replay/duplicate denial, no live money before qualification |
| FIN-08 | Actual native scoped placement and Ubuntu 24/26 qualification under load, audit and wake limits; no plaintext secret in ordinary evidence |

These supplement MAP/INV/MKT/MCP gates. No implementation credit or live payment authorization.
