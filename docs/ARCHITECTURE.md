# Arcum Terminal V3 — Ship and Bridge architecture (MAP-005)

**Canonical product direction.** One native Rust application, one common libssdb integration, SSDB-GRID as the native database. Multiple Ships, independent memberships and storage boundaries. The diagrams below supersede the earlier single-tenant-account design. They are target architecture, not deployment evidence. Historical runtime/API details are in [the developer reference](DEVELOPER-REFERENCE.md) and [MAP-002 laboratory evidence](../checkpoints/evidence/MAP-002/).

## Product structure

```mermaid
flowchart TD
    U["User account - one login"] --> B["Bridge - dashboard"]
    B --> S1["Ship 1 - Master"]
    B --> S2["Ship 2 - Master"]
    B --> S3["Ship 3 - Pilot"]
    S1 --> I1["Universal Inventory"]
    S2 --> I2["Universal Inventory"]
    S3 --> I3["Authorized Inventory"]
    I1 --> G1["Groups / labels / visual layout"]
    I2 --> G2["Groups / labels / visual layout"]
    I3 --> G3["Assigned resources"]
    B --> M["Marketplace - select receiving Ship"]
    M --> Q["Authorized acquisition"]
    Q --> I1
    Q --> I2
    Q --> I3
```

Ship is the organizational ownership and security scope. Master is the primary owner of a particular Ship. Pilot is a delegated member of a particular Ship. A User can be Master of multiple Ships and Pilot in others simultaneously; roles are not global user properties. Bridge is the user-facing dashboard, with a Ship selector and a role shown on each accessible Ship. Platform Administration is a separate operator boundary, not a Ship membership.

## Canonical relationships (logical target, not existing native references)

```mermaid
erDiagram
    USER ||--o{ SHIP_MEMBERSHIP : has
    SHIP ||--|{ SHIP_MEMBERSHIP : admits
    SHIP ||--o{ INVENTORY_RESOURCE : controls
    SHIP ||--o{ RESOURCE_GROUP : defines
    SHIP ||--o{ RESOURCE_LABEL : defines
    RESOURCE_TYPE ||--o{ INVENTORY_RESOURCE : classifies
    RESOURCE_GROUP ||--o{ GROUP_ASSIGNMENT : contains
    INVENTORY_RESOURCE ||--o{ GROUP_ASSIGNMENT : joins
    RESOURCE_LABEL ||--o{ LABEL_ASSIGNMENT : classifies
    INVENTORY_RESOURCE ||--o{ LABEL_ASSIGNMENT : tagged
    INVENTORY_RESOURCE ||--o{ RESOURCE_RELATION : source
    INVENTORY_RESOURCE ||--o{ RESOURCE_RELATION : target
    USER ||--o{ INVENTORY_LAYOUT : arranges
    SHIP ||--o{ INVENTORY_LAYOUT : scopes
    SHIP_MEMBERSHIP ||--o{ CAPABILITY_GRANT : receives
    SHIP ||--o{ CAPABILITY_GRANT : governs
    INVENTORY_RESOURCE ||--o{ ENROLLMENT_GENERATION : registers
    CAPABILITY_GRANT ||--o{ ACTIVATION_LEASE : authorizes
    ENROLLMENT_GENERATION ||--o{ ACTIVATION_LEASE : binds
    PROVIDER ||--o{ OFFER : publishes
    RESOURCE_TYPE ||--o{ OFFER : describes
    SHIP ||--o{ ACQUISITION_ORDER : requests
    OFFER ||--o{ ACQUISITION_ORDER : quotes
    ACQUISITION_ORDER ||--o{ ALLOCATION : provisions
    ALLOCATION o|--o| INVENTORY_RESOURCE : assigned_to
    ALLOCATION ||--o{ USAGE_EVENT : meters
    SHIP ||--o{ INVOICE : billed
    INVOICE ||--|{ INVOICE_LINE : contains
    ALLOCATION ||--o{ INVOICE_LINE : reconciles
    SHIP ||--o{ AUDIT_EVENT : records
```

Exactly one active primary Master per Ship is the proposed invariant; ownership transfer must be explicit and fenced. Membership has its own stable ID, user ID, ship ID, role, state and revision. Pilots have explicitly delegated capabilities and may be scoped to selected groups or resources. Groups and labels are Ship-owned custom organizational metadata; group/label names alone grant nothing. Proposed grouping permits multiple group assignments and multiple labels per Inventory resource. Membership and assignment edges must be unique, versioned and confined to the same Ship. An Inventory resource has one authoritative managing Ship; sharing is explicit and does not duplicate management authority. A rented resource is a provider allocation, not ownership of provider hardware.


## Universal Inventory

Inventory is the collection of resources available to a Ship. Server is one type, not the root data model. Ship-owned groups, labels and draggable layout apply to all resource types. Stable resource identity survives changes to name, IP, layout or grouping.

```mermaid
flowchart TD
    S["Ship"] --> I["Universal Inventory"]
    I --> C["Compute: servers / computers / VMs / edge"]
    I --> D["Data: databases / storage"]
    I --> N["Network: gateways / firewalls / VPN"]
    I --> W["Workloads: containers / applications / APIs"]
    I --> A["Agents / workers / MCP"]
    I --> X["Cloud and other registered types"]
    C --> H["Example: enrolled server"]
    H -->|hosts| D1["Database"]
    H -->|hosts| W1["Container / web app"]
    H -->|attached storage| V["Volume"]
    H -->|runs| A1["Agent"]
    I --> G["Groups / custom labels / draggable layout"]
```

Resource types are versioned adapter contracts, not a closed server-only enum. Each adapter declares supported connection methods, operations, observation schema and management UI. Unknown or unqualified types cannot execute management actions. Examples include VPS, physical servers, desktops, laptops, VMs, containers, NAS/object storage, databases, routers/switches/firewalls, cloud services, websites/APIs, IoT, workers and MCP servers. External databases are managed resources, never additional Terminal persistence engines.

| Target record | Logical fields (not native schema yet) |
|---|---|
| InventoryResource | resource_id, ship_id, type_id/version, name, subtype, origin, lifecycle, observation_state, connection_ref, capability_ref, revision |
| ResourceType | type_id, schema_version, adapter_ref, operation and connection descriptors |
| ResourceRelation | relation_id, ship_id, source_id, target_id, kind, revision |
| ResourceGroup / ResourceLabel | stable ID, ship_id, name, revision |
| GroupAssignment / LabelAssignment | ship_id, resource_id, group or label ID, revision |
| InventoryLayout | ship_id, user_id or explicit shared scope, resource/group ID, order/position, revision |

Typed edges include hosts, runs, attached_to and depends_on. A database or application can be discovered on an enrolled host or independently registered through a qualified adapter. Edges do not duplicate resources or imply permission. Validate ownership, edge kind, direction, uniqueness and containment cycles. Cross-Ship references require explicit qualified sharing. Layout never stores credentials.

## Marketplace — resource acquisition

Bring existing infrastructure or acquire resources directly into a Ship from verified first-party or third-party providers. Hourly and monthly rental are core requirements; purchase and other usage-based offerings are gated extensions.

```mermaid
flowchart LR
    P["Verified provider"] --> O["Published offer"]
    B["Bridge: selected Ship"] --> M["Marketplace"]
    O --> M
    M --> Q["Quote: price / currency / term"]
    Q --> A{"Authorized Master or Pilot approves"}
    A -->|denied| X["No purchase"]
    A -->|approved| J["Durable order / budget reservation"]
    J --> F["Provider adapter provisions"]
    F --> V["Verify allocation and connection"]
    V --> I["Attach to Ship Inventory"]
    I --> U["Meter / reconcile / invoice"]
    U --> R["Renew or end rental"]
    R --> S["Fence access and reclaim safely"]
```

Offer is public-safe commercial metadata, never a private Inventory item. AcquisitionOrder records Ship, actor, immutable price/term quote, currency, quantity, expiry, budget reservation, idempotency key and state. Allocation is a provider-confirmed entitlement with external resource ID, start/end, renewal terms and lifecycle; it attaches to at most one authoritative Inventory resource. UsageEvent is deduplicated metering evidence with interval, unit, amount and source identity. InvoiceLine links reconciled usage or fixed-term charges, price version and currency to a Ship invoice.

Provider adapters handle quote, reserve/provision, observe, renew, release and reconcile using narrowly scoped credentials. Separate spending, management and billing visibility permissions. Require explicit price/term/renewal consent and budget checks. Durable intent and provider idempotency prevent duplicate orders, allocations and charges; unknown outcomes enter reconciliation, not blind retry. At expiry/cancellation fence management, revoke applicable credentials and release only the verified rental allocation. Never delete brought-in user infrastructure as rental cleanup. Provider onboarding, live payment, refund, metering and reclamation remain gated until qualified.

## Runtime and storage target

```mermaid
flowchart TD
    B["Bridge"] --> A["Authenticate User and select Ship"]
    MCP["MCP / modules / automation"] --> A
    AD["Platform Administration"] --> P["Separate platform authority"]
    GW["Remote connector gateway"] --> F["Verify resource identity and generation"]
    MP["Marketplace order service"] --> A
    MP --> PA["Scoped provider adapters - gated"]
    PA --> PR["Provider control APIs"]
    A --> M["Native Rust Semi-Switch Mapper"]
    P --> M
    F --> M
    M --> L["libssdb - common client library"]
    L --> D["SSDB-GRID DESK - authenticated intake"]
    subgraph ENGINE["SSDB-GRID native engine - conceptual lifecycle"]
      D --> CC["COMMAND CENTER - plan and budget"]
      CC --> SUP["DROID SUPERVISOR - deterministic checks"]
      SUP --> G["GUARDIAN - scoped permit"]
      CORE["Optional DROID CORE / R2D2 adapter - default OFF"] -. bounded advice only .-> SUP
      G -->|denied| NO["DENY"]
      G -->|authorized public projection| C["Public catalog - gated publication"]
      G -->|protected permit| DS["DROID / SWITCH - bounded operation"]
      DS --> I["Private account and membership authority"]
      DS --> SA["Ship A: independent scoped RACKs"]
      DS --> SB["Ship B: independent scoped RACKs"]
      G -->|separate critical custody and quorum - gated| V["Critical VAULT - SEALED by default"]
      V --> VD["Isolated DROID / SWITCH - gated activation"]
      VD --> VC["Immediate verified reseal"]
      DS --> RC["Required release checks / closure"]
      G -.-> REC["RECORDER - required evidence"]
      RC -.-> REC
      VC -.-> REC
    end
    SA --> A1["Inventory / authority / work / observation / audit"]
    SB --> B1["Inventory / authority / work / observation / audit"]
```

The single library may hold separate authorized sessions; there is no SDK per Ship. Native SSDB placement topology remains GRID → REGION → STATION → SECTOR → RACK → optional UNIT → RECORD. RACK counts depend on qualified purpose and protection boundaries, not the number of entity tables. The account/membership authority route and per-Ship worker custody require qualification. Platform operators have no blanket Ship-content access. No direct database credentials on managed servers, in browsers or in MCP responses.

## Native Semi-Switch activation — DROID, SWITCH and VAULT

A running SSDB-GRID service does not imply an active protected RACK. The DESK remains available for authenticated intake. On-demand protected data is conceptually SEALED until the engine admits a bounded request. CRITICAL = native VAULT: sealed by default, activated only by separate qualified authority/custody and isolated DROID, immediately resealed after use. No automatic unseal on restart. OFF here means logically sealed and inaccessible for ordinary operations, not powering down a VPS, disk or entire database engine.

Terminal's Mapper selects the qualified Ship/purpose and submits typed requests through the common libssdb client. It never owns RACK keys, launches or places engine DROIDS, sets the native SWITCH state, or bypasses GUARDIAN. The engine controls the actual lifecycle and RECORDER evidence. Public-only projections must not wake private origin RACKs. DROID is the engine's admitted-operation worker, distinct from Terminal resource adapters, remote connectors, or R2D2 Nano Droids. Native CODE_ONLY execution is the default and must remain fully functional without AI. Optional DROID SUPERVISOR intelligence / DROID CORE is disabled by default, explicitly enabled on demand; R2D2 Nano Droids may in the future supply bounded supervisory advice, scheduling, anomaly detection and typed management intents via qualified adapters. They cannot issue native permits, obtain RACK keys, override deterministic denial or directly control SWITCH. R2D2 integration is not implemented. The executor role remains native and replaceable only through separately qualified engine contracts; the optional intelligence layer is not a dependency. See [native request pipeline](https://github.com/TEST11R/ssdb-grid/blob/c2715349e4b3fdcfb517e6e86fd7510bdac91742/docs/architecture/04-QUERY-PIPELINE.md), [DROID lifecycle](https://github.com/TEST11R/ssdb-grid/blob/c2715349e4b3fdcfb517e6e86fd7510bdac91742/docs/architecture/07-DROID-LIFECYCLE.md), and [VAULT protection](https://github.com/TEST11R/ssdb-grid/blob/c2715349e4b3fdcfb517e6e86fd7510bdac91742/docs/architecture/05-VAULT-PROTECTION.md).

The diagram above is the target integration model, not a claim that all native transitions or the CRITICAL activation path are exposed to Terminal. At the pinned ordinary client, VAULT is refused before connecting. Keep CRITICAL operations gated until the native custody, admission, execution and closure contract has been qualified; never substitute a private ordinary RACK or a Terminal-side software flag.

## Implementation boundary

The current main runtime still uses the 14-table legacy schema and existing single-tenant session/API names. MAP-002 added only an isolated registration projection using separate private RACKs; no full migration or cutover. Do not rename physical tables, reinterpret a legacy role, silently merge account identities, delete data, or weaken authorization as a vocabulary change. The next migration must preserve stable Ship/server IDs and old record ownership, reconcile counts and digests, and require proven account linking. [Mapper contract and acceptance ledger](SEMI-SWITCH-MAPPER.md) defines the required work. Engine pin: `c2715349e4b3fdcfb517e6e86fd7510bdac91742`.

MAP-005 is design only. Universal Inventory adapters, drag-and-drop UI, Marketplace orders, provider integrations and billing are not yet implemented or commercially enabled.

MAP-006 begins the target domain layer with additive Ship membership and typed Inventory validators; no runtime route, persistence, migration or provider operation is activated.


## MAP-007 — Safety and security mapping

Ship is the primary application isolation boundary. Each account authenticates independently; each selected Ship must supply a complete current membership snapshot from qualified storage. Master ownership is not an execution lease, and Pilot membership alone grants no action. Explicit resource/Ship grants are independently scoped, expiring and revocable. A group or label never grants authority merely through its name or visual placement. Group assignments require separate target-group authorization and revision fencing.

```mermaid
flowchart TD
    B["Authenticated Bridge / MCP / module"] --> S["Selected Ship and current membership"]
    S --> P["Explicit action and resource grant"]
    P --> Q{"Action category"}
    Q -->|layout| L["Personal layout only"]
    Q -->|group assignment| G["Separate group authorization and revision"]
    Q -->|observe or manage| R["Resource lifecycle and adapter ceiling"]
    R --> E["Exact operation lease and current generation - gated"]
    Q -->|spend / renew / release| M["Marketplace quote and budget workflow - gated"]
    Q -->|transfer| T["Explicit ownership transfer - gated"]
    L --> A["Scoped intent and outcome audit"]
    G --> A
    E --> A
    M --> A
    T --> A
```

Only preflight domain checks and offline route-registry validation were added in MAP-007. The exact execution lease, durable authority snapshot, group mutation, custody isolation, Marketplace budget/order/payment and ownership transfer workflows are not yet implemented by these validators.


**Field-level anchor:** [Inventory Type registry](reference/INVENTORY-MAPPING.md#inventory-type-map), [Server type](reference/INVENTORY-MAPPING.md#typ-01), [target native logical tables](reference/INVENTORY-MAPPING.md#target-table-map). This subordinate reference provides stable mapping IDs, not deployed schemas.



## MAP-010 — Always-reachable management, sealed crucial data

MCP is a first-class management channel alongside Bridge, with independently registered client identities and revocable per-Ship delegations. All channels use one common capability and exact execution-lease authority. Profiles Observer, Operator, Administrator, Commercial and Custom are templates of scoped grants, not global roles. No default MCP client access. READY is the default qualified Ship operating policy; LOCKED and MAINTENANCE restrict new work. ACTIVE describes an operation, not an extra permission mode.

```mermaid
flowchart TD
    B["Bridge - authenticated User"] --> A["Common Ship authority"]
    M["MCP gateway - independent client identity"] --> D["Current per-Ship delegation"]
    D --> A
    N["Modules / automation"] --> A
    R["READY / LOCKED / MAINTENANCE policy"] --> A
    A --> Q{"Current grant, exact tool, resource and policy?"}
    Q -->|denied| X["DENY"]
    Q -->|authorized| L["Bounded signed operation lease - gated"]
    L --> C["Outbound connector - preferred"]
    L --> S["Qualified SSH / API adapter - gated"]
    C --> I["Authorized Inventory resource"]
    S --> I
    A --> SM["Semi-Switch Mapper"]
    SM --> SDK["Common libssdb"]
    SDK --> E["Native SSDB DESK / GUARDIAN / SWITCH"]
    E --> PR["Protected RACK - on demand"]
    E --> V["CRITICAL VAULT - SEALED; separate path gated"]
    L -.-> AUD["Scoped audit"]
```

Management ingress and device connections may be continuously reachable. A qualified runtime signer may issue short exact leases using its own scoped custody; it cannot unlock VAULT or mint new grants. Native protection is independent of Ship mode. No AI or R2D2 dependency. See [MCP, READY and rental credential mapping](reference/INVENTORY-MAPPING.md#mcp-ready-map).

```mermaid
flowchart TD
    O["Authorized rental order"] --> P["Verified provider allocation - gated"]
    P --> Q{"Qualified connection method?"}
    Q -->|connector preferred| T["One-time allocation-bound ticket"]
    T --> C["Device proof and outbound authenticated connection"]
    Q -->|SSH / API alternative| H["Verified host / allocation-specific identity"]
    H --> K{"Qualified credential custody available?"}
    K -->|no| W["Pending or denied - no downgrade"]
    K -->|yes| S["Scoped short-lived authentication"]
    C --> V["Verify generation and receiving Ship"]
    S --> V
    V --> I["Inventory: same Server type / actual subtype"]
    I --> R["READY management if authorized"]
    I --> F["Expiry / revoke / reconcile / verified release"]
```

No new runtime integration in MAP-010. Full MCP, rental provisioning, SSH, signing custody and critical paths require separate qualification.



## MAP-011 — Provider Ships and independent Marketplace integrity

A Ship can be a renter, a provider, or both. One underlying resource owner identity; an allocation grants scoped time-limited management to another Ship without ownership transfer. Provider Ship offers capacity under explicit authority. Platform verification and reservation authority independently qualify the offer. See [ownership and verified billing mappings](reference/INVENTORY-MAPPING.md#marketplace-integrity-map).

```mermaid
flowchart TD
    PS["Provider Ship - owned resource"] --> O["Offer intent / capacity"]
    O --> V["Independent verification"]
    V --> Q{"Qualified offer and capacity?"}
    Q -->|denied| X["Reject / review"]
    Q -->|qualified| M["Public safe Marketplace offer"]
    CS["Renting Ship"] --> M
    M --> R["Authorized quote / reservation"]
    R --> A["Verified allocation - gated"]
    A --> I["Customer Inventory - rental entitlement"]
    A --> E["Independent metering / service evidence"]
    E --> F["Anti-cheat and dispute review"]
    E --> L["Contract reconciliation and accounting"]
    F --> L
    L --> B["Customer invoice / credit projection"]
    L --> S["Settlement - gated"]
    S --> PE["Provider Ship earnings projection"]
```

Platform Administration contains Ship Manager (successor to Tenant Manager), Provider Manager, Verification, Anti-Cheat, Metering, Billing, Settlement, Disputes and Audit. It is a separate platform operator authority, not automatic access to Ship resources or VAULT. Provider/customer cannot edit independent evidence or authoritative ledger. Three clocks: reservation, verified delivered service, actual consumption. Idle reserved capacity is billable per contract, provider failures handled by immutable SLA/credit terms, unknown evidence reconciled. No AI dependency or AI-only financial sanctions. All scopes persist via native SSDB-GRID, one common libssdb. No runtime payment, verification or provider implementation added by MAP-011.

## Mini Horizon infrastructure boundary

Terminal owns Bridge, Administration, Ships and memberships, Universal Inventory modules, Marketplace, providers, economy and Ship-specific policy. Mini Horizon supplies infrastructure progressively through versioned Rust adapters. Arcum Auth verifies credentials, ANP authenticates transport, AMF guards exact destination operations, ZERO supplies qualified native OS interfaces, and SSDB remains durable persistence.

The first integration batch retains the V4 File Manager provider through an explicit compatibility path. Consult the separate [Mini Horizon integration register](MINI-HORIZON-INTEGRATION.md) for reviewed revisions and qualification. The inherited Terminal acceptance gates continue to apply.
