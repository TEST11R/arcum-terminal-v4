# Bridge — user workspace (target)

Bridge is the dashboard for one authenticated User, not a separate Ship account.

```mermaid
flowchart TD
    U["Sign in once"] --> B["Bridge"]
    B --> L["My Ships: role shown per Ship"]
    L --> S["Selected Ship"]
    S --> I["Universal Inventory"]
    S --> M["Marketplace / Add resource"]
    M --> Q["Quote and authorized order"]
    Q --> R["Verified provisioned resource"]
    R --> I
    S --> P["Pilots / seats / grants"]
    S --> A["Activity / audit"]
    S --> F["Billing - authorized only"]
    I --> G["Draggable layout / groups / labels"]
    G --> V["Selected resource"]
    V --> O["Type-specific monitoring and management"]
    V --> T["Enrollment / identity / revocation"]
```

Show only authorized Ships and resources. Example: Ship 1 (Master), Ship 2 (Master), Ship 3 (Pilot). A Pilot may be delegated an entire Ship, selected groups or individual resources. Labels are filters and metadata, not grants. Group assignments are checked against the selected Ship; grant changes and group membership revisions invalidate stale authority. Master manages membership/seat grants and ownership transfer; Pilot cannot transfer ownership or delete the Ship. Other actions require current explicit authority. Inventory distinguishes registration from actual signed freshness; do not show online merely because registered. Hide or disable unavailable features with truthful status. Read-only/full-sudo enrollment selection is Ship-scoped and limited by operator grant. No raw credentials in browser state beyond required short-lived session use.

The current Operations page and runtime remain unchanged. Multi-Ship selector, grouping, membership management and full remote operations are not implemented by this documentation revision. Validate desktop and narrow layouts, authorization, session switching, revocation, cross-Ship negative cases and actual connector operations before public cutover. Platform Administration remains separate.


## Universal Inventory workspace

Tree, list and visual board represent the same resource identities. Drag cards to reorder or explicitly assign groups; provide keyboard/menu alternatives. Layout is user-specific by default; shared layout requires a grant. Persist position/order with revision checks. Physical relocation, Ship transfer, group-grant changes, allocation changes and spending require separate authorized actions. Render typed relationships without duplicating authoritative records. Show actual capabilities and freshness; disable unavailable management controls.

```mermaid
flowchart TD
    I["Inventory board"] --> A["Drag or keyboard move"]
    A --> Q{"Intent"}
    Q -->|reorder| L["Save layout revision"]
    Q -->|group assignment| G["Check group and resource grants"]
    Q -->|physical / ownership change| X["Separate authorized workflow"]
    G --> C["Validate Ship and effect on authority"]
    C --> P["Persist assignment revision"]
    L --> V["Refresh verified board"]
    P --> V
    X --> V
```

## Marketplace workspace

Add resource: bring existing (connector, API, discovery) or rent from Marketplace. Filter by type, provider, region, specs, term and price. Show selected Ship, currency, total or estimated charge, term, renewal, usage limits and fees before confirmation. Hourly and monthly are explicit options. Pilot browsing does not imply spend authority. Pending orders show actual lifecycle; only verified allocations become manageable Inventory. Authorized members see expiry, usage and billing.

```mermaid
flowchart LR
    B["Add resource"] --> E["Bring existing resource"]
    B --> M["Marketplace"]
    E --> V["Verify enrollment or adapter"]
    M --> Q["Hourly / monthly quote"]
    Q --> A["Confirm price, term and Ship"]
    A --> P["Provisioning status"]
    P --> V
    V --> I["Ship Inventory"]
    I --> U["Usage / renewal / end rental"]
```

Design only; not live prices, drag-and-drop implementation, provider provisioning or a payment service.

## Native protection state in Bridge

Show verified native protection state only when the qualified engine interface provides it; otherwise display unknown or unavailable. The resource's online/offline state, its rental entitlement and native RACK activation are independent. Crucial data is SEALED by default in the target architecture, not a permanently mounted store. No "unlock VAULT" toggle, manual SWITCH control, or DROID placement through the Bridge. Native CRITICAL operations stay gated at this pin; permission to manage a resource is not permission to expose credentials. Never present the conceptual lifecycle as live telemetry.

Default Bridge operation requires no AI. Future optional R2D2 management/advice may be separately enabled only through qualified scoped adapters. No AI control of native SWITCH, custody or permits.


Bridge and Marketplace share the [Inventory Type registry](reference/INVENTORY-MAPPING.md#inventory-type-map); render type-specific fields and capabilities only after adapter qualification.



## MCP access and Ship operating policy

Bridge exposes a Ship-scoped MCP access panel: registered clients, grant templates, delegated capabilities, resource/group restrictions, expiry, last verified use and revocation. No raw long-lived key displayed. Explicit Ship selection for each delegation; default no client access. Show READY (normal admission), LOCKED (management suspended), MAINTENANCE (restricted) and separate active operation indicators. Do not display ACTIVE as a selectable authority mode. Connector online status remains distinct from permission to operate or native VAULT state. Add resource shows verified provider allocation, connector preferred, SSH/API alternative gated, pending/failed verification and expiry. No ordinary credential entry/storage fallback for unsupported custody.

```mermaid
flowchart LR
    B["Bridge selected Ship"] --> P["Operating policy"]
    P --> R["READY - default"]
    P --> L["LOCKED"]
    P --> M["MAINTENANCE"]
    B --> C["MCP clients and delegations"]
    C --> G["Choose explicit common grants"]
    G --> E["Expiry / review / revoke"]
    B --> I["Inventory connection binding"]
    I --> V["Verified connector / qualified SSH or API"]
    B --> A["Active operations and signed outcomes"]
```

All views are target requirements, not deployed controls.



## MAP-011 — Platform Administration workspace

The former Tenant Manager is now Ship Manager. Keep this separate from Bridge. Platform operators receive explicit scoped grants for individual modules, not blanket Ship content or host access. Provider and renter remain Ships under the same account model.

```mermaid
flowchart TD
    A["Platform Administration"] --> S["Ship Manager"]
    A --> P["Provider Manager"]
    A --> V["Verification"]
    A --> F["Anti-Cheat"]
    A --> M["Metering"]
    A --> B["Billing"]
    A --> T["Settlement"]
    A --> D["Disputes"]
    A --> U["Audit"]
    V --> E["Redacted evidence"]
    F --> E
    D --> E
    M --> L["Verified delivery and consumption"]
    L --> B
    B --> T
    T --> Q["Processor reconciliation - gated"]
```

Ship Manager shows authorized Ship identity, status, membership/plan metadata and scoped administrative actions. Provider Manager reviews provider qualification, offer intents, capacity and allocation conflicts. Verification shows test results/provenance and expiry; Anti-Cheat shows signals, evidence, review state and appeal, not automatic guilt. Metering distinguishes reservation, delivery, consumption and unknown intervals. Billing shows immutable quote/rate/SLA, itemized charges and corrections; Settlement shows reconciled balances, fees, eligible holds and processor status. Disputes and Audit show only case/scoped evidence. No raw credentials, unrestricted customer payload inspection or arbitrary host access. Separate approver and accounting writer, no self-approved payout.

Bridge keeps customer and provider views: rent/buy-inventory, own service history and charges, own provider offer/capacity/earnings, dispute and appeal. Public Marketplace shows qualified safe specs and reliability summaries with sample count and observation period. These are target screens, not deployed interfaces.
