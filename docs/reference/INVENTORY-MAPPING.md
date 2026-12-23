# Arcum Terminal — anchored mapping reference (MAP-011)

**Canonical subordinate reference.** Detailed mapping for [Architecture](../ARCHITECTURE.md), [Semi-Switch Mapper](../SEMI-SWITCH-MAPPER.md) and [Bridge](../OPERATIONS-WORKSPACE.md). Machine companion: [inventory-mapping.json](inventory-mapping.json). Engine pin: c2715349e4b3fdcfb517e6e86fd7510bdac91742.

All target rows are proposed logical designs, not deployed DDL or qualified native schemas. The current compatibility schema has 14 application tables; MAP-006/007 validators and a registration-only native mapper exist. No new table is provisioned by MAP-009 through MAP-011.

- [Mapping contract](#mapping-contract)
- [Native RACK placement and protection](#scope-map)
- [Inventory Type registry](#inventory-type-map)
- [Target logical table and field map](#target-table-map)
- [Relationship map](#relationship-map)
- [Action and authority map](#authority-map)
- [Existing native tables and migration map](#legacy-table-map)
- [Native activation and rental lifecycle](#lifecycle-map)
- [MCP, READY and rental credential mapping](#mcp-ready-map)
- [Administration, ownership and verified billing](#marketplace-integrity-map)
- [Builder checklist](#builder-checklist)

<a id="mapping-contract"></a>
## Mapping contract

Server is one Inventory Type (server), not an alternate top-level entity. Subtype and acquisition origin are independent: a rented VPS and a bring-your-own VPS both use server/vps and the same detail mapping and adapter, but different allocation relationships. Stable resource IDs survive name, IP, layout or grouping changes. Bridge, MCP and Marketplace use the same type registry.

Fields below are logical, not frozen native column order or SQL DDL. Use typed native scalar columns, stable opaque IDs, bounded text/bytes, integer revisions/time/amounts, explicit enums and qualified nullable fields. References are typed application locators, not native foreign keys or cross-RACK joins. For fields with ref, or, or typed_value, define concrete versioned encoding before provisioning. No JSON catch-all, arbitrary schema, raw secret in ordinary rows, implicit cross-table atomicity or assumption that every logical field fits one native row. Money: integer minor units with explicit currency. Usage: scaled integer quantity and unit. Native commit limit is 16 changes in one table; qualify request, record, column and output budgets. RACK count is decided by qualified purpose boundaries, not table count.

<a id="scope-map"></a>
## Native RACK placement and protection

| Scope anchor | Logical purpose | Visibility | Protection target | Native profile | Data/rule | Qualification |
| --- | --- | --- | --- | --- | --- | --- |
| <a id="scp-01"></a>SCP-01 | Account and platform authority | PRIVATE | PROTECTED | Private | Account identities, Ship discovery; separate platform and account custody | GATED |
| <a id="scp-02"></a>SCP-02 | Ship authority | PRIVATE | PROTECTED | Private | Membership, Inventory, relationships, grants, enrollment | REGISTRATION ONLY tested slice; new tables gated |
| <a id="scp-03"></a>SCP-03 | Ship work | PRIVATE | PROTECTED | Private | Layouts, jobs, scripts, deployments, modules, artifacts | GATED |
| <a id="scp-04"></a>SCP-04 | Ship observation | PRIVATE | STANDARD | Unsupported | Bounded non-sensitive telemetry; no fallback | GATED |
| <a id="scp-05"></a>SCP-05 | Public catalog | PUBLIC | STANDARD | Public | Whitelisted type and offer projections; no private origin wake | GATED |
| <a id="scp-06"></a>SCP-06 | Ship commercial | PRIVATE | PROTECTED | Private | Orders, allocations, usage, billing, spending | GATED |
| <a id="scp-07"></a>SCP-07 | Shared resources | SHARED | PROTECTED | Unsupported | Explicit recipient-specific shares with expiry and revocation | GATED |
| <a id="scp-08"></a>SCP-08 | Audit | PRIVATE | PROTECTED | Private | Scoped intent/outcome and native evidence; separate readers | GATED |
| <a id="scp-09"></a>SCP-09 | Ship critical | PRIVATE | CRITICAL | Vault | Credentials and recovery secrets; SEALED by default | GATED; ordinary session refused |
| <a id="scp-10"></a>SCP-10 | Platform commercial | PRIVATE | PROTECTED | Private | Provider verification and offer authority, no raw credentials | GATED |
| <a id="scp-11"></a>SCP-11 | Platform critical | PRIVATE | CRITICAL | Vault | Platform-operated payment/provider integration secrets; not provider-owned Ship secrets; SEALED by default | GATED; ordinary session refused |
| <a id="scp-12"></a>SCP-12 | Provider Ship capacity | PRIVATE | PROTECTED | Private | Provider Ship-owned offer intent and capacity claims; authoritative reservation writer independent; no provider self-release of accepted reservations | GATED |
| <a id="scp-13"></a>SCP-13 | Independent verification | PRIVATE | PROTECTED | Private | Platform-owned evidence, challenges, policy thresholds, reputation and meter authority | GATED |
| <a id="scp-14"></a>SCP-14 | Ship service evidence | PRIVATE | PROTECTED | Private | Ship-scoped verified delivery projection; platform-authoritative source, no customer/provider edits | GATED |
| <a id="scp-15"></a>SCP-15 | Anti-cheat and disputes | PRIVATE | PROTECTED | Private | Platform case custody, narrow redacted evidence access, review and appeal | GATED |
| <a id="scp-16"></a>SCP-16 | Accounting and settlement | PRIVATE | PROTECTED | Private | Platform authoritative accounting, settlement and processor reconciliation; separated writer roles | GATED |
| <a id="scp-17"></a>SCP-17 | Provider Ship earnings | PRIVATE | PROTECTED | Private | Provider Ship-scoped financial projection from ledger; not authoritative mutable balance | GATED |

SCP-06, SCP-10 and SCP-11 refine existing commercial/platform purposes as proposed placements, not new engine profiles. Platform and Ship custody remain separate. PRIVATE/STANDARD and SHARED/PROTECTED have no independently supported profile at this pin. No fallback. CRITICAL ordinary session denied; qualified separate native path required. See [SSDB gaps](../SSDB-GAPS.md).


<a id="inventory-type-map"></a>
## Inventory Type registry

Type keys are proposed versioned adapter registry IDs, not a closed enum. Custom is an example extension category, not a wildcard. Register concrete type/version, typed schema and operation allowlist; unknown types cannot execute. Capability examples are descriptive, not published permission tokens or routes.

| Type anchor | Type key | Display | Example subtypes | Detail mapping | Connection | Specialized data | Management examples |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="typ-01"></a>TYP-01 | server | Server | vps, dedicated, vm, workstation, laptop, edge host | server_details | Connector / host API | OS, CPU, RAM, architecture, endpoint ref | Terminal, files, packages, services, containers |
| <a id="typ-02"></a>TYP-02 | container | Container | docker, podman, lxc | container_details | Host / orchestrator adapter | Runtime, image digest, external ID | Start, stop, restart, logs |
| <a id="typ-03"></a>TYP-03 | database | Database | ssdb-grid, postgresql, mysql, redis | database_details | Database / host adapter | Engine, version, endpoint ref, identity | Observe, backup, restore |
| <a id="typ-04"></a>TYP-04 | storage | Storage | block, filesystem, nas, object | storage_details | Host / storage adapter | Capacity, kind, provider ref | Observe, attach, detach, snapshot |
| <a id="typ-05"></a>TYP-05 | network | Network | router, switch, firewall, vpn, load balancer | network_details | Device / provider API | Kind, endpoint, network identity | Observe, authorized configuration |
| <a id="typ-06"></a>TYP-06 | application | Application | website, api, service | application_details | Deployment / application adapter | Runtime, version, deployment ref | Deploy, logs, configuration |
| <a id="typ-07"></a>TYP-07 | agent | Agent | worker, bot, mcp, optional r2d2 | agent_details | Agent / module adapter | Kind, runtime ref, limits | Observe, tasks, stop |
| <a id="typ-08"></a>TYP-08 | cloud | Cloud resource | managed service, provider resource | cloud_details | Provider API | Provider, region, service kind | Declared typed operations |
| <a id="typ-09"></a>TYP-09 | custom | Custom registered type | adapter-defined versioned key | Adapter-specific typed table | Qualified adapter | Declared versioned fields | Only qualified declared actions |

<a id="target-table-map"></a>
### Bridge feature modules

A Ship owns Inventory resources. Each resource has one registered type and version. Related or grouped resources keep their individual types and authorization. A type can offer multiple Bridge modules. The frontend selects modules by exact type and version.

| Inventory type | Internal module tag | Function |
| --- | --- | --- |
| Server v1 | `server.monitoring` | Monitoring |
| Server v1 | `server.file-manager` | File Manager |
| Server v1 | `server.xterm` | Console / xterm |
| Server v1 | `server.services` | Services |
| Server v1 | `server.connection` | Connection & access |
| Server v1 | `server.quick-code` | Reserved mapping for custom Quick Code. No runtime or UI entry yet. |

Module tags are developer metadata. Bridge uses a `data-inventory-module` attribute for the selected view and quick actions without displaying tags as labels. A tag carries no Ship, resource, grant, or credential authority. File Manager uses the existing server workspace eligibility. Console maps to `TerminalOpen`. Opening a session still requires an eligible grant and a qualified transport. New modules need their own validated operation contracts and capabilities.

## Target logical table and field map

All MAPT entries are TARGET / NOT PROVISIONED. Logical names are candidates for qualification, even when matching legacy names. Credential references resolve only through qualified custody. Proposed fields do not assert that all required constraints or native operations already exist.

| Mapping anchor | Logical table | Scope | Logical fields | Invariant |
| --- | --- | --- | --- | --- |
| <a id="mapt-001"></a>MAPT-001 | users | [SCP-01](#scp-01) | user_id, display_name, identity_ref, state, revision | Global identity; no global Ship role; no raw credential |
| <a id="mapt-002"></a>MAPT-002 | ships | [SCP-01](#scp-01) | ship_id, display_name, state, created_at, revision | Discovery only; authoritative membership is Ship-scoped |
| <a id="mapt-003"></a>MAPT-003 | ship_memberships | [SCP-02](#scp-02) | membership_id, ship_id, user_id, role, state, revision | Exactly one active Master; unique active Ship/User |
| <a id="mapt-004"></a>MAPT-004 | sessions | [SCP-01](#scp-01) | session_id, user_id, token_verifier_ref, expires_at, state, revision | No raw bearer; revalidate selected Ship |
| <a id="mapt-005"></a>MAPT-005 | resource_types | [SCP-01](#scp-01) | type_id, type_version, adapter_ref, schema_ref, state, revision | Versioned registry; safe subset may be published |
| <a id="mapt-006"></a>MAPT-006 | inventory_resources | [SCP-02](#scp-02) | resource_id, ship_id, type_id, type_version, name, subtype, origin, lifecycle_state, observation_state, connection_ref, capability_ref, revision | Stable identity and one authoritative managing Ship |
| <a id="mapt-007"></a>MAPT-007 | server_details | [SCP-02](#scp-02) | resource_id, ship_id, os_name, os_version, architecture, cpu_count, ram_bytes, host_identity_ref, endpoint_ref, revision | Same resource ID; Server is a type |
| <a id="mapt-008"></a>MAPT-008 | container_details | [SCP-02](#scp-02) | resource_id, ship_id, runtime, external_id, image_digest, revision | Same resource ID; host relation separate |
| <a id="mapt-009"></a>MAPT-009 | database_details | [SCP-02](#scp-02) | resource_id, ship_id, engine, engine_version, endpoint_ref, database_identity_ref, revision | Managed database, never additional Terminal persistence |
| <a id="mapt-010"></a>MAPT-010 | storage_details | [SCP-02](#scp-02) | resource_id, ship_id, storage_kind, capacity_bytes, provider_ref, external_id, revision | Typed attachments; no automatic deletion |
| <a id="mapt-011"></a>MAPT-011 | network_details | [SCP-02](#scp-02) | resource_id, ship_id, device_kind, endpoint_ref, network_identity_ref, configuration_revision, revision | No raw credentials or implicit configuration authority |
| <a id="mapt-012"></a>MAPT-012 | application_details | [SCP-02](#scp-02) | resource_id, ship_id, runtime, deployment_ref, endpoint_ref, version, revision | Typed deployment reference; no inherited host authority |
| <a id="mapt-013"></a>MAPT-013 | agent_details | [SCP-02](#scp-02) | resource_id, ship_id, agent_kind, version, runtime_ref, limit_ref, revision | No automatic AI authority; CODE_ONLY default |
| <a id="mapt-014"></a>MAPT-014 | cloud_details | [SCP-02](#scp-02) | resource_id, ship_id, provider_ref, external_id, region, service_kind, revision | Verified provider identity; not proof of hardware ownership |
| <a id="mapt-015"></a>MAPT-015 | resource_relations | [SCP-02](#scp-02) | relation_id, ship_id, source_id, target_id, kind, revision | Typed same-Ship unique edge, containment acyclic |
| <a id="mapt-016"></a>MAPT-016 | resource_groups | [SCP-02](#scp-02) | group_id, ship_id, name, revision | Stable custom group, no grant by name |
| <a id="mapt-017"></a>MAPT-017 | resource_labels | [SCP-02](#scp-02) | label_id, ship_id, name, revision | Metadata only |
| <a id="mapt-018"></a>MAPT-018 | group_assignments | [SCP-02](#scp-02) | assignment_id, ship_id, resource_id, group_id, revision | Unique pair, separately authorized mutation |
| <a id="mapt-019"></a>MAPT-019 | label_assignments | [SCP-02](#scp-02) | assignment_id, ship_id, resource_id, label_id, revision | Unique pair, no inherited authority |
| <a id="mapt-020"></a>MAPT-020 | inventory_layout | [SCP-03](#scp-03) | layout_id, ship_id, owner_user_id_or_shared_scope, item_kind, item_id, order_or_position, revision | Personal default; shared layout grant; no relocation/spend |
| <a id="mapt-021"></a>MAPT-021 | capability_grants | [SCP-02](#scp-02) | grant_id, ship_id, subject_kind, membership_or_delegation_id, target_kind, target_id, action, constraints_ref, expires_at, state, revision, policy_revision | Exact common grant for member or service delegation; group membership rechecked; no separate MCP authority engine |
| <a id="mapt-022"></a>MAPT-022 | enrollment_tickets | [SCP-02](#scp-02) | ticket_id, ship_id, token_hash, expires_at, state, ceiling_ref, revision | One-time hashed ticket; no raw token |
| <a id="mapt-023"></a>MAPT-023 | enrollment_generations | [SCP-02](#scp-02) | generation_id, ship_id, resource_id, connector_public_key, generation, ceiling_ref, state, revision | One active generation; proof and fencing |
| <a id="mapt-024"></a>MAPT-024 | activation_leases | [SCP-02](#scp-02) | lease_id, ship_id, actor_kind, actor_id, resource_id, grant_ref, generation_ref, issuer_ref, operation_digest, nonce, expires_at, policy_revision, state | Exact signed lease; binds delegation when applicable; not native SSDB permit |
| <a id="mapt-025"></a>MAPT-025 | observations | [SCP-04](#scp-04) | observation_id, ship_id, resource_id, metric, typed_value, observed_at, generation_ref, sequence | Signed freshness; unsupported scope gated |
| <a id="mapt-026"></a>MAPT-026 | jobs | [SCP-03](#scp-03) | job_id, ship_id, resource_id, actor_id, kind, state, attempt, lease_ref, intent_ref, opened_at, seen_at, revision | Bounded execution; no unleased transition |
| <a id="mapt-027"></a>MAPT-027 | scripts | [SCP-03](#scp-03) | script_id, ship_id, name, revision, digest, body_ref | Immutable revision; no secret literal |
| <a id="mapt-028"></a>MAPT-028 | deployments | [SCP-03](#scp-03) | deployment_id, ship_id, resource_id, script_ref, script_revision, state, detail_ref, revision | Exact target; no blind retry |
| <a id="mapt-029"></a>MAPT-029 | modules | [SCP-03](#scp-03) | module_id, ship_id, class, name, version, enabled, revision | Platform modules separate; no model publishing |
| <a id="mapt-030"></a>MAPT-030 | artifacts | [SCP-03](#scp-03) | artifact_id, ship_id, name, digest, size_bytes, content_ref, revision | Qualified typed content reference |
| <a id="mapt-031"></a>MAPT-031 | providers | [SCP-10](#scp-10) | provider_id, provider_ship_id, name, verification_state, adapter_ref, credential_ref, revision | Optional verified Ship provider role; no separate owner account; credential ref separately qualified |
| <a id="mapt-032"></a>MAPT-032 | offers | [SCP-10](#scp-10) | offer_id, provider_id, provider_ship_id, offer_intent_ref, underlying_resource_ref, type_id, type_version, spec_ref, term, currency, price_version, state, revision | Platform-qualified authoritative offer; safe projection only; provider cannot self-certify |
| <a id="mapt-033"></a>MAPT-033 | public_offers | [SCP-05](#scp-05) | public_offer_id, public_provider_name, type_id, type_version, public_specs_ref, term, currency, price_minor, price_version, published_at | No private IDs, usage, secrets or private wake |
| <a id="mapt-034"></a>MAPT-034 | quotes | [SCP-06](#scp-06) | quote_id, ship_id, offer_ref, price_version, term, currency, amount_minor, quantity, expires_at, terms_digest | Immutable quote and explicit term/currency |
| <a id="mapt-035"></a>MAPT-035 | budget_reservations | [SCP-06](#scp-06) | reservation_id, ship_id, actor_id, quote_id, amount_minor, currency, expires_at, state, revision | Qualified atomic budget ledger; no implicit spend |
| <a id="mapt-036"></a>MAPT-036 | acquisition_orders | [SCP-06](#scp-06) | order_id, ship_id, actor_id, quote_id, reservation_id, idempotency_key, state, provider_request_ref, revision | Durable intent; reconcile unknown outcomes |
| <a id="mapt-037"></a>MAPT-037 | allocations | [SCP-06](#scp-06) | allocation_id, ship_id, order_id, provider_id, provider_ship_id, underlying_resource_ref, external_resource_id, resource_id, reservation_ref, starts_at, ends_at, renewal_terms_ref, state, revision | Verified rental entitlement; customer resource is scoped management view, not duplicate hardware ownership |
| <a id="mapt-038"></a>MAPT-038 | usage_events | [SCP-06](#scp-06) | usage_id, ship_id, allocation_id, source_event_id, interval_start, interval_end, unit, quantity_scaled, received_at | Ship-scoped usage projection from independently verified metering evidence; not authoritative provider claim |
| <a id="mapt-039"></a>MAPT-039 | subscriptions | [SCP-06](#scp-06) | subscription_id, ship_id, plan_ref, seats, renews_at, state, revision | Seat subscription distinct from rental |
| <a id="mapt-040"></a>MAPT-040 | invoices | [SCP-06](#scp-06) | invoice_id, ship_id, currency, amount_minor, status, due_at, revision | State not proof of capture; settlement reconciliation |
| <a id="mapt-041"></a>MAPT-041 | invoice_lines | [SCP-06](#scp-06) | line_id, ship_id, invoice_id, allocation_or_subscription_ref, usage_ref, price_version, currency, amount_minor | Verified same-Ship currency and source |
| <a id="mapt-042"></a>MAPT-042 | resource_shares | [SCP-07](#scp-07) | share_id, owner_ship_id, recipient_ship_id, resource_id, grant_ref, expires_at, state, revision | Explicit share; unsupported native profile gated |
| <a id="mapt-043"></a>MAPT-043 | audit_events | [SCP-08](#scp-08) | event_id, ship_id, actor_id, action, target_ref, intent_id, outcome, evidence_ref, at | No secrets or raw requests |
| <a id="mapt-044"></a>MAPT-044 | critical_records | [SCP-09](#scp-09) | opaque_secret_id, ship_id, kind, native_qualified_payload | Conceptual VAULT only; no ordinary schema |
| <a id="mapt-045"></a>MAPT-045 | migration_intents | [SCP-08](#scp-08) | intent_id, ship_id, source_ref, target_ref, source_digest, target_digest, state, revision | Fenced single writer; backup and reconciliation |
| <a id="mapt-046"></a>MAPT-046 | provider_critical_records | [SCP-11](#scp-11) | opaque_secret_id, provider_id, kind, native_qualified_payload | Platform-operated provider API integration secrets only; provider-owned secrets remain in own Ship VAULT; no ordinary schema |
| <a id="mapt-047"></a>MAPT-047 | mcp_clients | [SCP-01](#scp-01) | client_id, owner_user_id, issuer_ref, client_public_key_ref, state, revision | Independent registered client identity; no inherited Master password or raw bearer |
| <a id="mapt-048"></a>MAPT-048 | mcp_delegations | [SCP-02](#scp-02) | delegation_id, ship_id, client_id, delegator_membership_id, expires_at, state, revision, policy_revision | Independent explicit delegation per Ship; current delegator authority and revocation checked |
| <a id="mapt-049"></a>MAPT-049 | mcp_sessions | [SCP-02](#scp-02) | session_id, ship_id, client_id, delegation_id, issuer_ref, audience, token_verifier_ref, expires_at, state, revision | Ship-bound session; no raw token; revalidate every tool call |
| <a id="mapt-050"></a>MAPT-050 | mcp_tool_registry | [SCP-01](#scp-01) | tool_id, tool_version, schema_ref, capability_id, risk_class, adapter_ref, state, revision | Typed tool maps to common capability; not an independent permission grant |
| <a id="mapt-051"></a>MAPT-051 | connection_bindings | [SCP-02](#scp-02) | binding_id, ship_id, resource_id, method, endpoint_ref, host_identity_ref, generation_ref, credential_ref, state, revision | Connector preferred; SSH/API alternative gated; pinned verified host and allocation identity |
| <a id="mapt-052"></a>MAPT-052 | credential_refs | [SCP-02](#scp-02) | reference_id, ship_id, resource_id, binding_id, custody_kind, opaque_locator, purpose, state, revision | Nonsecret locator only; native VAULT or separately qualified device-local operation identity; no key export |
| <a id="mapt-053"></a>MAPT-053 | ship_operating_policy | [SCP-02](#scp-02) | ship_id, mode, policy_revision, changed_by, changed_at, reason_ref | READY default after qualification; LOCKED and MAINTENANCE fence new work; ACTIVE is operation status not selectable authority |
| <a id="mapt-054"></a>MAPT-054 | execution_policy | [SCP-02](#scp-02) | policy_id, ship_id, target_kind, target_id, capability_id, max_lease_seconds, approval_rule_ref, concurrency_limit, revision | Policy narrows common grant and enrollment ceiling; no persistent privileged lease |
| <a id="mapt-055"></a>MAPT-055 | operation_issuer_registry | [SCP-02](#scp-02) | issuer_id, ship_id, public_key_ref, generation, purpose, expires_at, state, revision | Public trust metadata only; isolated bounded signing identity outside ordinary records; no universal signer |
| <a id="mapt-056"></a>MAPT-056 | resource_verifications | [SCP-13](#scp-13) | verification_id, provider_ship_id, resource_ref, type_version, method, evidence_ref, result, measured_at, expires_at, revision | Independent verified identity and capacity; signed host report alone not sufficient |
| <a id="mapt-057"></a>MAPT-057 | verification_challenges | [SCP-13](#scp-13) | challenge_id, resource_ref, allocation_ref, verifier_id, nonce, test_policy_ref, issued_at, expires_at, outcome_ref, state | Unpredictable bounded authorized probes; replay protection; no destructive workload tests |
| <a id="mapt-058"></a>MAPT-058 | performance_baselines | [SCP-13](#scp-13) | baseline_id, type_id, type_version, spec_ref, measurement_policy_ref, sla_version, metric, threshold_scaled, unit, revision | Immutable contracted thresholds and measurement method; no retroactive price changes |
| <a id="mapt-059"></a>MAPT-059 | capacity_reservations | [SCP-12](#scp-12) | reservation_id, provider_ship_id, underlying_resource_ref, allocation_intent_id, capacity_dimension, quantity_scaled, interval_start, interval_end, generation, state, revision | Single authoritative admission writer; exclusive capacity cannot overlap; provider cannot edit accepted reservation |
| <a id="mapt-060"></a>MAPT-060 | metering_policies | [SCP-13](#scp-13) | policy_id, type_id, type_version, pricing_basis, unit, scale, interval_rule_ref, rounding_rule_ref, sla_rule_ref, version | Versioned immutable contract; reservation, delivered service and consumption separate |
| <a id="mapt-061"></a>MAPT-061 | metering_evidence | [SCP-13](#scp-13) | evidence_id, allocation_id, source_id, source_generation, sequence, observed_start, observed_end, received_at, metric, value_scaled, unit, evidence_digest, signature_ref | Authenticate, deduplicate, corroborate; host clocks and signed self-reports not sole truth |
| <a id="mapt-062"></a>MAPT-062 | service_intervals | [SCP-14](#scp-14) | interval_id, ship_id, allocation_id, interval_start, interval_end, service_state, attribution, evidence_ref, meter_policy_version, revision | Nonoverlap; verified delivery projection; UNKNOWN is neither healthy nor provider fault |
| <a id="mapt-063"></a>MAPT-063 | service_violations | [SCP-14](#scp-14) | violation_id, ship_id, allocation_id, interval_ref, sla_version, reason, attribution, evidence_ref, review_state | Contract-based downtime/degradation; no automatic blame on missing heartbeat |
| <a id="mapt-064"></a>MAPT-064 | fraud_signals | [SCP-15](#scp-15) | signal_id, subject_scope_ref, allocation_ref, rule_version, evidence_ref, severity, observed_at, review_state, revision | Signal is not proof; human review and appeal; no AI-only financial sanction |
| <a id="mapt-065"></a>MAPT-065 | provider_reputation | [SCP-13](#scp-13) | reputation_id, provider_ship_id, method_version, sample_count, period_start, period_end, score_scaled, evidence_ref, revision | Independent measured history; publish only safe summary and uncertainty |
| <a id="mapt-066"></a>MAPT-066 | billing_adjustments | [SCP-06](#scp-06) | adjustment_id, ship_id, invoice_ref, ledger_transaction_ref, amount_minor, currency, reason_ref, policy_version, state | Ledger-backed credit/correction projection; no mutable invoice rewrite |
| <a id="mapt-067"></a>MAPT-067 | settlements | [SCP-16](#scp-16) | settlement_id, provider_ship_id, period_start, period_end, currency, ledger_transaction_ref, processor_ref, idempotency_key, state, revision | Reconcile processor-confirmed state; review holds and release; no duplicate payout |
| <a id="mapt-068"></a>MAPT-068 | billing_disputes | [SCP-15](#scp-15) | dispute_id, claimant_scope_ref, allocation_ref, invoice_ref, evidence_ref, disputed_amount_minor, currency, state, decision_ref, revision | Restricted case access; documented decision, appeal and correction; hold only eligible contested funds |
| <a id="mapt-069"></a>MAPT-069 | ledger_entries | [SCP-16](#scp-16) | entry_id, transaction_id, account_ref, currency, debit_minor, credit_minor, event_ref, idempotency_ref, posted_at | Append-only balanced qualified single-table posting; compensating entries, never edit posted entries |
| <a id="mapt-070"></a>MAPT-070 | provider_earnings | [SCP-17](#scp-17) | projection_id, provider_ship_id, ledger_transaction_ref, currency, amount_minor, settlement_ref, state, revision | Read-only scoped projection; authoritative balance in ledger |
| <a id="mapt-071"></a>MAPT-071 | public_reputation | [SCP-05](#scp-05) | public_provider_id, score_scaled, sample_count, period_start, period_end, method_version, published_at | Whitelisted aggregate only; no private evidence or private origin wake |
| <a id="mapt-072"></a>MAPT-072 | platform_operator_grants | [SCP-01](#scp-01) | grant_id, operator_id, admin_role, action, target_scope_ref, expires_at, revision, state | Separate verification, fraud review, billing, settlement and audit grants; no blanket Ship access |
| <a id="mapt-073"></a>MAPT-073 | accounting_transactions | [SCP-16](#scp-16) | transaction_id, event_ref, idempotency_key, currency, entry_set_digest, posting_state, revision | Logical posting manifest; atomic visibility requires qualified single-table protocol; not cross-table commit |
| <a id="mapt-074"></a>MAPT-074 | provider_offer_intents | [SCP-12](#scp-12) | intent_id, provider_ship_id, underlying_resource_ref, type_id, type_version, capacity_ref, terms_ref, state, revision | Owner-authorized publication intent; platform separately qualifies and publishes |



<a id="relationship-map"></a>
## Relationship map

| Relation anchor | Relationship | Cardinality | Table mapping IDs | Safety rule |
| --- | --- | --- | --- | --- |
| <a id="rel-01"></a>REL-01 | User -> membership -> Ship | Many-to-many; one active Master per Ship | [MAPT-001](#mapt-001) / [MAPT-003](#mapt-003) / [MAPT-002](#mapt-002) | Current membership; discovery not authority |
| <a id="rel-02"></a>REL-02 | Ship -> Inventory | One-to-many | [MAPT-006](#mapt-006) | One authoritative managing Ship |
| <a id="rel-03"></a>REL-03 | Type/version -> Inventory -> detail | One type/version to many resources; one matching detail per resource | [MAPT-005](#mapt-005) / [MAPT-006](#mapt-006) / [MAPT-007](#mapt-007) / [MAPT-008](#mapt-008) / [MAPT-009](#mapt-009) / [MAPT-010](#mapt-010) / [MAPT-011](#mapt-011) / [MAPT-012](#mapt-012) / [MAPT-013](#mapt-013) / [MAPT-014](#mapt-014) | Same stable resource ID |
| <a id="rel-04"></a>REL-04 | Resource -> hosts/runs -> resource | Typed directed edge | [MAPT-015](#mapt-015) | Same Ship; no self-edge, duplicate or containment cycle |
| <a id="rel-05"></a>REL-05 | Resource -> attached_to/depends_on -> resource | Typed directional edge | [MAPT-015](#mapt-015) | No inherited rights |
| <a id="rel-06"></a>REL-06 | Resource -> group/label assignment | Many-to-many | [MAPT-016](#mapt-016) / [MAPT-017](#mapt-017) / [MAPT-018](#mapt-018) / [MAPT-019](#mapt-019) | Same Ship; group changes fence affected grants; labels never grant |
| <a id="rel-07"></a>REL-07 | User/Ship -> layout -> resource/group | Personal or explicit shared | [MAPT-020](#mapt-020) | Revision; no physical side effect |
| <a id="rel-08"></a>REL-08 | Membership -> grant -> resource/group/Ship | Explicit scope | [MAPT-021](#mapt-021) | Current grant/revision/expiry |
| <a id="rel-09"></a>REL-09 | Resource -> enrollment -> lease | One current generation, many bounded leases | [MAPT-022](#mapt-022) / [MAPT-023](#mapt-023) / [MAPT-024](#mapt-024) | Exact operation, nonce, revocation |
| <a id="rel-10"></a>REL-10 | Provider -> offer -> quote -> order -> allocation -> resource | Qualified durable chain | [MAPT-031](#mapt-031) / [MAPT-032](#mapt-032) / [MAPT-033](#mapt-033) / [MAPT-034](#mapt-034) / [MAPT-035](#mapt-035) / [MAPT-036](#mapt-036) / [MAPT-037](#mapt-037) | Verified allocation before management |
| <a id="rel-11"></a>REL-11 | Allocation -> usage -> invoice line -> invoice | Deduplicated metering | [MAPT-038](#mapt-038) / [MAPT-040](#mapt-040) / [MAPT-041](#mapt-041) | Price, units and currency reconcile |
| <a id="rel-12"></a>REL-12 | Owner Ship -> share -> recipient Ship | Explicit sharing, not transfer | [MAPT-042](#mapt-042) | Both ends authorized, expiry/revoke |
| <a id="rel-13"></a>REL-13 | MCP client -> Ship delegation -> common grant | Independent per Ship; many-to-many via delegation | [MAPT-047](#mapt-047) / [MAPT-048](#mapt-048) / [MAPT-021](#mapt-021) | Current delegation and delegator rights; no global role |
| <a id="rel-14"></a>REL-14 | MCP session -> delegation -> typed tool | One Ship per session; tool schema/version mapped to common capability | [MAPT-049](#mapt-049) / [MAPT-048](#mapt-048) / [MAPT-050](#mapt-050) | Every call validates identity, audience, expiry, scope and revision |
| <a id="rel-15"></a>REL-15 | Allocation -> resource -> connection binding -> credential reference | One authoritative allocation resource; multiple qualified bindings permitted | [MAPT-037](#mapt-037) / [MAPT-006](#mapt-006) / [MAPT-051](#mapt-051) / [MAPT-052](#mapt-052) | Verify allocation, host identity and current generation; no raw secrets |
| <a id="rel-16"></a>REL-16 | Ship policy -> execution policy -> signed lease -> issuer | Current mode and bounded operation authority | [MAPT-053](#mapt-053) / [MAPT-054](#mapt-054) / [MAPT-024](#mapt-024) / [MAPT-055](#mapt-055) | Mode or issuer alone never grants operation; fence stale revisions |
| <a id="rel-17"></a>REL-17 | Provider Ship -> owned resource -> offer intent -> verified offer | One underlying resource identity; provider authorized capacity offers | [MAPT-006](#mapt-006) / [MAPT-074](#mapt-074) / [MAPT-032](#mapt-032) | Provider is optional Ship role; no duplicate underlying ownership |
| <a id="rel-18"></a>REL-18 | Provider capacity -> reservation -> customer allocation | Exclusive or qualified divisible capacity by contract | [MAPT-059](#mapt-059) / [MAPT-037](#mapt-037) | Independent reservation writer; no oversell; uncertain intent reconciled |
| <a id="rel-19"></a>REL-19 | Verification challenge -> evidence -> service interval -> violation | Typed evidence chain with nonoverlapping intervals | [MAPT-057](#mapt-057) / [MAPT-061](#mapt-061) / [MAPT-062](#mapt-062) / [MAPT-063](#mapt-063) | Independent observation and explicit attribution; no silent healthy unknown |
| <a id="rel-20"></a>REL-20 | Verified contract and usage -> accounting transaction -> balanced entries | Immutable price and policy versions; qualified posting | [MAPT-060](#mapt-060) / [MAPT-073](#mapt-073) / [MAPT-069](#mapt-069) | Deterministic integer accounting; no cross-table atomicity assumption |
| <a id="rel-21"></a>REL-21 | Ledger -> invoice adjustment / settlement / provider earnings | Scoped derived projections and reconciled payout | [MAPT-066](#mapt-066) / [MAPT-067](#mapt-067) / [MAPT-070](#mapt-070) | Customer and provider cannot edit authoritative balance |
| <a id="rel-22"></a>REL-22 | Fraud signal -> dispute -> review decision -> correction | Restricted case workflow | [MAPT-064](#mapt-064) / [MAPT-068](#mapt-068) / [MAPT-066](#mapt-066) | Evidence, human review, appeal and audit |
| <a id="rel-23"></a>REL-23 | Platform reputation -> public summary | Qualified safe projection | [MAPT-065](#mapt-065) / [MAPT-071](#mapt-071) | No private raw evidence or identifier leak |



<a id="authority-map"></a>
## Action and authority map

| Action anchor | Action | Required authority | Scope | Safety rule |
| --- | --- | --- | --- | --- |
| <a id="act-01"></a>ACT-01 | Read Inventory / observations | Current membership + explicit observation grant | [SCP-02](#scp-02) / [SCP-04](#scp-04) | Bounded projection and freshness |
| <a id="act-02"></a>ACT-02 | Reorder layout | Explicit layout grant + revision | [SCP-03](#scp-03) | No ownership, execution, relocation or billing change |
| <a id="act-03"></a>ACT-03 | Assign group/label | Separate resource and target group/label authority | [SCP-02](#scp-02) | Same Ship; revision fence |
| <a id="act-04"></a>ACT-04 | Remote terminal/files/service/package/container | Exact grant + adapter capability + enrollment ceiling + signed lease | [SCP-02](#scp-02) / [SCP-03](#scp-03) | Read-only cannot manage; audit, replay, expiry |
| <a id="act-05"></a>ACT-05 | Enroll/replace connector | Authorized ticket + device proof | [SCP-02](#scp-02) | Validate before fence; one active generation |
| <a id="act-06"></a>ACT-06 | Rent/renew/release | Separate spend or release grant + terms + budget | [SCP-06](#scp-06) | No live paid path; no delete of bring-your-own resources |
| <a id="act-07"></a>ACT-07 | Transfer ownership | Explicit qualified Master/recipient workflow | [SCP-02](#scp-02) | Fenced; gated |
| <a id="act-08"></a>ACT-08 | Publish offer | Verified provider + publication authority | [SCP-05](#scp-05) / [SCP-10](#scp-10) | Public-safe projection, no private wake |
| <a id="act-09"></a>ACT-09 | Use crucial data | Qualified native GUARDIAN custody/quorum/permit | [SCP-09](#scp-09) / [SCP-11](#scp-11) | Ordinary route refuses; immediate verified reseal |
| <a id="act-10"></a>ACT-10 | Optional R2D2 advice | Opt-in scoped typed adapter | No independent storage authority | CODE_ONLY default; no override or raw secrets |
| <a id="act-11"></a>ACT-11 | Register or delegate MCP client | Current authorized membership and explicit delegation ceiling | [SCP-01](#scp-01) / [SCP-02](#scp-02) | No delegation of rights caller lacks; separate consent; revocable per Ship |
| <a id="act-12"></a>ACT-12 | MCP tool execution | Authenticated client, current delegation, common capability grant and exact operation checks | [SCP-02](#scp-02) / [SCP-03](#scp-03) | Same path as Bridge; no direct DB, secret output or implicit shell grant |
| <a id="act-13"></a>ACT-13 | Change Ship operating mode | Explicit operating-policy grant and current revision | [SCP-02](#scp-02) | LOCKED/MAINTENANCE fence new work and bound closure; READY grants nothing |
| <a id="act-14"></a>ACT-14 | Bind rented server or SSH/API connection | Verified allocation or owner authority plus binding/enrollment grant | [SCP-02](#scp-02) / [SCP-06](#scp-06) | Connector first; SSH host trust and qualified credential path; no provider-wide credential |
| <a id="act-15"></a>ACT-15 | Use credential by operation | Exact purpose, target, current generation and qualified custody | [SCP-09](#scp-09) / [SCP-11](#scp-11) or qualified local identity | No export; deny unavailable critical route; immediate native reseal |
| <a id="act-16"></a>ACT-16 | Onboard provider Ship and publish owned capacity | Ship owner publication grant plus independent platform qualification | [SCP-12](#scp-12) / [SCP-13](#scp-13) / [SCP-10](#scp-10) | Provider may also rent; no self-approval or hardware ownership transfer |
| <a id="act-17"></a>ACT-17 | Verify resource or measure delivered service | Scoped independent verifier or metering identity | [SCP-13](#scp-13) / [SCP-14](#scp-14) | Bounded probes, corroboration, privacy and provenance |
| <a id="act-18"></a>ACT-18 | Admit capacity reservation | Qualified independent reservation authority and valid offer/order | [SCP-12](#scp-12) / [SCP-06](#scp-06) | Single writer, concurrency fencing, interval capacity conservation |
| <a id="act-19"></a>ACT-19 | Review suspected fraud or dispute | Restricted case reviewer grant | [SCP-15](#scp-15) | No automated punitive finding based solely on score; appeal and evidence |
| <a id="act-20"></a>ACT-20 | Post charge or credit | Qualified accounting role and verified contract/evidence | [SCP-16](#scp-16) / [SCP-06](#scp-06) | Balanced idempotent posting; immutable terms and compensating correction |
| <a id="act-21"></a>ACT-21 | Approve and reconcile payout | Separate settlement approver and processor-confirmed outcome | [SCP-16](#scp-16) / [SCP-17](#scp-17) | Separation of duties, held funds rules, no duplicate payout |
| <a id="act-22"></a>ACT-22 | Administer Ship or platform policy | Explicit platform operator grant and scope | [SCP-01](#scp-01) / [SCP-08](#scp-08) | No automatic Ship membership, secret access or arbitrary resource execution |

Preflight is not execution authority. Exact operation/parameters, grant, membership/policy revision, generation, nonce, expiry and audit must be bound by a qualified lease. Native GUARDIAN independently admits SSDB operations. Platform Administration does not automatically acquire Ship rights.



<a id="legacy-table-map"></a>
## Existing native tables and migration map

Verified against [schema.rs](../../crates/arcum-store/src/schema.rs) at parent 31f3343d3c171337d94e29b2c03074e21e78a8a9. Each of 14 legacy application tables starts with id:!text (unique) and tenant_id:text. Booleans are integer 0/1, lists comma-separated text. The default engine records table is not counted. Remaining fields below are in actual order.

| Existing table | Fields after id / tenant_id | Target mapping | Migration constraint |
| --- | --- | --- | --- |
| tenants | name:text, created:integer | [MAPT-002](#mapt-002) | Stable tenant ID to Ship ID; proven ownership |
| users | role:text, name:text, hash:text | [MAPT-001](#mapt-001) / [MAPT-003](#mapt-003) | Proven account linking; role becomes membership; verifier custody qualified |
| sessions | principal:text, role:text, hash:text, expires:integer | [MAPT-004](#mapt-004) | Revoke/reissue with validated Ship context |
| enrollments | hash:text, expires:integer, spent:integer(bool), capabilities:text(list) | [MAPT-022](#mapt-022) / [MAPT-023](#mapt-023) | Preserve evidence; fence old generation |
| servers | name:text, revoked:integer(bool), capabilities:text(list), public_key:text | [MAPT-006](#mapt-006) / [MAPT-007](#mapt-007) / [MAPT-023](#mapt-023) | Preserve server ID as resource_id; type_id=server |
| monitoring | server:text, metric:text, value:integer, at:integer | [MAPT-025](#mapt-025) | Preserve timestamp and source evidence |
| jobs | server:text, kind:text, state:text, actor:text, attempt:integer, opened:integer, seen:integer | [MAPT-026](#mapt-026) | Fence in-flight work; no invented lease |
| scripts | name:text, revision:integer, digest:text, body:text | [MAPT-027](#mapt-027) | Preserve revision and digest |
| deployments | script:text, revision:integer, state:text, detail:text | [MAPT-028](#mapt-028) | Preserve state; quarantine missing linkage |
| modules | class:text, name:text, version:text, enabled:integer(bool) | [MAPT-029](#mapt-029) | Separate platform and Ship scope |
| artifacts | name:text, digest:text, size:integer | [MAPT-030](#mapt-030) | Preserve digest/size; no fabricated content |
| subscriptions | plan:text, seats:integer, renews:integer | [MAPT-039](#mapt-039) | Preserve seats/term; no inferred rental |
| invoices | subscription:text, amount:integer, status:text, due:integer | [MAPT-040](#mapt-040) / [MAPT-041](#mapt-041) | Prove currency/unit and same-Ship links |
| audit | actor:text, action:text, target:text, at:integer | [MAPT-043](#mapt-043) | Preserve original actor, target and timestamp |

<a id="lifecycle-map"></a>
## Native activation and rental lifecycle

| Lifecycle | State mapping | Rule |
| --- | --- | --- |
| Resource | Registered, active, revoked/retired | Actual availability separately observed |
| Rental | Quoted, authorized, provisioning, allocated, verified, active, ending, released | Unknown outcomes reconcile; no duplicate provider calls; verified release |
| Native protected RACK | SEALED → AUTHORIZING → OPENING → ACTIVE → DRAINING → COMMITTING → RESEALING → SEALED | Engine-owned; uncertain closure QUARANTINED; eligible ordinary HIBERNATE after verified closure |
| CRITICAL VAULT | SEALED by default; separate qualified operation; immediate verified reseal | Never PUBLIC, ordinary route, HIBERNATE or auto-unseal |
| Optional intelligence | CODE_ONLY / DISABLED by default; explicitly enabled ON_DEMAND; qualified HIBERNATE / ALWAYS_ON | Future R2D2 advice, no override, keys or mandatory inference |

<a id="mcp-ready-map"></a>
## MCP, READY and rental credential mapping

Default is READY after qualification, not a new native SSDB profile. READY admits only authorized work on demand. LOCKED denies new management, except separately scoped recovery/control operations. MAINTENANCE restricts tools by explicit maintenance policy. ACTIVE is a per-operation status, not a mode that grants privileges. Gateway reachability and connector heartbeat can remain online in all modes; management access and observed liveness are separate. On mode change fence old policy revisions, deny new leases, bound cancellation of applicable running work, record outcomes; completed actions are not reversible. If current policy, issuer or storage cannot be verified, deny privileged work. No default MCP delegation and no persistent privileged lease.

| Data / identity | Placement | Default protection or custody |
| --- | --- | --- |
| MCP client and tool registry | SCP-01, MAPT-047 / MAPT-050 | PRIVATE / PROTECTED, identity and typed metadata |
| MCP delegation, session and common grants | SCP-02, MAPT-048 / MAPT-049 / MAPT-021 | PRIVATE / PROTECTED; token verifier only; independent per Ship |
| Connection binding and credential locator | SCP-02, MAPT-051 / MAPT-052 | PRIVATE / PROTECTED; opaque nonsecret metadata |
| Connector private key | Device-local qualified key custody | Non-exportable where supported; scoped identity, never sent to MCP |
| Operation issuer public metadata | SCP-02, MAPT-055 | PRIVATE / PROTECTED; isolated bounded runtime signing identity, not RACK or VAULT key |
| SSH long-lived key/password, customer API secret | SCP-09, MAPT-044 | CRITICAL VAULT, SEALED; ordinary path denied |
| Provider-wide API secrets | SCP-11, MAPT-046 | Separate platform CRITICAL VAULT, SEALED |
| Rental entitlement and billing | SCP-06, MAPT-037 / MAPT-040 | PRIVATE / PROTECTED |
| MCP and remote execution evidence | SCP-08, MAPT-043 | PRIVATE / PROTECTED, redacted; no raw credentials |
| Observations | SCP-04, MAPT-025 | PRIVATE / STANDARD unsupported at pin; gated, not published or silently downgraded |

MCP identity is an independently revocable service principal. An authorized Master or delegated grant administrator can delegate only capabilities they hold and may delegate; delegation cannot survive loss of required delegator authority. Observer, Operator, Administrator, Commercial and Custom are grant templates, not global roles or automatic authority. Commercial and CRITICAL operations remain gated. Each authenticated session is bound to client, issuer, audience and one Ship. Validate every call against current membership/delegation, common grant, exact typed tool schema, scope, operating mode, resource binding, generation, allocation expiry and policy. No token passthrough, arbitrary SQL or direct libssdb from external MCP clients. Use qualified remote transport and authentication; local stdio compatibility is not remote MCP qualification.

Rental default: verified provider entitlement -> verified connector enrollment -> publish one resource with type server and subtype VPS or other actual type. Bind ticket, provider resource ID, receiving Ship, device proof and current generation. Prefer a scoped outbound authenticated connector; provider keeps no customer-wide control-plane credentials. Existing provider ownership remains distinct from rental entitlement; do not expose the provider's other hosts. No automatic use of another Ship's existing server; sharing requires explicit qualified owner/provider consent and recipient authorization. If provider cannot install connector, qualified SSH or API adapters may be selected with pinned host identity, allocation-specific account and short-lived authentication where supported. Do not return keys/passwords in MCP output. SSH certificate issuance/renewal, provider API bootstrap and any critical secret operation require qualified custody; if unavailable deny that operation or remain pending, never downgrade to ordinary secret storage. Provider provisioning and paid rental stay gated.

Long-lived runtime identity and crucial data are distinct. Connector/device identity and the operation issuer require isolated, scoped, revocable key custody, bounded validity and no key export; ordinary records store only public trust metadata or opaque locators. Do not treat local files or an agent as VAULT-equivalent. A qualified issuer can sign exact short leases without opening customer secret records. It must not hold a universal decrypt key, mint arbitrary grants or bypass current policy; expired/unavailable identity denies. The pinned native critical path is not yet integrated. READY cannot promise continuous SSH/provider access if required custody is unavailable. Host compromise remains a risk; no absolute secret protection claim.

<a id="marketplace-integrity-map"></a>
## Administration, ownership and verified billing

The former Tenant Manager becomes Ship Manager in separate Platform Administration. A Ship can consume and provide Marketplace resources simultaneously. Provider is an optional qualified Ship role, not a second account or owner hierarchy. Underlying hardware ownership, authoritative managing Ship, customer rental entitlement, delegated controller, security custodian and platform service record authority are distinct. Resource ownership claims require evidence; a rental never transfers hardware ownership. Provider Inventory keeps the underlying identity; customer Inventory holds one allocation-scoped management resource pointing to that identity, not a duplicate owned asset. Provider must be authorized to offer the capacity. Provider cannot arbitrarily manage a customer's active exclusive allocation; retain only contractually necessary bounded infrastructure maintenance and independent safety control.

| Scope / record | Owner / beneficiary | Authorized writer or controller |
| --- | --- | --- |
| SCP-02 / SCP-03 / SCP-09 | Individual Ship | Current Ship grants; separate native critical custody |
| Scope SCP-12 | Provider Ship | Provider offer intents; separately authorized reservation admission writer |
| Scope SCP-13 | Platform independent verification service | Scoped verifier / metering / policy roles |
| Scope SCP-14 | Renting Ship, verified service projection | Independent evidence projector; no provider/customer edit |
| Scope SCP-15 | Platform case authority | Scoped anti-cheat / dispute reviewers |
| Scope SCP-16 | Platform accounting authority; customer/provider financial entitlements | Separated accounting and settlement roles |
| Scope SCP-17 | Provider Ship earnings projection | Scoped ledger projector; no provider balance edit |
| Scope SCP-05 | Platform public catalog | Approved safe publication only |
| Scope SCP-11 | Platform integration credentials | Qualified platform critical custody; not provider-owned Ship credentials |

Every route binds owner scope kind and ID, purpose, policy revision and qualified principal/RACK identity. Record owner or beneficiary is not equivalent to writer authority, legal title or key custodian. Allocation binds underlying resource owner ref, provider Ship, renter Ship, controller/grant, generation and expiry. Do not use a single broad service identity across all Ship RACKs. Platform Admin is a separate authorized operator surface, not a master decrypt or edit capability. Provider and customer access only their authorized projections. All persistent evidence and accounting records use common libssdb; no additional database. Logical scope count is not physical RACK count. Provider-owned secrets stay in provider Ship VAULT; platform payment/provider integration secrets in separate platform VAULT. Protected on-demand operations, critical SEALED and CODE_ONLY remain unchanged.

### Three accounting clocks

| Clock | Meaning | Contract treatment |
| --- | --- | --- |
| Reservation | Verified start to end of entitlement, bounded by agreed allocation | Idle reserved capacity can be billable; never infer non-delivery from low utilization |
| Delivered service | Verified nonoverlapping available, degraded, unavailable or UNKNOWN intervals | Apply immutable SLA and attribution rules; unknown evidence is not automatically a charge or credit |
| Consumption | Independently reconciled metered quantity and unit | Charge only under disclosed metered terms, versioned rounding and rate |

Offer defines immutable price, currency, term, billing basis, capacity, SLA, measurement methodology, attribution rules, planned maintenance and credit policy at quote acceptance. Verified activation begins the billable interval as contracted, not merely order creation or provider assertion. Use trusted platform receipt time plus bounded source intervals, clock-skew checks, monotonic sequence and generation, nonces and deduplication. Missing or contradictory evidence goes to reconciliation; no invented zero usage, healthy status or automatic customer/provider blame. Distinguish provider outage, customer-requested stop, permitted maintenance and unknown. Limit charges to authorized terms; price changes require new consent. Use integer minor units, scaled quantities, exact rounding and explicit currency. No floating-point money.

Type adapters declare management, verification and metering contracts. Verify CPU/RAM/storage/network/GPU specifications as applicable, independent external probes, bounded randomized checks and hardware attestation where supported; avoid invasive or destructive tests or collection of workload contents. Host-signed telemetry cannot prove honest hypervisor or exclusive physical capacity by itself. Unverifiable claims remain unqualified, not guaranteed. Capacity admission uses independent single-writer reservations with versioned capacity dimensions and intervals; overlapping exclusive allocations and over-capacity divisible allocations denied. Provider/customer collusion, duplicate evidence, clock manipulation and false uptime are explicit negative cases. R2D2 advice optional; fraud signals are not findings and cannot autonomously impose sanctions or payments.

### Administration and settlement

Ship Manager, Provider Manager, Verification, Anti-Cheat, Metering, Billing, Settlement, Disputes and Audit are separate administration modules with distinct least-privilege grants. Operator views use redacted evidence, case-scoped access, audit and explicit reasons. Verification cannot approve its own payout; billing cannot overwrite meter evidence; settlement cannot invent balances; reviewers cannot access unrelated Ship secrets. Disputed funds handled according to disclosed terms and qualified processor rules; human review, appeal and compensating corrections required. No claim of escrow, regulated payment capability or live payout. Customer Bridge displays own itemized bill, delivered-service evidence, adjustment and dispute status; provider Bridge displays own offers, capacity, verified delivery and earnings only.

Authoritative accounting posts balanced debit/credit entries by currency in a qualified single-table commit (<=16 changes including any allocator/marker changes). Larger journal transactions require a separately qualified atomic visibility protocol; deny otherwise. Accounting transaction manifest and projections are not assumed atomic with entries. Durable intent, stable idempotency, exact reconciliation and crash recovery before external payment/payout; unknown processor result never blind retry. Posted entries immutable, adjustments via compensating entries. Invoice and earnings are projections; no independently writable balances. No cross-RACK or cross-table atomicity claim. No live collection or payouts until security, reconciliation and applicable processor/regulatory requirements are qualified.

<a id="builder-checklist"></a>
## Builder checklist

1. Sync main; read AGENTS, LATEST, the three canonical design documents and this reference.
2. Cite mapping IDs, type/version, scope, grant and acceptance gates before coding. Update human and machine reference together.
3. Derive concrete native schema and provision independent RACK identities only after qualification. Reject aliases and stale or request-supplied authority.
4. Migrate stable IDs with backup, source/target counts/digests, fenced single writer and recoverable journal; quarantine ambiguous owners and references.
5. Run native and negative tests on Ubuntu 24.04/26.04; preserve evidence and exact workspace paths. MAP-01–12, INV-01–03 and MKT-01–04 remain mandatory.
6. Maintain permanent anchor IDs; if superseding a mapping, mark retired and identify replacement rather than reuse an ID. No competing architecture.
