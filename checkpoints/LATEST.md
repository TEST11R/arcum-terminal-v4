# Current continuation — V4-011

**Only active continuation:** [V4-011 native authority fence](V4-011-native-authority-fence.md).

Engine pin: c2715349e4b3fdcfb517e6e86fd7510bdac91742. M00 development build readiness and MAP-01 profile matrix verified. Ubuntu 24 V4-010 full 108 workspace tests, actual six-bin signed staging and two native staged tests passed; Ubuntu 26 focused 49 unit and two native tests passed. V4-011 native Master-only Pilot mutation and durable fence/intent passed isolated rerun; first concurrent test failure retained. Remaining 32 gates and target runtime integration open. Legacy store/control failures retained. No GitHub Actions, deployment, payment or critical activation.

V4-011 reconciliation hardening (Ubuntu 24.04): reject physical intent rows at/beyond the authorized next-row fence, reserved row 1, row 0 and zero native versions. 11 store unit tests and the real native fenced membership fixture passed, including direct injection of an otherwise valid out-of-fence intent, valid intent reconciliation, concurrent CAS, restart and cross-Ship isolation. No additional full gate closure or runtime wiring.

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

Server enrollment lifecycle continuation: public installer commit c76d4fff3560fc76e2fb9e6735b472043805ac96 reuses the pinned, already verified v3 executable (SHA256 8322a721c2e1407f5187549d5005f4cf63b462fe8fa072263ec37bc8decdb32b), refreshes only a changed run.sh, and retains an active managed observation timer. Same-token message follows successful server reconciliation; rotation retains the existing resource and retires the prior generation atomically. Invalid or superseded token never updates the local receipt. The native client source additionally returns immediately on an identical current receipt and refuses backwards or cross-Ship receipt changes. Bridge source adds a Renew access token quick action and clears generated commands when the Ship view is cleared. Public installer uses the existing signed binary; newer native client/Bridge changes are not deployed. No live enrollment or file execution test in this batch.

Server components batch (TYP-01, MAPT-021/022/023/024/026/050, ACT-01/04/05): add optional Generation.install_token for new token-backed generations; exact replacement marks the linked prior token REVOKED with revision 3 in the same transaction as prior generation retirement and new claim. Legacy generations without a link still cannot reconcile after rotation. Add typed DirectoryCreate and directory entry metadata, graphical File Manager (bounded list/read/create/upload/download), native exact-lease file coordinator and POST /v4/ship/files guarded by authenticated account, same-origin, current visibility/grants and qualified runtime; no local Bridge filesystem fallback. Add Linux PTY primitive requiring exact current TerminalOpen lease per I/O, non-root and bounded sizes, and xterm.js 6.0.0 + Fit 0.11.0 renderer with pinned reproducible local asset staging. Real optimized pinned SSDB disposable token lifecycle test passed; connector tests passed as arcumv4agent (actual filesystem and PTY); real Chromium test passed with disposable loopback UI fixture; JS helper checks and repeated staging manifest equality passed. The FileRuntime injection is not configured in the deployed listener, PTY transport is not mounted, public installer binary is unchanged, and full remote execution and production qualification remain open.

Server components continuation (TYP-01, MAPT-021/024/026/050, ACT-04): typed FileMove uses discriminator 10 and exact FilesWrite tool/grant/lease/dispatch binding for both relative paths. Native Rust uses pinned private connector-owned parents and Linux renameat2 RENAME_NOREPLACE; only regular single-link files, no directories, symlinks, overwrites, mount crossing or automatic retries. Exclusive mutation custody of the private root is required; no arbitrary host filesystem. Bridge offers Rename / move only for selected files with candidate grants. The PTY worker owns and reaps the child, independently terminating its process group at the monotonic lease deadline even without input; escaped process groups require separate containment qualification. This does not mount a remote transport, provide continuous revocation polling, or activate a deployed runtime.

Bridge availability correction: Server quick actions and inspector retain File Manager, Console and Services as navigable views even when execution is unavailable. The view reports actual runtime absence, Ship mode, binding and observation state and renders exact registered discovery tools; no shell, file action or service mutation is fabricated. This is a visibility change, not authority activation. Verified earlier server components continuation on Ubuntu 24: workspace cargo check (offline locked with existing pinned local libssdb source substitution), 41 domain tests, 3 native connector tests under non-root including idle expiry and file move, Chromium disposable browser fixture, helper tests and documentation guard passed. Deployment remains separate.

Server Inspector latency correction (MAPT-006/007/021, ACT-04): one native resource/organization snapshot, no duplicate Inventory relationship expansion, same exact current grant, resource/mode/generation fence and final recheck. Server tabs open immediately with operations disabled until authorized data arrives; slow/error states and cancellation replace indefinite loading. See [verification](evidence/V4-011/server-inspector-latency.md). No remote runtime activation or new acceptance closure.

Passive monitoring correction: validate authorized Master, active Server, current enrollment and signed sample on one native snapshot, with final fence recheck. Retain the single ingestion slot, existing client deadline and 120-second freshness bound. No exposure of execution tools. The live timer was returned to its previous paused state after a scheduled sample failed and the browser received native 503s; a one-off srv22075 sample did succeed, while srv22073 failed at 20 seconds. No live rollout of this source or gate closure.

Native Bridge sign-in reliability: invalid/inactive sessions return 401, explicit membership denial 403, and unavailable or opaque rejected native reads 503. A bounded fresh read-only membership retry is permitted once after a short delay for an engine error or fence conflict; no denial, mutation or cached authority can authorize access. Account session is reverified after successful native membership validation. One concurrent login is allowed; GET /v4/session presents the sign-in form and errors retain the form with no-store and no cookie. No credential, Ship mode, grant, schema or engine pin changes.

Bridge request and PTY lifecycle hardening: superseding a dashboard refresh or inventory selection aborts the browser's old HTTP read, discards stale results, and does not retry mutations or imply server-side cancellation. The Linux PTY primitive releases its master descriptor on explicit closure, EOF or authority failure even if the object remains retained; repeated closure is idempotent. No remote transport, execution binding, lease extension or native audit-capacity change.

Native File Manager integration (V4-011, MAPT-024/026/050): a scoped Linux Unix-peer channel is deferred until the native signed dispatch is claimed. The runtime accepts trusted pre-provisioned resource, connector, generation and signer pins, never a browser-selected destination. Independently supplied attestation, signed response and worker closure remain mandatory. The isolated non-root same-host Chromium fixture on 2026-12-06 passed login, real directory listing, preview and byte-exact download against the pinned SSDB engine. Writes remained disabled. The preview is one bounded read; download checks fresh metadata and exact returned length. This is a lab runtime composition API, not cross-host deployment or independent signer custody qualification. The default Bridge listener still has no mounted file runtime; terminal transport and full remote write qualification remain open. No new account, grant, authority mode or schema change.

Terminal lifecycle candidate (TYP-01 / ACT-04): the existing Rust PTY watchdog independently closes the master descriptor at the lease deadline, including retained idle sessions, and reaps its direct child. Trusted adapters can explicitly revalidate fresh authority while idle; this does not replace durable admission or establish a continuous revocation source. Nonblocking I/O releases the descriptor and closes on fatal errors, not WouldBlock/Interrupted. The xterm 6.0.0 renderer serializes asynchronous sends/resizes, bounds input frames at 8192 bytes and output frames at 32768, limits outstanding input/output to 65536/262144 bytes and queued events to 128, clamps dimensions to 500x200, closes on invalid/excessive output or transport rejection, and closes a connection that finishes after disconnect. No remote transport, new authority, shell activation, or containment qualification is claimed.

Verification on Ubuntu 24, 2026-12-06: locked offline Rust connector test build against the pinned local libssdb substitution; 4/4 native tests passed as non-root arcumv4agent, including signed file listing, file mutations and PTY I/O/resize/revocation/idle expiry. Chromium disposable UI passed directory navigation, preview, create/move, xterm rendering, asynchronous send/resize, transport rejection, oversized output and disconnect during an in-flight open. Documentation guard passed with canonical manifests restored. No live transport activation.

Terminal wire continuation (TYP-01 / ACT-04): add the ATV4 ordered binary frame codec with a 33-byte fixed header (magic, admitted lease nonce, per-direction sequence, kind, bounded length). Input, resize and close travel to the connector; output and closed travel to Bridge. Invalid, wrong-session, replayed, out-of-direction, oversized, partial and trailing frames fail closed. The Rust TerminalSession adapter derives its wire identity from the admitted PTY lease, preserves short writes and ordered resizes with a 64 KiB/128-event pending limit, and checks fresh trusted authority on receive and poll. Local EOF or close is not independent proof of execution closure. This is an internal candidate for a qualified authenticated transport; no network listener, new grant, browser shell activation or database change.

The browser-side ATV4 codec and packet-channel binding use the identical header/nonce/sequence rules and reject malformed or replayed output. The adapter exposes xterm's asynchronous send/resize/close contract without selecting a network endpoint or creating authorization. Asset staging includes terminal-wire.mjs in the reproducible manifest.

ATV4 qualification: Ubuntu 24 offline locked connector test build using the canonical pinned local engine substitution; four native tests passed under arcumv4agent after staging in an accessible private fixture directory (initial staging failed with exit 126). Four standalone Rust wire tests, Node terminal packet, File Manager and Bridge regressions, two identical pinned asset manifests and the documentation guard passed. Cargo manifests were restored byte-for-byte. No live execution route was enabled.

Terminal disconnect hardening: the browser packet adapter bounds outstanding sends to five seconds, cancels pending work on disconnect, and closes the underlying channel immediately rather than awaiting an unresponsive peer. Explicit peer Close on the Rust PTY session discards queued work, closes the PTY and permits exactly one empty Closed notice; this is not independently signed job closure evidence and cannot release authority slots. No new listener, grant, or wire version.

Terminal disconnect batch verification: all four native connector tests passed under unprivileged arcumv4agent after rebuilding the stale shared domain artifact. Node packet deadline, stalled send cancellation, synchronous transport exception, File Manager helper and Bridge read regressions passed. No live shell or authority activation.

Terminal Unix stream integration (TYP-01 / ACT-04): the Rust connector can now pump the existing ATV4 session over an already connected local Unix stream, with a trusted non-root kernel peer UID, bounded fragmented frames, one outbound frame, five-second partial-frame/write deadlines, and authority checks on every active step including backpressure. Failure, EOF and revocation close the PTY and socket; a local close notice never releases an authority slot. The deployment caller still must supply current authority, qualified admission, scheduling and independent closure evidence. No public TCP or browser execution listener, grant, or new protocol version.

Unix stream qualification: Rust offline locked connector test build passed against the pinned local engine; all four native tests passed under arcumv4agent, including fragmented Unix socket input, actual PTY output and idle revocation. The stale shared Cargo domain artifact initially failed compilation and was rebuilt; no engine or manifest change.

Terminal supervision (ACT-04): a scheduled step can load fresh trusted authority and time through a bounded provider. A provider error closes the real PTY and Unix stream without retry or reuse of stale authority. Local closure immediately releases the socket descriptor and clears pending frame state even when the driver is retained. Non-root connector qualification passed all four tests, including actual PTY output, authority-provider timeout, peer EOF and no further authority lookup after closure. No new public listener, wire version, grant, or independently verified job closure is introduced.

File Manager small-file mutation batch (TYP-01, MAPT-024/026/050): FileReplace discriminator 11 binds exact relative path, old digest, new length and digest; FileRemove discriminator 12 binds exact path and old digest. Both require exact independently qualified FilesWrite grants and signed dispatch, and only operate on connector-owned 0600 single-link regular files without extended attributes, at most 2048 bytes, under exclusively managed private roots. Replacement is atomic with a freshly checked prior inode and content; delete is explicit and never recursive. All native mutations cooperate through a nonblocking root flock; external same-UID writers remain prohibited. Stale content, symlinks, hard links, unsupported metadata, oversized payloads, lock contention and expiry fail closed. No automatic retries, no broad host filesystem, no change to live activation. The browser exposes Edit text and Delete file only with candidate operation grants and a bounded preview; deletion requires confirmation. A successful mutation with a failed listing refresh is reported separately.

Native exact-key authority reads (MAPT-021/024/026/050): NativeRows::read uses one bounded unique-key Match with all six projected columns, instead of separate Locate and Read requests. The result must contain zero or one row; duplicate matches, reserved or unallocated row addresses, zero native revisions, incorrect key, owner, kind or typed revision fail closed. Callers retain native fence recheck/CAS and no mutation is automatically retried. No schema, wire, authority or SSDB pin change. This reduces native proof and audit requests for exact-key lookups; it does not increase the engine's finite audit capacity.

File Manager read and transport hardening (TYP-01, MAPT-024/026/050): bounded Rust file reads fill the exact available range from the pinned regular single-link inode and recheck identity, size, nanosecond modification/change metadata before and after I/O. Concurrent detected changes fail closed; no cross-operation file snapshot is implied. Deferred Unix peer exchanges share one monotonic deadline across all reads and writes; timeout or non-interrupted I/O failure discards the socket and cannot reconnect or replay the claimed dispatch. Browser create, upload, move, edit and delete distinguish confirmed mutation from subsequent listing failure and discard stale selection/entries; upload holds the existing operation slot while reading local input. No protocol, grant, engine pin, runtime activation or public installer change.

Bridge startup combines current member Ship mode and own grant projection in GET /v4/ship/bootstrap under one fresh native snapshot and final fence. The browser no longer issues two overlapping-purpose reads for this startup data. Account and grant expiry are checked before disclosure. Existing individual routes remain available; Inventory and every execution request independently revalidate authority. No permission, engine pin, schema, or execution activation change.

File authority channel hardening (MAPT-024/026/050): integrate the separately developed read-only attestor framing into the current connector. The Linux worker and attestor verify the configured kernel UID and exact PID before exchanging a one-shot bounded proof request. A single monotonic exchange deadline covers fragmented input and response; errors close the channel without replay. The proof is still independently signed and verified against the exact native claim. No new live listener, grant, root access, write authorization, engine pin or installer behavior. The production runtime still requires separate signer/observer custody and deployment qualification. Current non-root connector regression: 9/9 passed, including five channel denial/deadline tests, actual private-file operations and PTY revocation. The build reused the existing locked Rust dependency artifacts; no end-to-end remote attestor deployment was performed.

Scoped File Manager transport and expiry candidate: trusted deployment supplies the exact nonzero worker PID with fresh authority material; the deferred connection checks both the configured kernel UID and supplied PID before sending any bytes. Expired account or visibility is rejected before opening the file runtime; expired leases are rejected before signing and again after binding the independent observer, before dispatch. Added a non-root real-socket regression for same-UID wrong-PID rejection, zero delivered bytes and no retry. Workspace cargo check (locked offline, pinned local SSDB client substitution) and pre-change documentation/format checks passed. New socket regression qualification is pending. No deployed runtime activation, grant, schema, installer or SSDB pin change.

Scoped transport qualification: locked offline workspace check passed; standard control suite 55 passed, 2 non-root socket tests excluded. All five peer-channel tests then passed together under the non-root connector account, including same-UID wrong-PID rejection with zero delivered bytes and no reconnect. Canonical Cargo manifests restored byte-for-byte. No live execution activation or engine change.

Enrollment HTTP response hardening: the Rust agent requires the exact HTTPS success status (200 with a nonempty claim receipt or 204 with an empty observation response), refuses redirects and malformed/oversized responses, and distinguishes 403, 409, 429 and 503 without logging server bodies or tokens. No retry, authority, schema, SSDB pin or deployment change. Ubuntu VPS locked offline connector binary tests: 3 passed using the pinned local client; canonical manifests restored. Actual observation recovery and live execution remain unqualified.

The Server File Manager browser panel pauses after five minutes without keyboard, click, or input activity. It clears cached file content and presents a Reopen File Manager action that reloads current workspace authority. Idle pause waits for an in-flight file operation to settle. This behavior controls the browser panel and leaves device activation and credential expiry under native authority.

The Inventory resource inspector can refresh the signed-in member’s existing operation history without reloading the Ship. A newer refresh cancels the preceding request, and a failed refresh leaves the prior rows visible with an error. This view shows the member’s own native job summaries for the selected resource.

Mini Horizon integration begins with the native `arcum-infra::v1` contracts and explicit V4 File Manager provider selection. The separate [integration register](../docs/MINI-HORIZON-INTEGRATION.md) records reviewed source revisions and the new milestones. The canonical Terminal acceptance gates remain in force.

The next Mini Horizon compatibility batch routes the existing signed enrollment claim and authorized workspace telemetry read through the v1 infrastructure contracts. Native SSDB still verifies the one-time claim and signed observations. Bridge requires the exact currently authorized device and generation before displaying telemetry. No remote transport was activated.

The native File Manager compatibility path uses one fenced lookup for the member and workspace at each boundary. It verifies the original resource, connector, generation, tool version and authority again after execution, including expiry elapsed during the final lookup, before returning file bytes.

Inventory module browser continuation (TYP-01, MAPT-005/006): the Server inspector now exposes module tabs only for the exact registered type/version, clears stale module metadata on selection changes and falls back to Overview for unsupported tabs. Server category filtering remains unchanged. The separate lab copy at /data/arcum-lab/arcum-continuation.i5fWNT passed all three JavaScript suites, the disposable Chromium File Manager/xterm UI test (before the module-only patch), the new real Bridge DOM inventory fixture (after the patch), and the documentation guard. Both browser runs exited 0. The inventory fixture accepts only reads and uses synthetic authorized projections; no native remote execution was qualified. Latest native HTTP File Manager 403 remains open; no deployment, permission, schema, engine pin or gate status changed.

Embedded Mini Horizon composition probe: actual pinned upstream SDK dependency closure plus Terminal arcum-infra compiled offline in /data/arcum-lab/mini-horizon-embedded.llvqvb; all 29 tests passed, including two cross-crate standalone isolation and fail-closed provider regressions. Reproduction fixture checks 22 upstream blob pins. No ANP session, AMF live engine, ZERO execution, network transport, production activation or new acceptance gate closure. Separate uncompiled single-fence File Manager admission candidate retained at /data/arcum-lab/arcum-native-admission.IznUKv/source with manifests restored after stopping dependency compilation; native HTTP 403 remains unresolved. See the Mini Horizon integration register for evidence.

## Bulk native admission candidate (2026-12-07)

Stage the previously retained File Manager authority optimization as an explicitly unqualified development candidate. Read policy and active generation against the same native snapshot; time freshness begins after the checked read; a trusted signer callback signs only the exact current fenced authority. Recheck expiry and preserve the existing lease ceiling and atomic native nonce/job/slot CAS. The mapper live regression now exercises signer refusal without admission followed by fresh signed admission. No permission expansion, automatic operation retry, public listener or deployed service change. The earlier compile attempt was terminated under I/O contention, so these six source/test files are not verified. `docs/reference/bulk-test-queue.json` records consolidated pending checks including the previously failing native File Manager HTTP regression; no gate changes.

## Bulk observation freshness (2026-12-07)

The Bridge now expires its signed observation display at the earliest of sample freshness, visibility and enrollment deadlines. Expired observations are no longer labeled live. Local timers and visibility changes re-render without additional native requests, so this does not add SSDB ledger load. Manual refresh retains exact resource and tab and refuses a stale view. The exact embedded helper passed local Node boundary tests. Integrated Bridge VM/Chromium and native File Manager checks remain deferred in the bulk queue. No permission, native engine or deployment change.

Bulk UI verification: exact product blobs from 6ef47b8 passed the complete Bridge read/VM test (six reported regression groups). A new disposable Chromium scenario loaded a signed observation, advanced browser time by 121 seconds and proved that the observation was cleared and no additional native request was emitted. Both Chromium runs exited 0; the latter includes the regression committed with this checkpoint. Node syntax check passed. Native execution, storage and deployment gates are unchanged.

The next File Manager batch adds a bounded browser request, restores the idle timer after a timeout, and rechecks account and visibility expiry after opening a native channel. Regression and native qualification checks remain in the bulk queue.

The local File Manager listener now bounds concurrent native file operations to four. The pending queue tracks saturation and client-disconnect qualification.

The File Manager copy candidate reuses the native signed operation pipeline to read from one resource and create on a second resource in the same Ship. The native qualification queue tracks authority, file size, destination conflicts and uncertain outcomes.

File Manager now opens a destination picker for cross-resource copy from the toolbar or a file row context click. Browser qualification remains queued.

Parallel observation freshness candidate: shared age and clock-skew validation at ingress, publication after native verification, eviction and projection; CPU delta never crosses Ship identity. Regression T4-P01 queued; actual native delayed-verification and full suite remain pending. No new acceptance gate or deployment.

Signed telemetry publication compares generation and timestamp again while holding the cache lock. A slower native authority lookup can no longer replace a newer published sample. Qualification remains queued.

Successful cross-resource copies return both native job IDs for operation-history correlation. Native qualification is queued.

The connector now supports signed, identity-conditional removal as a prerequisite for cross-resource moves. The workflow and native qualification remain pending.

The cross-resource move HTTP candidate composes signed stat, read, create and identity-conditional removal. Browser wiring and native qualification remain pending.

The transfer picker now supports the move candidate and distinguishes confirmed removal from partial success. Browser and native qualification remain queued.

The Arcum Terminal 4.2.0 laboratory installer supports signed format 2 bundles. The signed manifest records the product version and full source commit, and the installer can require an exact version before staging. Existing format 1 bundles remain compatible when no version is requested. This change qualifies fresh-prefix staging only.


Versioned release restart binding: signed bundle verification, staging and native lab/Bridge launch accept `--expect-source-revision SOURCE_SHA` alongside `--expect-version`. Fresh native laboratory state records the SHA-256 of the authenticated manifest in a private `release.json`; restart checks that exact binding before starting the engine. Existing unversioned laboratory state without a binding retains legacy behavior; versioned bundles cannot implicitly adopt it. No migration or production activation is implied.

Release binding verification on the isolated Ubuntu server (srv22075): the authenticated real 4.2.0 bundle from source 809c68201841138e1d9e79d827fd0cee4ef90ba0 was staged with the exact revision pin. Fresh native SSDB provisioning succeeded; two Bridge restarts returned HTTP 200 and shut down cleanly; an intentionally mismatched disposable release record was refused before listener startup. See `checkpoints/evidence/release-state-binding/README.md`. This evidence does not qualify the latest bulk native runtime, upgrades, or production activation.


Shellway telemetry cache isolation: extract the bounded publication cache used by native signed observation ingress and projection. Key records by exact Ship and resource; require the current connector and generation on projection and for CPU deltas. Recheck age/skew and monotonic ordering at publication under the cache lock. Four standalone Rust 1.89 cache tests passed on srv22075 (expiry during verification, late result/rotation, identical resource IDs across Ships, and capacity/eviction). The full native and workspace qualification remain open; no new grant, route, engine pin or production activation.
Shellway File Manager browser qualification: on srv22075 in isolated `/data/arcum-lab/shellway-transfer-q`, actual modified server-files.js and a disposable Chromium HTTP fixture passed copy, context cancellation, destination denial, exact grants, partial and confirmed move, malformed receipt, submitted timeout with no replay, one listing refresh and missing move grants. Submitted uncertainty now closes the picker and clears stale entries until manual refresh. Node helper regression and syntax checks passed. The expanded fixture initially failed on an incorrect selector and then an overbroad shortened test deadline; both were corrected and the full expanded fixture exited 0. No native transport, production deployment, engine pin or canonical acceptance gate change.

Shellway integration validation: staged the branch's relevant UI and documentation inputs over the isolated lab source, restored canonical Cargo manifests, and refreshed the exact committed browser test assets after detecting an older local helper fixture. Documentation guard, all three Node regression suites, transfer Chromium fixture, existing full File Manager/xterm Chromium fixture, and Inventory/monitoring Chromium fixture exited 0. Expected scripted HTTP 409/503 failure cases were exercised. No fresh Rust build or native remote test is implied by this UI/documentation validation. Logs under `/data/arcum-lab/shellway-transfer-q/`.

Combined Shellway integration: merge the telemetry cache and File Manager transfer browser qualification on the integrated V4 baseline; preserve both branch histories. Documentation guard, Node helper/Bridge/ATV4 regressions and disposable transfer Chromium fixture passed in the isolated combined checkout. No production activation or new acceptance gate closure.

Shellway cross-resource move destination fence: recheck the original destination authority after source-removal authorization and immediately before attempting source removal. Denial, expiry, binding change or unavailable native authority prevents removal; existing post-removal destination validation remains. Focused extracted Rust regression against the existing Axum library passed on srv22075 (all four denial statuses, successful ordering and unconfirmed removal); the pre-change documentation guard passed. This is not atomic cross-host transfer or native HTTP qualification. Isolated lab `/data/arcum-lab/independent-move-guard-c805d396`. Full control build and native move workflow qualification are not claimed by this record.

Shellway native write-attestation batch (MAPT-024/026/050): separate opt-in member FilesWrite snapshot for the five bounded filesystem mutations, exact enrolled worker public key and exact native claimed dispatch/slot/grant. Existing read snapshot and read-only proof service continue to reject mutations. Independent write attestor pins exact Ship, Server, connector/generation, grant, tool and operation; AFP1 private frame kinds 3/4 separate write from existing read 1/2, with same kernel UID/PID and bounded one-shot exchange. Added native mapper fixture for write claim, wrong worker key, forged/substituted dispatch and cancellation plus connector scope/framing regressions. No network listener, automatic grant, production activation or wire downgrade. On srv22075 locked offline control lib check for the move guard passed, then locked offline all-targets check for store, connector and control with store/live and connector/live passed in 67 seconds (pinned libssdb local substitution, canonical manifests restored). Native execution and regression suites not yet claimed. See isolated labs `/data/arcum-lab/independent-move-guard-c805d396` and `/data/arcum-lab/independent-write-attestation-c805d396`.

Native HTTP write fixture: the disposable File Manager runtime provisions a FileCreate-only worker and an independently spawned native write-attestor child, with separate configuration and signer material, mutual exact UID/PID proof-channel authentication, single-use framing and supervised closure of both processes. A signed member write grant and enrolled write ceiling are mandatory. The fixture checks anonymous and wrong-origin refusal, successful HTTP receipt and exact bytes in a disposable file root. Existing read fixture is unchanged in scope. Locked offline live test target check passed on srv22075 (36.04s); actual execution is not yet qualified. Same-UID laboratory isolation is not a production signer-custody boundary. No production change.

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

Fresh native lab installer now pins `observation_master` to the canonical bootstrap Master. The installed 4.2.1 Bridge on srv22073 was updated using its existing private initialization metadata and clean service restart; prior configuration preserved. Health 200, malformed observation 422, unregistered invalid observation 403, formerly 404. Real disposable native bootstrap using signed 4.2.1 binaries confirmed the generated configuration and listener, clean shutdown, and regression unit test passed. No execution authority or account session was created. No positive enrolled observation or remote execution qualified.

Real native SSDB persistent-storage integration regression `native_enrollment_observation_http_flow` passed in 14.96s. On a disposable fresh LOCKED Ship, the public enrollment claim route accepts a signed read-only token claim, reconciles the same signed request, and accepts signed device observations. Authenticated workspace displays generation and CPU delta, rejects tampered/replayed samples, and clears the observation when a replacement token rotates the generation. The old token and retired device are refused. File Manager and terminal stay denied; no execution binding, grant, issuer, or unlocked mode created. Same-host loopback HTTP fixture, not cross-host enrollment, browser, or canonical carrier qualification.

V4-011 source-only pacing acceptance continuation (2026-12-15): three additional regressions authored in shared_pacing.rs for exact sliding-window boundary arithmetic, truncated/extended ledger refusal without reset, and hard-link/symlink alias refusal without changing the original ledger. No runtime behavior, policy, pin, permission or deployment changed. Tests not run: no accessible Rust toolchain or authorized writable app-volume lab found on the connected host. Prior native evidence applies to its tested source, not this new candidate. T4-PACE-SHARED-01, T4-U01, cross-host execution and remaining gates stay open. Mini Horizon follow-on metadata fence candidate 8c6eac00 is not qualified and does not change the existing embedded probe pin. Do not switch providers or open canonical ANP/ZERO. Next builder: verify current exact source in authorized lab, run cargo test --offline --locked -p arcum-store shared_pacing, then existing native HTTP file/terminal/enrollment regressions, durable disk pacing and browser fixture; preserve failures and independent authority receipts. Qualify remote carrier only once Mini/ANP/ZERO upstream gates actually pass. No unnecessary changes, GitHub Actions or unsupported PASS claims.

V4-011 local continuation on a7563bd (Debian 13, Rust 1.93.0, pinned SSDB c2715349). The locked offline release build passed. Workspace tests passed 165 including eight shared pacing checks. Python tests passed 60. Node and Chromium tests passed, including strict xterm styles and byte-for-byte staging. Native Chromium exposed blocked xterm styles. Bridge now issues a per-response style nonce and the native Console fixture verifies applied styles, real non-root PTY output, input echo and disconnect. The first debug native run failed four cases (file listing timeout, HTTP write 503, PTY denial, Console exchange 503). Optimized same-host runs passed these paths and enrollment. No deadlines or authority rules relaxed. Reproduce with scripts/verify-native-bridge.sh and docs/DEVELOPER-REFERENCE.md. Next verify on durable attached storage and supported Ubuntu versions. Keep independent terminal closure, T4-PACE-SHARED-01, T4-U01 and upstream carrier gates open. No deployment or remote execution.

V4-011 local storage and lifecycle follow-up on 3da81f6. The original compatibility live migration test failed at locate during bulk writes (exit 101). Directory now shares per-caller proof pacing with ShipAuthorityReader and rejects handles whose connection switches callers. The real SSDB migration, restart, backup, restore and reconnect test passed with process-local and Linux shared pacing. Upgrade journal copies now use private deployment-specific paths and reject unsupported entries. A native journal test verified two same-version requests preserve separate original bytes and a linked entry fails closed. The journal still does not apply releases or restore the tree. Run scripts/verify-ssdb.sh, scripts/verify-native-bridge.sh and the signed native restart fixture against this candidate. Debian overlay evidence cannot close Ubuntu, independent-host, durable attached storage or production gates.

Local candidate c7a174cb9431f29af47f4c6f27057bca42d7274a passed the locked workspace (167), five separately selected unprivileged unit tests, scripts/verify-ssdb.sh (14 live cases plus workspace), scripts/verify-native-bridge.sh (5 native cases and 1 separately selected Chromium Console), all-target live check, Node and browser suites, and 60 Python tests. A signed six-binary 0.1.0 lab bundle with a disposable key passed tests/native_release_smoke.py including fresh native initialization, wrong-source and wrong-state refusal, and two clean restarts. The initial four debug native failures remain recorded. No production signing, deployment or Ubuntu qualification. Continue with the remaining bulk queue and dedicated durable-storage and independent-host gates.

V4-011 local acceptance expansion on 8712b81. Added signed delete compatibility checks, delayed observation rejection, four-slot saturation and same-Ship copy through two enrolled devices. Run the serial Linux Bridge script, workspace tests and claimed file-write authority test listed in the bulk queue. Keep cross-resource move, remote custody and Ubuntu qualification open.

V4-011 File Manager follow-up on a034896. Render the validated byte count for copy and move receipts. Repeat the Chromium picker fixture and rebuild the embedded Bridge assets with the locked workspace release build. The scripted picker and enrolled HTTP checks cover separate layers.

V4-011 browser regression on 36d19dc. Retain the discarded create and transfer forms in Chromium, refresh the listing after an uncertain response and dispatch a delayed submit on each old form. No new request may reach the file or workspace endpoints. Run npm run test:browser in ui/server-components.

V4-011 move acceptance on f8a1137. Extended the same-Ship fixture with an enrolled source write ceiling, separate remove grant and exact operation pins. Exercise confirmed removal, replacement after copy, collision on manual replay, uncertain destination closure and revocation. Repeat the native copy case to check shared fixture setup. The provider's single-request sequencing is specific to the lab.

The first combined move scenarios failed twice with HTTP 403 after an intentional collision, before exercising an unconfirmed destination. Run that case on a fresh Ship. A concurrent copy run also failed reading history. The serial rerun samples pending job state once a second. Added a Linux process restart check for a full caller ledger. Keep the original failures in the acceptance record.

V4-011 local terminal proof follow-up on 4a1f14c. The new non-root PTY case pins a separate child process and exchanges fresh AFP1 terminal requests over Unix sockets. It terminates the child after echo and requires the next proof attempt to fail. No remote carrier, independent job completion or production signing is implied.

V4-011 local acceptance through 72f3febb9d632049fcdfe10f5d8b5353cda9c9fe. The signed lab bundle is from 36d19dca142016643e954712c0a00ae9b35016db. That source passed the serial release workspace with all three live features (190 top-level tests, child runs excluded). Five unprivileged tests and Chromium Console passed separately. Node and Chromium exercised byte counts, timeout and stale transfers. Follow-up tests passed detached form refusal, 170 default workspace cases, nine shared pacing checks, same-account native HTTP write, confirmed and uncertain moves, revocation, copy after disconnect and separate-process AFP1 proof loss. The original native PTY cancellation case also passed. Final live all-target compilation, 60 Python tests and documentation checks passed. Initial capacity recovery, history retrieval and move failures remain recorded.

Five bulk checks remain open. T4-W03 still needs protected independent custody beyond a shared account. T4-B08, T4-TAT02, T4-U01 and T4-CONSOLE-HTTP-01 need qualified remote transport or cross-host runtime evidence. Continue with independent provisioning and upstream ANP/ZERO qualification before remote claims. No full milestone closure, deployment or production activation.

V4-011 on d603c39. The native worker and proof fixtures now provision role-specific material through one-shot pipes. Run the serial native suite for T4-W03. Embedded discovery passed all 31 offline tests with 22 blobs from cfbad5e10c7d11fd76cd066be84399ae1c7bc3d3. The current upstream CP-012 still describes laboratory qualification only. Do not promote local discovery to execution authority.

V4-011 Console process isolation on f0c55b2. Replaced the in-thread Console fixture with a supervised PTY worker and a separate native AFP1 proof process. Verify both HTTP and Chromium Console close paths against native job history. Require the local worker to exit successfully while the signed dispatch claim stays open. T4-CONSOLE-HTTP-01 still requires qualified cross-host transport and independent remote closure.

Local verification through 5fab6ec. The first compile of the separate-process Console still referenced the removed private seed field. Both focused builds exited 101 before execution. The corrected worker uses only the provisioned public key. All-target live check, 170 default workspace tests and the focused HTTP claim check passed. The serial native suite ran ten primary cases at f0c55b2. Its separately selected Chromium Console case used 5fab6ec and passed worker exit and native DispatchClaimed checks. Embedded discovery passed 31 tests. Neither this split run nor a local process exit qualifies a remote deployment. Five bulk checks remain open. Next require independent custody and qualified upstream transport before remote acceptance.

V4-011 Console abandonment work on 7587131. The original HTTP handler left the local session alive after a disconnected native poll. The new fixture timed out waiting 20 seconds for worker shutdown on the original implementation (exit 101). Arm local cancellation after credential validation and recheck the session after the blocking exchange. Run the focused T4-TAT02 disconnect case, regular HTTP, Chromium Console, workspace tests and the signed lab restart check. Proxy-specific disconnect propagation and independent remote job closure remain separate qualifications.

The first post-change test assumed a different credential would always see 403 while the lock was held. That assertion failed (exit 101). The corrected probe requires 403 before the pending exchange, allows only 403 while waiting, and must observe 409 for a removed session before releasing the ledger. It sends no additional authorized exchange until shutdown is confirmed.

V4-011 local candidate 0c077f979e70570028557535ffc3d7f465b3a2d7 passed two fresh abandoned-exchange runs, normal HTTP and Chromium Console with separate worker and attestor, 170 default workspace tests and live all-target compilation. The signed local six-binary 0.1.0 release passed the mismatched source and state checks and two clean restarts. Dropping the handler removed the session before releasing the pacing lock. The local worker exited and the native claim remained open for reconciliation. Preserve all five pending checks including external proxy behavior, cross-host identity, custody and qualified remote closure. No deployment.

V4-011 M08 local recovery on 3d75bdf. Added native_recovery.py for offline paired SSDB exports and isolated restore checks using a signed versioned stage. Run the expanded native_release_smoke.py and the installer tests for T4-M08-RECOVERY. The original engine keys and matching generation are still required. Restored directories are not attached or activated. No production migration, loss-of-engine recovery or full M08 qualification.

M08 recovery verification at 812414a against the signed 0c077f9 lab binaries. All 67 Python tests passed. The extracted recovery kit passed its seven focused checks and a fresh signed native smoke run. Backup refused a running supervisor and an existing destination. Tampering with the second export prevented either restore. Both restored apps matched the original storage identities, profiles and limits with incremented epochs. Original connections, sessions and routes stayed unchanged and the second Bridge start returned HTTP 200. Recovery still needs original engine custody. The isolated restores were not reconnected. No full lifecycle gate closure.

V4-011 M08 restored row verification on 9a083e4. Initial smoke attempt failed to compile because native row buffers use Zeroizing. The revised test compares them in place. A second attempt exposed SSDB reconnect advancing the policy epoch of existing applications. Never use reconnect on the original lab state for inspection. The smoke test now uses a separate new engine and requires explicit stale-route denial before reading bootstrap data. The operator restore-check remains offline and disconnected. Run T4-M08-READBACK, ordinary packaged smoke, Python tests and the live all-target check.

Local 72fefd3 verified with signed lab binaries 0c077f9. Restored records and versions matched all five authority rows and the commercial fence in a second disposable engine. Old policy epoch descriptors and crossed app descriptors returned Denied. The first engine retained its route and session files, passed authenticated LOCKED Master and order views on both starts and refused the revoked credential. Extracted toolkit smoke, 67 Python tests, 170 default workspace tests, live all-target compilation and documentation guards passed. Full-state recovery, deployment and the five remaining bulk checks stay open.

## Bridge history refresh

Bridge clears the Ship header on bootstrap failure. A failed operation history refresh clears both history views and shows an unavailable Server count until a successful read. An empty history shows zero active jobs.
Local regression and bundle verification pending under T4-HISTORY-11. Remote qualification remains open.

### T4-HISTORY-11 local evidence at 60f7543c8fb263975fb64a4ebdd80c7cc388c10b

Passed UI tests including scripted Chromium denial and recovery, the native Chromium Console flow, 170 default workspace tests, live all-target compilation, 67 Python tests and release binary compilation. Verified the signed local archive after extraction, two authenticated restarts and separate disposable SSDB readback. See the bulk queue for per-check logs. The five transport and custody checks remain open. Continue M07 with Administration UI scope and accessibility checks. No production activation or remote qualification.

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


### T4-CONSOLE-HTTP-01 repeated native acceptance fixture

Extended the existing real native Chromium fixture with an opt-in 20-cycle
same-member, same-resource, same-RACK synthetic /bin/cat open/input/echo/close
run (no new product operations or authority). Reports exact clean tracked
source revision/tree, fixture/engine/Chromium executable SHA-256 values,
monotonic open/input/close times, Console HTTP status/transport failures,
actual supervised local worker shutdown and per-cycle apparent/allocated
named regular-file bytes. Explicit local lab thresholds: below 1 s visible
echo, 20 consecutive cycles, all successful Console HTTP exchanges, no
403/409, and both byte metrics at most 64 MiB growth / 256 MiB absolute.
Measurements are not engine logical bytes or production limits. The existing
independent observer returns false; native slots are never forced free or
increased. Partial or failed browser results remain visible; native claimed
jobs are read separately and the opt-in full gate deliberately fails until
qualified closure is supplied. No simulated closure or claim of command
execution latency.

All eight Node suites passed, including pure acceptance checks for slow,
incomplete, refused, duplicate and unobserved results. The optimized locked
offline Rust 1.89 live test target compiled, then the isolated named-file
storage/budget regression passed without a listener. Native repeated browser
run NOT EXECUTED. Existing one-cycle Chromium evidence unchanged; no 20-cycle,
slot recovery, cross-host, signed release or production qualification.


### T4-M07-NATIVE-LIFETIME abandoned Console open and Inventory read emission

Baseline deterministic tests reproduced two native lifecycle omissions:
aborting an HTTP task while its blocking Terminal open was held returned
one local semaphore permit before the open completed (expected zero; exit
101), and a native Inventory display projection still returned data at
its exact visibility grant expiry (exit 101). The actual Console handler
now transfers the existing local permit into the blocking task and
returns a Session-first ordered result, so abandoned completion drops the
local Session before releasing its permit. Errors still propagate and
unwind the same permit. The existing local eight-session cap, native
admission and durable claim semantics are unchanged. This is not native
worker closure or lease release.

The exact grant-filtered Inventory projection retains its start time and
visibility expiry from the same native read set, with the existing RACK
fence recheck after resource/edge projection. The actual HTTP handler
samples time after the blocking task returns: expired account stays 401,
expired visibility or a clock moving backward produces existing 409 with
no resource data. No additional storage request, broad read, cache,
grant, schema or response shape. Existing deterministic store read
signatures remain intact. The native mapper test now explicitly checks
the retained exact resource/edge/fence/Ship projection just before expiry
and the refusal at expiry.

Final grouped locked offline Rust 1.89 optimized workspace library tests:
172 passed, three existing ignored, four known socket-bound cases filtered.
Both baseline failures now pass and the successful/denied open permit
transfer test passes. Actual native mapper live target compiled with
`--no-run` (2.54 s final rebuild). Actual optimized Operations executable
built; SHA-256 `07c65babc9e81dfdfeb757a0836f5c2c829693f7d0dbc8651a970790bb48f27c`.
Documentation and whitespace guards passed. Native authenticated mapper,
real HTTP cancellation under native blocking open, independent closure,
20-cycle Chromium, and all previous deployment/qualification gates remain
open; no listener, browser, live data or production changes in this batch.


### T4-M07-INVENTORY-DISPLAY-LIFETIME selected visibility and module responses

Three actual renderer baseline regressions failed (exit 1): at exact
InventoryRead expiry the old view/card and selected grant remained
visible; a delayed File Manager response left six stale controls; a
delayed HTTP Console exchange emitted an extra output chunk after the
enclosing scope ceased to be current. Bridge now retains only valid
exact InventoryRead grant IDs and positive bootstrap expiry deadlines,
and binds each Inventory request, display and derived workspace to its
captured selected scope. Scheduled expiry, browser resume, navigation,
resource selection and delayed replies refuse expired or superseded
views. Selected expiry clears resource cards, type/relationship lists,
derived counts, workspace, menu and stale renewal choices, aborts
display work and does not auto-select or query a surviving grant.
A current sibling remains explicitly selectable; expiry of another
sibling preserves the current view. Long deadlines checkpoint at the
platform timer limit.

The existing File Manager and Console mounts check the enclosing view
at asynchronous boundaries. File Manager refuses a new read or
returned body after the view ceases to be current; detached controls
cannot issue another read. Console checks scope and native session
deadline before and after exchange, drops stale output and queued input
and uses the existing single best-effort local close for a known late
session without readiness exchange. No extra inventory polling, replay,
new authority, native concurrency/lease change, schema, route or wire
change. Existing independently admitted writes remain subject to their
native checks and uncertain outcomes; client disposal is not proof of
server-side cancellation, grant revocation or worker closure.

All eight Node suites passed, including scheduled/resume expiry,
preserved current sibling, explicit survivor selection, malformed
bootstrap deadlines, long-timer checkpoint, cancellation-ignoring late
Inventory/workspace replies, detached action refusal, delayed file body
and Console input/open race. All eight staged Console asset digests
matched. Actual locked offline Rust 1.89 optimized Operations binary
built in 39.51 s, SHA-256
`1e17142c443c7648c1becec4f4b799256f9eb66c1aca5af9d52e28696b276c95`.
Documentation and whitespace guards passed. Real authenticated browser,
native cancellation/worker exit and independent closure, twenty-cycle
Console and cross-host gates remain open. No listener, production or live
state change.


### T4-M08-PAIR-CONSISTENCY observed stopped source and export drift

The actual pinned c2715349 offline fixture reproduced a false-success
paired backup: after the first native export returned, a legitimate
native commercial table creation changed the captured source catalogue.
The baseline still published a successful backup digest over the
obsolete source scope (exit 1 for the regression). The recovery
supervisor now verifies both original exact app metadata scopes and
opaque committed-root fingerprints before and after each native
export/restore, and again before backup manifest publication. The
transient root hash is not a decoded generation or authority. Completed
export fingerprints must agree with the final set, and unexpected
output files prevent the successful manifest. During restore, the
complete externally digest-bound backup is rechecked after each
native return, before proceeding to the second or returning the pair.
Observed changes, replacement or aliasing of named private files are
refused; partial isolated files remain for inspection. The format-1
manifest, native engine authentication, original keys, recovery epoch,
existing native catalogue verification and no-activation rules are
unchanged. No atomic cross-App backup, arbitrary writer protection or
loss-of-engine recovery is implied. All writers must still be stopped.

Final Python suite: 79 passed (19 focused recovery cases), including
opaque-root change without metadata change, stale epoch before
destination creation, changed completed export, unexpected output,
changed input during restore, and named-file replacement. Actual
offline fixture passed on the verified exact pinned native SSDB binary
SHA-256 `8a42010b752c8963d49d4a7069c51c1c374744d5c09618541c595cc357ce3d52`:
stable true native export/restore pair, damaged restored catalogue
refused; actual native table creation between exports stopped before the
second export with no manifest; another newly provisioned disposable
engine performed actual native table creation between restores and
stopped before the second, retained first isolated restore and original
backup digest. No native listener, reconnect, row/authorization readback,
signed release, production data or deployment. Rust implementation was
unchanged; the actual pinned prebuilt engine was exercised rather than
claiming a new build. Documentation and whitespace guards passed.


### T4-M08-ROLLBACK-NAMESPACE retained original cannot be an update target

Two baseline actual inert-file updater tests failed (exit 101). After
stage_file on the original application file, a second stage directed at
the generated `.arcum-prev` path returned success, replaced the sole
retained original with unrelated bytes and poisoned subsequent restore of
the legitimate original path. Likewise restore_file accepted a retained
rollback path with an existing nested artifact and replaced the retained
original. The shared actual target validator now reserves every relative
component ending exactly in the updater-owned `.arcum-prev` suffix,
before any copy or replacement. The internal derived rollback path for
the legitimate original remains available. Unexpected historical nested
artifacts are preserved for operator reconciliation, not deleted or
silently accepted. Nearby ordinary names still stage and restore
normally; a whole-tree backup continues to copy the retained rollback
rather than discarding it. No signature, release version, API response
shape, recovery format, native authority or production activation change.
The existing exclusive trusted-root and separate audit constraints remain.

Optimized locked offline Rust 1.89 updater suite: 11 passed, one known
socket-bound case filtered. Both baseline failures now pass, along with
the reserved-directory/ordinary-nearby-name and actual retained backup
test, and the existing signature/tampering/version synthetic tests.
Actual optimized Operations and Administration executables built in
40.14 s, SHA-256 respectively
`dca1cc9f4a0ea326d37ac89b0a39022b320074b751b207a3c897b8ee5a9217e8` and
`1cfb908530e9641dc0a96895dd6dea58b23f4be8df2f955971d351c28723888a`.
Documentation and whitespace guards passed. No actual native signed
installation, authorized operator stage/rollback entrypoint, durable
audit, native browser, remote or production qualification was performed
in this batch.


### T4-CONSOLE-HTTP-01 ordered repeated-fixture echo observation

The original repeated Chromium acceptance fixture required its fixed
`arcum-pty-cycle-NN` marker to occur inside one successful native
exchange body. The baseline pure test failed (exit 1) on the valid
ordered chunks `arcum-pty` followed by `-cycle-01`; a complete
rendered echo could therefore be falsely rejected by the harness.
The fixture now observes exact current-cycle/session successful POST
exchange responses in their response-event order (serialized
asynchronous body reads). It copies at most marker-length-minus-one
bytes of carry, bounds pending observations to 128 and each response
to the existing 32768-byte limit, rejects malformed/closed data,
resets on unrelated sessions and disposes at the cycle boundary.
No request body or session value is printed. The actual xterm marker
must still render, and all existing timing, HTTP status, storage,
local worker-exit and independent closure checks remain. No production
transport, polling, native authority, slot or output limit change.

All eight existing Node suites passed. The actual watcher is tested
with every intra-marker split, one-byte chunks, a full bounded
nonmatching frame, out-of-order body readiness observed in correct
event order, exact session/cycle separation, disposal of pending
bodies, timeout, bounded observations, post-data fallback and
malformed/closed response refusal. Browser script syntax and
documentation/whitespace guards passed. No actual Chromium, listener,
native echo timing, 20-cycle qualification or independent worker
closure run. Fixed /bin/cat echo remains synthetic, not shell
command execution evidence. Rust and production assets are unchanged.


### T4-M07-ADMIN-AUDIT-PAIR exact immutable record/source consistency

Two failure-first production Audit-validation tests failed (exit 101):
the old record projection returned a plausible audit row even when its
required immutable source index was missing or crossed, and accepted
metadata that append would reject (nil source event or actor, zero or
future committed time, zero digest). The actual native Audit read and
existing idempotent append path now require the exact granted
object/subject and revision-1 record, valid committed metadata, and
the exact existing AUDIT_SOURCE index at subject/source event with
revision 1 and identical record ID, under their original Audit RACK
fence. Missing/crossed index, malformed row and native lookup errors
fail closed. Read and idempotent acknowledgement recheck the fence
and already issued exact signed grant after this lookup. No broad
list, new write capability, changed source verification, schema/route
or response shape. The new-append atomic pair remains unchanged.
Consistency of the local immutable pair does not independently prove
the external source event; trusted source-projector qualification
remains pending (MAPT-043/MAPT-072, SCP-08).

Final optimized locked offline Rust 1.89 workspace library tests:
178 passed, three existing ignored, four known socket-bound cases
filtered. Both baseline failures now pass, plus wrong scope/revision
and native lookup failure regression. The existing live test target
with new disposable two-RACK `native_admin_audit_source_pair`
fixture (exact synthetic append/read and idempotent replay, duplicate
source refused without partial projection) compiled with `--no-run`
in 18.14 s. Actual optimized Administration and Operations binaries
built in 4.36 s, SHA-256 respectively
`d83a8256a61e945a2ad88ee014026c51ea0aa743e31235d1696951e77f056ce7`
and `96ff0568c64e9c81f89e15fa7eed126fc07fd5117735752bdb22d4d896fb9427`.
Documentation and whitespace guards passed. Native Audit fixture
execution, real authenticated Administration browser, source-projector
custody, all native worker/remote and release qualification remain
unexecuted. No actual operator signing, listener, live state or
production activation in this batch.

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

On candidate base `8b7ae09bf7a7135cc7a4ef1d8d96c1b177c32a40`,
Rust 1.89.0 locked offline extracted baseline production predicate accepted a
missing decision and an appeal with no retained predecessor (both regressions
failed, exit 101). After fixing the shared existing projection path, all
three focused tests passed and the complete relevant `arcum-store --lib`
suite passed 37/37, no ignored/filtered. Optimized Admin and Operations
binaries built in 37.85s; SHA-256, respectively
`72dec506860face382fea7abe82154cb5e7137a068c2c0537345c8ac97688618` and
`766e95edca61904e4750b942a98abb07980380cc86711e5500a68affe2eb37a2`.
The disposable Platform/Cases native fixture `native_admin_signal_history`
compiled in 20.29s (not executed). It covers record, review, appeal, same
reviewer refusal, independent re-review and exact readback. Qualified native
SSDB execution, authenticated browser, independently supplied source evidence
and appeal receipt custody remain pending; no remote, listener, live state,
release or signing work was performed.
AI work, NOT RELEASE, not independently reviewed by a human specialist.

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

Candidate base `8345cf9061b341f583a9c00f08ea76903fa634ee`, Rust 1.89.0.
Three failure-first regressions of the extracted original production predicate
failed (exit 101): future Directory verification date, cryptographically valid
future measurement and cryptographically valid non-independent reviewer.
The corrected production validators passed all 40 relevant locked offline
`arcum-store --lib` tests including distinct synthetic signatures, tampered
signature refusal and historical expiry positive controls. Existing pinned
Ed25519 is a test-only workspace dependency (no new runtime package). Optimized
locked offline Admin/Operations build finished in 38.80s; SHA-256 respectively
`adb1dc8e87dea70eb1141c4946e4a6d835735c8e3a57ead3a98093115d50bd6c`,
`e736f565e7c5fd256a2255e3943f5bd0becb5972d3c042847158d6261ee16af0`.
Current evidence is decoder-level and actual binaries only. Native protected
Platform/Verification RACK ingestion and current authorized authenticated
browser readback with qualified independent registration and signer roster
remain unexecuted. No real signer material, live state or deployment.
AI work, NOT RELEASE, not independently reviewed by a human specialist.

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

Candidate base `7cfcab1eb7b4a30dc7f22d77136af4a1ca128af7`.
Actual pinned offline SSDB c2715349 fixture executable digest
`8a42010b752c8963d49d4a7069c51c1c374744d5c09618541c595cc357ce3d52`.
The unchanged helper returned false success after two real native restore
commands when the first target catalogue was changed in the disposable test
between its validation and return (exit 1 regression). Corrected
`tests/native_recovery_catalogue_offline.py` passed: stable pair, damaged
first target refusal, changed previously checked target after second command
refusal with both isolated targets preserved, source drift checks, original
backup digest and source catalogues preserved. All 80 installer Python tests
passed, including synthetic root and private key metadata drift (no key
contents inspected). Initial full suite invocation with a long custom HOME
failed only the unrelated mocked native state path-length guard; normal
temporary-directory invocation passed. No Rust source changes or redundant
unchanged binary rebuild. Actual signed stage, reconnect, authenticated
application row readback and real browser remain pending. No listener, live
state, production or signing.
AI work, NOT RELEASE, not independently reviewed by a human specialist.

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

Candidate base `3246e0f8d91bf8d6d33f7a9a45a049b50c922a1a`.
The original offline vendor implementation gave successful publication
when a real second disposable Git commit changed the lock after planning,
and again when it changed the lock during package copy (two regressions
failed, exit 1). Corrected implementation refuses both, with the original
destination absent and staging/locks cleaned; exact Git source and
registry checksum controls pass, including original CRLF lock bytes in
the receipt. All 11 focused vendor tests and all 83 installer Python tests
passed (0 failures). Tests used real disposable Git histories and package
archives, no code from those archives executed. No Rust source or package
compatibility change, no unnecessary unchanged binary rebuild. Full real
pinned engine source import/vendor preparation and locked source build
remain pending; previous binary evidence is not a new qualification.
No service, listener, live state, signing or deployment.
AI work, NOT RELEASE, not independently reviewed by a human specialist.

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

Candidate base `f71df3961c52203e86bda46b5e9035b67d567872`.
Fresh public canonical clone and docs guard passed; original runner
rejected requested build-only mode (exit 2) and its vendor caller still
supplied Paths instead of the new raw lock bytes. Seven actual shell
runner fixture regressions passed: explicit optimized two-command build
sequence without tests or socket-root creation, exact vendor config
acceptance/mismatch refusal, explicit fetch only, failed/missing artifact
refusal, wrong engine pin, original full mode propagating failed unit
test, and real disposable Git commit move after engine step preventing
Terminal build and receipt. All 90 installer Python tests passed.
The fixtures use inert command scripts and ordinary ELF file copies, not
compiled engine/V4 executables. Shell syntax and documentation guard
passed. Real build remains pending: the local computer has no Cargo/Rust
toolchain and the full pinned private SSDB source checkout is unavailable.
No anonymous private clone or source reconstruction. No listener, actual
native/browser qualification, live state, signing or deployment.
AI work, NOT RELEASE, not independently reviewed by a human specialist.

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

Candidate base `f8e2389e36073fdb48da5c4efd59854b8f4c7669`.
Four baseline tests failed because the original CLI required a destination
and rejected --check-cache (exit 2). Corrected diagnostic executed against
real disposable Git revisions and archive fixtures: one valid shared
archive counted once, simultaneous missing/checksum mismatch reported in
sorted order, complete cache explicitly not build-ready, unsafe aliases
and FIFOs refused, conflicting archive keys/checksums and bounded plans
refused, absent cache left absent, oversized and observed archive/source
drift refused. Existing vendor creation remains fail-closed. All 19 vendor
tests and 98 full Python installer tests passed. Actual full source and
cache inventory unavailable locally (the private pinned engine checkout
and Rust compiler remain missing); fixture coverage is not a scan of the
production dependency inputs. No native/browser qualification, network
fetch, key use, real artifact compilation, signing or deployment.
AI work, NOT RELEASE, not independently reviewed by a human specialist.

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

Candidate base `fa1682bc0669fc3b3b9a2ad9c23470476c4181e3`. Actual local
Node v24.24.0. Original shell flow entered inert Cargo despite the fake
unsupported Node fixture (exit 97 and Cargo marker, failure-first
regression exit 1). Corrected flow refused before Cargo/native scratch.
All 11 preflight tests passed with real Node24 module resolution/imports
from disposable synthetic package fixtures: strict Node18/22.12 and
odd/prerelease refusal; exact lock/version/local module path checks;
import and export failures; direct inert ELF mismatch and wrapper
unverified without execution; preflight-only, symlinked entry, normal
wrapper lane and fail-early shell control flow. All eight existing pure
Node suites passed unchanged. The real current checkout has no locked
node_modules; its preflight-only invocation with an inert executable
refused missing local Puppeteer Core before any native stage (exit 2).
No true browser dependency imports, Chromium version/launch, native Cargo,
socket or actual acceptance qualification was exercised. No install,
download, signing, deployment or live state. AI work, NOT RELEASE, not
independently reviewed by a human specialist.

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

Candidate base `a899c29f56b4503cedce8208cbac7fc3ef5a5b26`.
The original shell rejected --receipt (exit 2) so the late supervisor
retention and export-failure exit preservation regressions both failed.
Corrected actual shell with inert Node/Cargo fixture saved a late valid
numbered observation written during the last child invocation, excluded
dummy session/temporary/extra-field data and aliased records, preserved
original failure exit 97 and cleaned the disposable lab. Existing/aliased
destination and concurrent destination appearance refusal, no-overwrite
publication failure, explicit missing/refused identity, duplicate keys,
size/type/enum/budget/alias validation and partial numbered evidence
controls passed. Private mode-0600 output. All eight receipt tests, 106
full Python installer tests and 11 existing Node preflight fixtures passed.
No Rust edits/build, actual native run, browser-cycle stdout retention,
actual closure, signing or production changes. Native repeated browser
and independent worker closure remain unqualified. AI work, NOT RELEASE,
not independently reviewed by a human specialist.

Repeated Console evaluator on base abcf698 accepted reversed close,
exchange, open with no storage sample. It now checks ordered successful
responses and both measured byte limits against one supervisor baseline.
Local npm test passed after correcting a duplicate test declaration.
The wrapper --preflight-only passed with locked packages and decompressed
Chromium ELF, without launch. Local Rust 1.89.0 installed. Locked Cargo
fetch encountered HTTP 401 on pinned private SSDB. No native browser,
independent closure, install or release claim. AI work, NOT RELEASE,
not independently reviewed by a human specialist.

Repeated Console fixed operation on d0f16ce. Echo alone could satisfy the
former timing probe. The repeated PTY now runs a one-operation Rust test
child with a cycle-bound challenge. Separate visible operation and echo
times must each be below one second. Storage and closure gates unchanged.
Rust 1.89 standalone tests passed (2, with the ignored child invoked by
the pipe test). All 20 Node challenges matched Rust pipe responses through
synthetic exchange events. npm test and browser runner syntax passed.
No full connector build, real PTY/browser timing, independent closure or
slot recovery evidence. Private SSDB source still required. AI work,
NOT RELEASE, not independently reviewed by a human specialist.

Native browser offline vendor handoff on base 8c3a039. Before the change,
the repeated inert wrapper ran three Cargo commands with zero explicit
configs and rejected --vendor with exit 2. Both runners now share
installers/check_build_inputs.py. After preparing fresh vendor sources
for the exact revisions and setting the existing isolated lab variables:

    ARCUM_CONSOLE_REPEATED=1 sh scripts/verify-native-bridge.sh --vendor "$ENGINE" "$VENDOR" --receipt "$FRESH_RECEIPT"

109 Python tests and 11 Node preflight tests passed. Inert fixtures checked
all three argument vectors, config changes between stages, wrong revisions,
lock mismatches, cleanup and receipt with original exit 97. No actual
vendor Cargo compilation, browser launch, native qualification or release.
Full authorized pinned engine source still required. AI work, NOT RELEASE,
not independently reviewed by a human specialist.

Local SSDB build handoff on 75a8440. The original vendor lane reached
all three inert Cargo calls with an unrelated executable. With a trusted
fresh build-only RUN directory, use ARCUM_SSDB_BIN=$RUN/target/release/ssdb
and append --build-receipt "$RUN/artifacts.json" after the vendor arguments
and before any output --receipt. Both revisions and raw lock hashes must
match. A verified private SSDB copy is used across stages. The fixture
creates tables via SSDB with no separate schema tool.

112 Python and 11 Node preflight tests passed. Inert end-to-end runner
fixtures checked exact bytes, same-size corruption, wrong source pairs,
replacement between stages, original failure exit 97 and cleanup. No
actual native compilation or browser run. Full pinned private source and
independent custody and closure evidence remain outstanding. AI work,
NOT RELEASE, not independently reviewed by a human specialist.
