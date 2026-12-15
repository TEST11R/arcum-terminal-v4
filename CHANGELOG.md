# Changelog

- Configured file owner candidate: `arcum-operations file-owner CONFIG` composes the existing private supervisor protocol, native registry, separately protected Auth approval directory, local destination grant route and independent UID/PID-pinned evidence peer. The peer must bind the exact signed claim before scheduling and independently attest closure on the same bounded session. No evidence peer, credential, grant, cross-host route or closure is fabricated. Actual compilation, executable startup, independent evidence provisioning and cross-host qualification remain pending.

- Configured supervisor executable: arcum-operations supervisor CONFIG opens the independent native SSDB registry, exact catalog and protected issuer/dispatcher keys, validates enrollment, and serves the existing typed Bridge protocol. The separate non-root deployment owner is pinned by UID/PID and supplies current signed observation, exact lease-specific approval credential, grant binding and independent closure over a private bounded socket. This supplies an ordinary executable and dynamic approval handoff, not a synthetic authority owner or an operational remote closure implementation. Compilation and deployment owner provisioning remain pending.

- Independent supervisor operating identity: the pinned Bridge peer and supervisor must have distinct non-root UIDs, as well as exact separate PIDs. This prevents a same-UID Bridge from accessing the supervisor's private credential or signing material. Regression added; final compilation and live process provisioning pending.

- Independent Arcum Auth member approval integration: `ArcumAuthMemberApproval` uses the existing pinned HTTPS introspection implementation from a separately provisioned non-root supervisor. Exact nonce-scoped approved lease and typed operation come only from its private operator-owned approval directory. It re-introspects the actual credential at each lease/claim policy check, rereads approval after introspection, selects the current native member, refuses mismatched actors or expired approvals, and composes the existing NativeMemberPolicy. No browser-supplied credential/approval path, automatic approvals, synthetic identity or independent closure. This is a concrete approval source for the supervisor embedding; the authority-owner producer, host observer, grant coordinator and ordinary supervisor service still require deployment integration. New Rust compile and live external Auth test pending.

Supervisor socket frames now share one absolute ten-second I/O deadline, bounded by the existing session deadline. Partial reads or writes cannot refresh that budget and retain signer/closure custody indefinitely. Native policy, independent providers and production gates remain required. Regression pending.

Destination shutdown now retains the owner reply future when the carrier exits. The private Stop response is sent only after carrier drainage succeeds; failed drainage returns RefusedOrUncertain and a failing service exit. A device receipt still does not establish independent closure. Lifecycle regression and live service qualification are pending.

- Portable integrated candidate: SSDB-GRID pin 8cf908cdb58191fc8eaae2d98c18da84b4f1ba90 differs from c79369139058319d808599322df94fa7bd1aa439 only by the optional libssdb zeroize manifest range and documentation. Engine source and engine Cargo.lock are unchanged; engine qualification at this candidate remains required. The same SSDB pin is used for the official Terminal client and engine as required by AGENTS.md. Existing signed bundles at previous pins remain recognized for staging, not automatically authorized for migration. Mini Horizon SDK is source-pinned at 3fb5ec0e60e94edf2003284c2889fafc0a8bca3d; AMF 11e70ad36e7e586ab9de1e8e9dd64447a3575960; ANP 6f2b655b0bff0efe4d2a24af19ab16c7ff384a91. The tested 227-package lock uses exact Git sources, no sibling workspace or local overrides. AMF retains its own pinned vendor client internally; Terminal directly consumes the official SSDB-GRID client. Rust 1.89.0 on srv22075: locked offline cargo check for both Horizon-enabled crates and test targets exit 0, source e6b327c plus precisely these dependency changes. Registry replacement only supplies cached crates. Full native tests, release binaries and actual service qualification remain pending. The legacy two-source --vendor helper is not sufficient for this multi-Git lock; use authenticated Git source caches and locked offline build (or separately qualified cargo vendor).

- Persistent destination owner deadlines and custody: local authority and attestor must run as separate non-root UIDs from the enrolled worker. A queued grant whose peer never connects cannot block the owner beyond its expiry plus a two-second result window; timeout retires the carrier without replay and preserves uncertainty. No change to execution permission. Native compile and independent closure remain pending.

- Destination executable activation: `arcum-connector horizon-files CONFIG` runs the existing pinned Horizon application listener and persistent file carrier under the enrolled non-root device identity. It reads the existing enrollment record/key without minting or replacing credentials, excludes protected runtime paths from exported file roots, and accepts exact nonce/expiry/capability submissions only from the configured local Unix owner UID/PID. Each dispatch still uses the existing independent attestor proof wire and verifies current enrollment, signed native claim and device key. The control reply is explicitly a device receipt, not independent closure. Local owner shutdown drains admitted work. Enrollments without an expiry now keep bounded 60-second grant-listener windows; every granted operation still expires within 30 seconds. Finite enrollments additionally cap each grant at their own expiry. This is a source correction, not a live cross-host qualification. No public grant API, shell, synthetic approval or production qualification. The deployment-side authority owner, attestor process, cross-host grant coordination and independent per-operation closure still require integration. Rust compilation pending.

- Signed launcher integration: existing Bridge `run` and `service` commands and the foreground native launcher now accept `--runtime-config` for independently enrolled state. The private sidecar path is propagated to `ARCUM_NATIVE_RUNTIME_CONFIG` without copying credentials into the signed release. External Auth and exact `required_runtimes` matching are mandatory; missing or mismatched sidecar prevents startup before SSDB starts. Fresh installation still provisions state separately before enrollment; no synthetic route or supervisor is created. Fresh `install` now accepts the same protected sidecar only with external Auth, records its exact required runtime flags in new state, validates them before activation, and passes the sidecar path to the user unit. No signing key bytes enter the signed prefix. Normal binary validates native enrollment and provider pins. Native Rust build, signed operational service activation and cross-host verification remain pending.

- Native supervisor policy adapter: typed lease requests now carry the canonical operation and refuse a mismatched operation digest or capability before signing. NativeMemberPolicy re-resolves the exact Ship/member/grant/tool/issuer/observation in the native SSDB registry, checks the unsigned lease scope through the shared verifier, and validates the current committed file or terminal claim against the enrolled device key before dispatch signing. It requires an independently authenticated member and approval callback on every check; it does not infer authentication from the requested actor. No deployed Auth/AMF callback, supervisor service or independent remote closure is claimed. Compile and native fixture qualification pending.

- Ordinary Bridge startup candidate: the existing arcum-operations binary recognizes ARCUM_NATIVE_RUNTIME_CONFIG with ARCUM_NATIVE_BRIDGE_CONFIG on Horizon-enabled Linux. The protected sidecar is loaded after external Auth and native Ship registry validation. It constructs exact per-resource Horizon clients and separately pinned local Console supervisor routes, rejects duplicate resources/local endpoints/identity directories, opens passphrase files using the existing protected file checks, and refuses invalid configuration rather than falling back. Requires Mini Horizon 055fbbc or compatible newer SDK. The supervisor policy backend and destination services remain mandatory; local Console is not qualified remote PTY. Rust build and live qualification pending.

- Typed independent supervisor boundary: native Bridge delivery now calls typed lease and dispatch signing hooks; the concrete `SupervisorAuthorityProvider` opens a kernel UID/PID-pinned local Unix session to an independently provisioned supervisor, without exporting signing keys. `native_supervisor::serve_peer` requires a fixed enrolled resource, scope and mandatory independent policy callbacks for lease and native claim, verifies signatures, binds the exact dispatch, and asks the real observer for independent closure. Raw-byte signing is refused by the remote adapter. This is a transport and custody integration candidate, not a complete deployment authority: the actual policy backend, host observer, service launcher and normal executable provisioning are still required; console completion remains unqualified. Compilation and native IPC tests pending.

- Persistent Horizon file destination carrier: `horizon_file::serve_until_stopped` owns repeated authenticated canonical ANP sessions for one exact local device and independently supplied bounded grant queue. It consumes each work item once through the existing signed worker, returns its receipt/error to the local authority owner, rotates idle or exhausted sessions, and stops new admission on shutdown without dropping an in-flight worker future. Refused or uncertain exchange closes the service; no automatic retry. The existing Console fixture missing RouteRegistry qualification was corrected. The new carrier requires the SDK ApplicationServer export at Mini Horizon c8c5bbbd45314e6a0471fc9597d7bd2c87e6fe50. It does not provision grants, launch a service binary, perform independent closure or qualify a deployment. Rust compilation and multi-exchange native qualification pending.

- Shared native startup route integration: `RoutePin::verify_registry` now backs the trusted Unix file, Horizon file and Unix Console constructors. `ScopedUnixTerminalRuntime::new_with_registry` refuses a non-enrolled worker key or missing terminal capability. Registered Console routes are rechecked against current native enrollment on each new open, so startup validity does not preserve a revoked connector; active sessions still require per-frame authority checks. This remains source-only until the focused check and live revocation are observed. `serve_native_with_horizon_and_scoped_console` composes both providers through the same external Arcum Auth and native SSDB startup factory. The mounted Horizon File Manager route retains the native registry and rechecks enrollment at every new open, refusing a connector revoked after Bridge startup; this does not produce an operation grant or independent closure. The existing disposable terminal-browser test now mounts through the native-checked constructor. The concurrent builder's disposable file-read probe from b6142e2 is imported unchanged; it checks the existing authorized endpoint but does not itself prove independent closure. This is source-only: normal executable activation, independent provider service, cross-host Console transport, compilation and qualification remain pending.

## Unreleased

- Trusted Horizon Bridge startup composition candidate: `LaboratoryFiles::configured` constructs deferred pinned file providers without a network dial; `LaboratoryFileRoutes` rejects duplicate, foreign-Ship and mismatched resource routes. `serve_native_with_horizon_runtimes` mounts the exact file routes only after external Arcum Auth configuration and native SSDB verification of active brought-in resource, runtime binding, enrolled connector generation, enrolled device key, issuer and eligible file capability. The same enrolled device key signs observations and receipts; independent host identity and authority signing custody remain separate. An accepted route is not a lease, authorization or proof of reachability. A separate Console provider must still be provisioned. Normal executable activation, independent authority implementation and full qualification remain pending.

- Horizon file provider startup checks that the resource revision, connector, generation and reply key match the scoped enrolled-device observation pin. A mismatch is rejected before transport; the independent operation closure and cross-host release gates remain unchanged.

- Add opt-in required runtimes and an external-Auth-gated provider factory to the Bridge review branch; default startup is unchanged. Runtime and deployment qualification remain pending.

- Defer the pinned laboratory file provider's initial Horizon connection until the first dispatch so an offline worker does not block provider construction.

- Verify separate source and destination patch versions for an explicitly signed offline Bridge switch or rollback.

- Bind file-read attestation to the claimed enrolled worker key.

- Stage private stdin enrollment and separate command/token display; coordinated installer release remains pending.

- Report enrollment outcomes from the native claim client without inferring revocation from status text.

- Allow the laboratory Horizon provider to reconnect through the same operator-pinned client before a new dispatch, without replaying uncertain work.

- Validate Horizon file reply framing, expiry and dispatch binding before ANP receipt acknowledgement.

- Recover the explicitly provisioned Horizon laboratory file provider; normal startup does not activate it.

- Reconcile durably recorded upload publication, including explicit browser and streamed transfer recovery; require current receipt before source removal.

- Wire preprovisioned external Arcum Auth into fresh signed Bridge installation and supervised restart with exact Ship/Master binding, without issuing local credentials.

- Enable explicit single-command signed Bridge user service installation and restart on unexpected listener exit; bound engine stop during supervised shutdown.

- Resume an interrupted streaming resource transfer with its previous transfer ID.

- Require the signed previous release when restoring a staged binary.

- Pin canonical SSDB-GRID `c79369139058319d808599322df94fa7bd1aa439` for new development builds.

- Native Bridge reads the operating-policy row by its unique key. Inventory loads organization data to project scoped groups and labels. Group operations keep assignment and revision validation, and native reads still check the final authority fence.

- Add focused local builds with all seven development executables.

- Launch the development enrollment client from a verified signed stage.

- Include the enrollment executable in opt-in signed development bundles.

- Filter visible Inventory by Ship groups and labels.

- Add recursive File Manager folder copy over the bounded Bridge relay.

- Add identity-checked empty-folder deletion in File Manager.

- Add File Manager mode inspection and a separately qualified owner-execute toggle.

- Show signed filesystem capacity and network byte totals in Server monitoring.

- Add installer-token revocation to the Bridge enrollment panel.

- Allow a Ship Master to revoke an installer token and retire its linked generation.

- Allow signed Bridge launch with private Arcum Auth runtime configuration.

- Enable browser token sign-in and sign-out for Arcum Auth-backed Bridge.

- Support configurable relay chunks up to 32 KiB and verified empty-file publication.

- Add streaming resource moves with verified destination publication and bounded source removal.

- Add a bounded, source-pinned Bridge relay for resource-to-resource copy.

- Add filename search across File Manager directory pages.

- Add File Manager directory pagination with signed continuations and stale-cursor detection.

- Connect the browser picker to FileUpload with bounded reads, incremental integrity verification and explicit resume.

- Add a separately authorized FileUpload tool for journal-backed chunk staging, resume, cancellation and verified create-only publication.

- Stream native File Manager downloads to a browser save destination with signed, identity-matched ranges, progress and cancellation.

- Add opt-in Arcum Auth bearer identity for the native Bridge using HTTPS introspection and explicit Ship/account bindings.

- Reject overlapping native Console exchanges without closing the admitted request or its PTY. Record the phase of rejected authority checks.

- Discard native Console output when the session closes or expires before the Bridge returns the worker response.

- Add configurable process, user and Inventory-resource limits for pending and active native Console sessions. Keep the quota reservation with the PTY open worker if an HTTP request disconnects.

- Control-side streaming delivery claims the exact native terminal job once, verifies a distinct dispatch signature and supervisor binding, and sends ATO4 on a trusted carrier. Finite member and MCP delivery reject terminal operations before claiming. A successful open send is not session or closure evidence.

- Terminal attestation runtime (ACT-04, MAPT-024/026/050): a separate AFP1 request/reply kind 5/6 is reserved for independently provisioned terminal proof exchange. It refuses file read/write scopes and validates the exact native member claim, enrolled worker key, resource, grant, tool and distinct issuer/dispatcher/attestor custody. The worker accepts a bounded ATO4 initial frame only from its pinned non-root peer UID/PID, matches the configured device key, durably consumes the nonce, and obtains a new signed proof on every scheduled step. Authority failure closes the actual local PTY and channel without retry or fabricated job closure. This is same-host candidate composition, not a mounted browser route or ANP/ZERO activation.

- Native terminal-open candidate (ACT-04, MAPT-024/026/050): `TerminalOpen` discriminator 13 binds exact initial columns (1–500) and rows (1–200) to the existing signed native lease and claimed dispatch. `ATO4` is a separate bounded (16,384-byte JSON body) open envelope; `ARV4` finite dispatch and receipt paths refuse it. The member terminal revalidation path checks the exact native claim, current enrolled worker key, Ship policy and lease expiry; brought-in Server only, no rental. The connector verifies the exact local resource/tool/host pin and independent dispatcher signature, requires a non-root peer UID and exact kernel PID, consumes its protected durable nonce before spawning a locally configured non-root PTY, and uses existing `ATV4` stream frames. A local close or timeout is not independent closure evidence. No browser-selected executable, public route, live activation, ZERO qualification, new grant or SSDB pin change.

- Add explicitly scoped native file-write authority snapshot, independent write-only attestor and separate private proof frame kinds; preserve read-only compatibility and exact generation/grant/lease fencing. Add native and connector regressions; no production activation.

- Prevent replay of an uncertain cross-resource transfer through the same File Manager dialog; clear stale entries and require a fresh listing. Add real Chromium transfer coverage.

- Add a File Manager cross-resource move candidate with conditional source removal after verified destination creation.

- Add a signed file identity condition for native removal.

- Return both native job IDs when a cross-resource copy succeeds.

- Add a File Manager destination picker and native route for authorized create-only copies of small files between two resources in one Ship.

- Bound concurrent native File Manager operations to four per listener.

- Bound File Manager browser requests to 90 seconds and resume idle expiry after a timeout. Refuse native File Manager admission when account or visibility authority expires during channel open.

- Verify signed monitoring samples under a single native Ship snapshot and final fence check, rather than separate membership, resource and enrollment reads. Passive monitoring does not grant execution.

- Server Inspector no longer expands the Inventory relationship graph twice to resolve one resource. It opens navigation immediately, disables operations until a current scoped response arrives, and gives a bounded timeout with a manual retry instead of an indefinite loading message.

- Add tested graphical Server File Manager, typed directory creation and entry metadata, native file operation admission coordinator, real Linux PTY primitive, pinned xterm.js 6.0.0 renderer and deterministic asset staging. Atomically revoke linked predecessor enrollment tokens on rotation. Runtime qualification remains required.

- Replace manual Server enrollment with authenticated read/write/expiry tokens, automatic atomic Inventory registration, signed passive observations, and a single managed installer command. Remove inactive Server operation tabs.

- Correct server enrollment to the owner-requested full capability ceiling, add exact-generation replacement and signed one-command installer update+claim.

- Add native first-generation device-key-pinned server enrollment gateway and signed Linux enrollment client package.

- Develop Server Inventory: signed native descriptions, Linux metrics and exact systemd status adapters, connection inspector, server-specific tabs and the reference-inspired Bridge UI.

- Add native scoped Administration grants, verification/metering/case/audit persistence, sandbox settlement workflow, and a separate authenticated nine-module read-only platform interface.

- Integrate native Bridge account-session launcher, own-acquisition projection, budget/order lifecycle, typed create-only filesystem operation and fresh signed-bundle laboratory provisioning/supervision. No production cutover.

- Add separate native commercial lab RACK adapters for immutable Ship acquisition intents, provider capacity holds and append-only balanced accounting. No live money movement or cross-scope atomicity claim.

- Add type-specific native Inventory workspaces, grant-filtered operation discovery, bounded filesystem metadata/directory preview and plasma Bridge navigation.

- Require exact versioned Inventory type for native tool admission and connector execution; distinguish typed resource operations from Marketplace, platform Administration and installer lifecycle.

- Add framed signed connector read delivery, atomic native dispatch/receipt reconciliation, own grants/jobs APIs and opt-in native Bridge read-only UI. No production runtime cutover.

- Implement native resource, relation and read-binding registry; typed signed read dispatch, connector host/file read adapter and grant-filtered native Bridge read routes. Internal/opt-in lab implementation, not a deployed runtime.

- Add native Ship grants, source-bound MCP delegation/session storage and durable exact-lease admission with nonce, concurrency, one-time dispatch and cancellation/outcome transitions. Internal lab adapters; no runtime cutover.

- Implement common Ship/MCP execution authority, device-bound enrollment, Marketplace order lifecycle and finance domain workflows; add native fenced operating-policy and enrollment adapters. No public runtime or live payment activation.

- Add native fenced Ship Inventory group/label and assignment persistence adapter with atomic request-intent digest, bounded snapshots and retired identities; no public runtime cutover.

- Implement internal Ship Inventory group, label, assignment and layout mutation engine with explicit grants, revision checks and group authority fencing. Native persistence and Bridge integration remain gated.

- V4-011: bound native membership intent reconciliation to the authorized allocation fence; reject invalid native versions. Real Ubuntu 24 fixture and 11 store unit tests passed.

- V4-009: make laboratory signed bundle publication recoverable and add read-only verify-bundle.

- V4-008: make inert staging recoverable at process interruption and add signed read-only verification of an existing lab prefix.

- V4-007: require strict meter and independent reviewer signatures at the public reconciliation entry point.

- V4-006: validate independently reviewed reservation evidence against an exact allocation and immutable rate; fix mapper fixture inputs and early engine startup diagnostics.

- MAP-004: clean active builder baseline, retire 15 previous checkpoint narratives to immutable Git history, retain raw lab evidence and enforce canonical diagrams and one current continuation. Documentation only.

- MAP-003: replace active architecture diagrams with Ship, Bridge, Master and Pilot, multi-Ship memberships and custom server groups/labels. Preserve historical evidence and current API/storage compatibility. Design only.

- Document MAP-001 Semi-Switch mapper design, current mapping inventory, staged migration, and open acceptance gates; no runtime/API change.

- Add explicit native-only startup for already migrated Arcum deployments; preserve default legacy migration behavior.

- Organize authorized Operations workflows by purpose and add bounded, read-only job history.

- Add default-off reversible tenant trash, a detached inventory sample verifier, and a disposable signed process handover rehearsal.

- Add optional create-only tenant files, current-session and connector revocation, stored package and service-unit counts, and read-only tenant invoice history.

- Add audited, bounded read-only preview of explicitly provisioned per-tenant lab files.

- Add tenant-owner recorded server activity and scoped enrollment for new inventory connectors. Protect ticket claims with the native enrollment row version.

- Add regular tenant access-token sign-in, tenant inventory registration with a fixed read-only capability, and tenant-owner audit in Operations. Keep shared demo access read-only and Administration separate.

- Serve separate read-only Operations and Administration browser panels with optional tenant-viewer demo sign-in on Operations.
- Add tenant-only read-only MCP stdio for server list and status, without opening a network listener.
- Automate offline invoice-table convergence and publish a fresh-schema descriptor.
- Reject expired or malformed bearer sessions and atomically stage/restore signed file candidates without overwriting a retained rollback.

- Pin libssdb to SSDB-GRID `c2715349e4b3fdcfb517e6e86fd7510bdac91742`.
- Negotiate contract v2 for projection pages and durable integer-index pages. Match stays a full filter, not a page.
- Accept a restated wake pin. Refuse a different one. Add nullable columns with `ssdb migrate` and write nulls for columns the application does not define. Abort only an open migration.
- Rotate a server key, revoke a server, and record connector heartbeats.
- Remove the unused in-process JSON page index. Durable pages are the engine's, not a second chain.
- Record host uptime, available memory, package count, and service-unit count. Do not install packages or start services.
- Exchange one program on a local PTY. This is not a remote shell. Shell interpreters are refused.
- Store invoices as open or void. Payment capture stays refused because no provider is configured.
- Stage a signed file under the file root and restore the previous bytes. The running process is not replaced.
- Add the permanent documentation policy in `AGENTS.md`.

This is a development checkpoint, not a release.

- MAP-002: native libssdb scoped tenant registration mapper, typed route and locator checks, pinned engine support matrix, direct cross-RACK credential rejection and restart on Ubuntu 24/26; isolated backup/restore. No application cutover.

- MAP-005: Universal Inventory and Marketplace architecture, typed relations, draggable groups, hourly/monthly quote-to-allocation lifecycle and billing/expiry boundaries. Design only.

- MAP-006: additive Ship membership and typed Inventory domain validation; explicit scope/revision/role checks and containment cycle rejection. No persistent or runtime cutover.

- MAP-007: explicit Ship/resource preflight grants, allocation expiry and read-only ceiling; paid/transfer gates; trusted route registry denies physical RACK and principal aliases. Native registration test extended.

- MAP-008: restore native DESK/COMMAND CENTER/GUARDIAN/DROID/SWITCH/RECORDER and sealed-by-default VAULT lifecycle in canonical Terminal architecture; preserve native qualification gates. Documentation only.


- MAP-009: anchored Inventory types, table fields, native scope, relationships, authority, lifecycle and legacy migration mapping with machine-readable registry. Documentation only.


- MAP-010: canonical Ship MCP delegation, READY operating policy, connector-first rental binding, gated SSH/API credential custody and six open acceptance gates. Mapping registry v2; documentation only.


- MAP-011: provider Ship ownership and independent verification, anti-cheat, metering, billing, settlement and Administration modules; mapping v3, eight open FIN gates.

- V4-001: imported all 157 V3 tracked files from 458187d3cecec51501366f0b9281d8b391fcd4e8 unchanged before additive work. Added uncompiled Rust economy capacity, reservation billing and balanced-posting validators, and lab-only offline bundle staging with nine passing Python fixture tests. No deployment, schema change, payment or release qualification.

- V4-002: added local pinned build/test runner, Ed25519 lab bundle packaging and signature-verified staging. Nine new signed-bundle fixture tests plus nine existing installer tests passed; three new source files matched local tested Git blob hashes. Native compilation blocked by missing Cargo and unavailable download DNS. No deployment or new native qualification.

- V4-003: fixed delivery ledger for all 33 canonical gates across ten workstreams; added offline Rust/Cargo archive importer and nine local synthetic tests (27 total passing). No native gate closure; actual archive transfer and compilation remain blocked.

- V4-004: added exact operation lease verification source and five unrun Rust tests for MAP-07/MCP-01–04; no durable replay admission or runtime integration. 27 existing local installer tests rerun successfully. Actual Rust build remains blocked.

- V4-005: added exact Git-bundle source importer, locked registry and pinned libssdb directory-source preparation, and --vendor local build mode. Seventeen new fixture tests passed (44 total); actual Cargo and SSDB execution remain blocked by unavailable source/toolchain archives.

- V4-010: integrate V4-009 parallel history and native Ubuntu 24.04 test evidence. Add native typed scoped Ship membership snapshot reader and native fixture. No migration, writes, paid operations, or production release. Legacy store transport failure retained.

- V4-011: native durable policy fence and Master-only Pilot mutation with atomic same-table intent, reconciliation and stale-scope denial. Actual Ubuntu 24 store/fixture passed on rerun; full V4-010 workspace, six-binary signed staging and two native staged tests verified. MAP-01 native profile matrix verified on both Ubuntu targets. Legacy integration failures remain; no target deployment.

Server components continuation (TYP-01, MAPT-021/024/026/050, ACT-04): typed FileMove uses discriminator 10 and exact FilesWrite tool/grant/lease/dispatch binding for both relative paths. Native Rust uses pinned private connector-owned parents and Linux renameat2 RENAME_NOREPLACE; only regular single-link files, no directories, symlinks, overwrites, mount crossing or automatic retries. Exclusive mutation custody of the private root is required; no arbitrary host filesystem. Bridge offers Rename / move only for selected files with candidate grants. The PTY worker owns and reaps the child, independently terminating its process group at the monotonic lease deadline even without input; escaped process groups require separate containment qualification. This does not mount a remote transport, provide continuous revocation polling, or activate a deployed runtime.

Bridge availability correction: Server quick actions and inspector retain File Manager, Console and Services as navigable views even when execution is unavailable. The view reports actual runtime absence, Ship mode, binding and observation state and renders exact registered discovery tools; no shell, file action or service mutation is fabricated. This is a visibility change, not authority activation. Verified earlier server components continuation on Ubuntu 24: workspace cargo check (offline locked with existing pinned local libssdb source substitution), 41 domain tests, 3 native connector tests under non-root including idle expiry and file move, Chromium disposable browser fixture, helper tests and documentation guard passed. Deployment remains separate.

- V4-011 Bridge read-path reduction: resolve authenticated Inventory and
  Inspector views against one member snapshot per read. Inspector grant,
  policy and enrollment lookups use that same snapshot. Final authority fence
  and fail-closed scope checks remain; no cache or execution activation.
  Ship startup and grant listing share their own member snapshot as well.
  A lost, busy or invalid SSDB exchange is reported as unavailable rather
  than as a user permission denial. Explicit SSDB rejection still fails closed.
  Organization reads now reuse the caller's checked membership snapshot while
  retaining their own allocator recheck and record validation.
  Tenant Authority handles in one process share conservative, bounded
  client-side proof pacing for the pin's independent replay windows.
  Admission checks and the existing 60-second cap remain; no request is replayed.

Native Bridge sign-in reliability: invalid/inactive sessions return 401, explicit membership denial 403, and unavailable or opaque rejected native reads 503. A bounded fresh read-only membership retry is permitted once after a short delay for an engine error or fence conflict; no denial, mutation or cached authority can authorize access. Account session is reverified after successful native membership validation. One concurrent login is allowed; GET /v4/session presents the sign-in form and errors retain the form with no-store and no cookie. No credential, Ship mode, grant, schema or engine pin changes.

Bridge request and PTY lifecycle hardening: superseding a dashboard refresh or inventory selection aborts the browser's old HTTP read, discards stale results, and does not retry mutations or imply server-side cancellation. The Linux PTY primitive releases its master descriptor on explicit closure, EOF or authority failure even if the object remains retained; repeated closure is idempotent. No remote transport, execution binding, lease extension or native audit-capacity change.

File Manager staging uses a scope-pinned native listener and a deferred Unix
channel to an unprivileged worker. The supervisor binds the committed exact
dispatch before any worker I/O, verifies a signed reply, and requires the
tracked child to exit before releasing output. No new public grant or deployment.

File preview now uses one scoped read capped at 32 KiB. Download still requires fresh file metadata and a separately authorized read; mismatched length prevents handing out an incomplete file.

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

File authority channel hardening (MAPT-024/026/050): integrate the separately developed read-only attestor framing into the current connector. The Linux worker and attestor verify the configured kernel UID and exact PID before exchanging a one-shot bounded proof request. A single monotonic exchange deadline covers fragmented input and response; errors close the channel without replay. The proof is still independently signed and verified against the exact native claim. No new live listener, grant, root access, write authorization, engine pin or installer behavior. The production runtime still requires separate signer/observer custody and deployment qualification. Current non-root connector regression: 9/9 passed, including five channel denial/deadline tests, actual private-file operations and PTY revocation. The build reused the existing locked Rust dependency artifacts; no end-to-end remote attestor deployment was performed.

Scoped File Manager transport and expiry candidate: trusted deployment supplies the exact nonzero worker PID with fresh authority material; the deferred connection checks both the configured kernel UID and supplied PID before sending any bytes. Expired account or visibility is rejected before opening the file runtime; expired leases are rejected before signing and again after binding the independent observer, before dispatch. Added a non-root real-socket regression for same-UID wrong-PID rejection, zero delivered bytes and no retry. Workspace cargo check (locked offline, pinned local SSDB client substitution) and pre-change documentation/format checks passed. New socket regression qualification is pending. No deployed runtime activation, grant, schema, installer or SSDB pin change.

Scoped transport qualification: locked offline workspace check passed; standard control suite 55 passed, 2 non-root socket tests excluded. All five peer-channel tests then passed together under the non-root connector account, including same-UID wrong-PID rejection with zero delivered bytes and no reconnect. Canonical Cargo manifests restored byte-for-byte. No live execution activation or engine change.

Enrollment HTTP response hardening: the Rust agent requires the exact HTTPS success status (200 with a nonempty claim receipt or 204 with an empty observation response), refuses redirects and malformed/oversized responses, and distinguishes 403, 409, 429 and 503 without logging server bodies or tokens. No retry, authority, schema, SSDB pin or deployment change. Ubuntu VPS locked offline connector binary tests: 3 passed using the pinned local client; canonical manifests restored. Actual observation recovery and live execution remain unqualified.

- Development candidate: recheck signed observation freshness at native cache publication and projection; refuse cross-Ship CPU deltas. Qualification pending (T4-P01).

The Arcum Terminal 4.2.0 laboratory installer supports signed format 2 bundles. The signed manifest records the product version and full source commit, and the installer can require an exact version before staging. Existing format 1 bundles remain compatible when no version is requested. This change qualifies fresh-prefix staging only.


Versioned release restart binding: signed bundle verification, staging and native lab/Bridge launch accept `--expect-source-revision SOURCE_SHA` alongside `--expect-version`. Fresh native laboratory state records the SHA-256 of the authenticated manifest in a private `release.json`; restart checks that exact binding before starting the engine. Existing unversioned laboratory state without a binding retains legacy behavior; versioned bundles cannot implicitly adopt it. No migration or production activation is implied.

Release binding verification on the isolated Ubuntu server (srv22075): the authenticated real 4.2.0 bundle from source 809c68201841138e1d9e79d827fd0cee4ef90ba0 was staged with the exact revision pin. Fresh native SSDB provisioning succeeded; two Bridge restarts returned HTTP 200 and shut down cleanly; an intentionally mismatched disposable release record was refused before listener startup. See `checkpoints/evidence/release-state-binding/README.md`. This evidence does not qualify the latest bulk native runtime, upgrades, or production activation.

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

## 4.2.3 development candidate — version consistency

Unify Terminal product metadata, version reporting and checked product packaging. Keep engine pin and independent engine/library versions. Not a production release.

The optional `horizon-lab` connector feature provides a one-shot Horizon file-stream handoff to the existing native worker. The embedding must independently provision an exact nonce, expiry, device pins, current authority loader, and device signer. It is not wired into normal startup or production qualified; a lost response is uncertain and is not automatically replayed.
