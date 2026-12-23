# Mini Horizon integration

Terminal owns Bridge, Administration, Ships and memberships, Universal Inventory and its modules, Marketplace, provider management, economy, billing, and Ship-specific authority. Mini Horizon is the intended infrastructure runtime for networking, sessions, relays, MCP communication, agents, workloads, remote streaming, discovery, and telemetry. The 33 inherited Terminal gates remain in the [V4 milestone register](V4-MILESTONES.md).

## Inspected source revisions

These are inspection pins. The adapter crate has no upstream dependencies. Terminal's existing SSDB client remains pinned to `c2715349e4b3fdcfb517e6e86fd7510bdac91742`.

| Repository | Source revision | Implementations inspected |
| --- | --- | --- |
| mini-horizon | [`cfbad5e10c7d`](https://github.com/TEST11R/mini-horizon/tree/cfbad5e10c7d11fd76cd066be84399ae1c7bc3d3) | Canonical SDK, contracts, agent directory and ANP boundary. SDK refuses production construction at CP-001. |
| glow-flame-iris-cedar | [`56b00f873302`](https://github.com/TEST11R/glow-flame-iris-cedar/tree/56b00f873302f087fd468bd3e6bae7c78b87b7cf) | Provided development engine workspace and embedded SDK. The SDK exposes local orchestration and relay controls without opening an ANP session. |
| arcum-protocol-build | [`d1d754c1c2b9`](https://github.com/TEST11R/arcum-protocol-build/tree/d1d754c1c2b9490b78da8b6db2d8d20629683f0c) | QUIC/TLS adapter exists. The Mini Horizon ANP adapter reports the reviewed revision as unready. |
| arcum-amf | [`a71d5aa57d01`](https://github.com/TEST11R/arcum-amf/tree/a71d5aa57d01c752aba6074050e9cb1c13415643) | Durable Guard implementation exists on the listed development branch. No Mini Horizon-to-Terminal dispatch path was qualified. |
| arcum-auth | [`cfb9deac5744`](https://github.com/TEST11R/arcum-auth/tree/cfb9deac5744016aabb50b618376645f6309bf10) | Authority kernel and credential signing exist. Terminal requires independently verified identity and its own Ship membership. |
| ssdb-grid | [`42f3432433c6`](https://github.com/TEST11R/ssdb-grid/tree/42f3432433c6bb3250c2f1a16936f06fa1f01d9a) | The newer head was inspected for the versioned libssdb boundary. Terminal retains its existing qualified pin. |
| arcum-zero | [`8a64fd0e32a9`](https://github.com/TEST11R/arcum-zero/tree/8a64fd0e32a9c4b662737024da987b9be4aecc66) | The broker implementation is present in C. Terminal's infrastructure adapter stays Rust and will use only reviewed native interfaces. |

Terminal main was inspected at `a7f96311491b627893849c4fb653f65227a6583f`. The active enrolled-server branch at `7918dcdefd63b49f3944202536aaed787bf5702f` retains the Inventory module and File Manager lifecycle work. The release and qualification branches are retained for previous lab evidence. The repository exposed 26 branch heads at review.

## Integration milestones

| Milestone | Scope | Status |
| --- | --- | --- |
| MH-01 | Native v1 contracts and explicit V4 File Manager provider selection | Implemented in this batch |
| MH-02 | Independently verified Arcum Auth identity, with existing Ship membership and signed enrollment | Open |
| MH-03 | Pinned ANP profile and Mini Horizon authenticated sessions, relays, discovery and telemetry | Open |
| MH-04 | AMF exact destination and operation dispatch with ZERO and native SSDB authority | Open |
| MH-05 | Qualified streaming and workloads with cancellation, expiry, replay and auditable receipts | Open |
| MH-06 | Equivalent native and browser acceptance, with explicit release promotion | Open |

The `arcum-infra::v1` contracts cover identity, signed enrollment, capability discovery, sessions, streams, telemetry, remote operations, and workloads. Operation requests identify an exact Ship, resource, enrolled device generation and digest. Credentials, network sessions, and module tags confer no operation authority. Trusted adapters carry their own authorization proof type.

The File Manager composition explicitly selects the supplied V4 provider. Unknown versions and unqualified Mini Horizon selections fail closed. The existing operation, lease, grant, expiry, and cancellation checks remain in the native V4 path. No ANP transport is advertised by this batch.

## Server Lab evidence for MH-01

The Server Lab candidate passed `cargo test --locked --offline --release -p arcum-infra` (three tests), `cargo check --locked --offline --release --workspace`, the three existing Node client regression suites, and `sh scripts/verify-docs.sh`. The locked offline build used the previously verified local copy of the same SSDB client revision and restored the canonical Cargo manifests afterward. Git blob hashes were checked for the implementation files before publication.

Workspace compilation does not qualify the HTTP File Manager, Mini Horizon runtime, browser end-to-end behavior, or a production binary. The earlier HTTP 503 remains in the [native File Manager evidence](../checkpoints/evidence/native-file-diagnosis.md).

## Signed enrollment and telemetry compatibility

The native Bridge session-file verifier implements the v1 `Identity` contract for fixed-size account credentials. Login, post-membership credential revalidation and authenticated requests use this adapter. A verified account remains separate from the current Ship membership and operation grants. The compatibility adapter retains native session-file authority while integration with independent Arcum Auth remains open under MH-02.

The existing enrollment claim route uses the `arcum-infra::v1::Enrollment` contract with the native SSDB implementation. Request format, token spend, expiry, generation rotation, and error mapping stay on that implementation. The adapter introduces no second store or installer.

Bridge reads device telemetry through `arcum-infra::v1::Telemetry` after the existing workspace authorization and revalidation. Its lookup requires the exact Ship, resource, connector and enrollment generation from the authorized workspace. The adapter only projects observations already accepted by the signed native ingest path. Unsupported or stale bindings yield no sample. Session, relay, and operation transport remain open Mini Horizon milestones.

Server Lab passed the locked offline workspace check and the 56 default control-plane tests (two ignored). The telemetry regression exercised exact Ship, resource, connector and generation matching and rejection of stale samples. The native SSDB signed-token rotation and replay fixture passed using a cached test binary whose Store and domain Rust sources and manifests matched this checkout byte-for-byte. The fresh rebuild was stopped after the equivalent fixture completed. This is Store qualification for the preserved enrollment behavior. The candidate HTTP enrollment endpoint and browser path were not exercised end to end.

Client regressions and the documentation guard also passed. Server Lab verification is in `/mnt/arcum-lab/arcum-infra-compat.6CxgK5` under `workspace-check.log`, `control-tests.log`, and `enrollment-cached-tests.log`. No binary was promoted.

### Native HTTP enrollment handler qualification

The candidate added a durable regression in `crates/arcum-control/tests/live.rs`. It sends requests through the Axum handler with a disposable pinned SSDB process, using the previously built schema tool to initialize a private Ship. The fixture passed under the non-root lab account in 61.97 seconds. It verified signed redemption, rejection of a forged signature without spending the token, exact retry, conflict on a changed claim, read-only rotation to the same resource, and denial of the retired token. A successful receipt did not echo the enrollment token.

The laboratory command uses the live test feature and the exact test `native_enrollment_route_redeems_signed_tokens_and_fences_rotation`, with `ARCUM_SSDB_BIN`, `ARCUM_SCHEMA_BIN` and `ARCUM_MAP_LAB` pointing to the isolated fixture. Logs are in `/mnt/arcum-lab/arcum-infra-http.gldKcU` (`http-build.log` and `http-tests.log`). This tests the candidate HTTP handler and real Store in process. Browser and network transport qualification remain open.

### File Manager compatibility authority

The existing File Manager path now selects the member and workspace together on one rechecked SSDB fence, before dispatch and again before returning ephemeral output. Output must still match the exact member context, resource, connector, generation, tool version, operation and grant. Eligibility is checked against current wall time after the workspace read, so the read cannot extend account, visibility, tool or device expiry. An unconfirmed or conflicting operation is not retried automatically.

The locked offline workspace check and 57 default control tests passed (two ignored). The regression covers exact tool and operation matching, deadline rejection, and connector substitution. The native HTTP qualification run is tracked in Server Lab under `/mnt/arcum-lab/arcum-infra-http.gldKcU/output-native-http.log`. The previously observed HTTP 503 remains an open release gate. No binary was promoted.

The standalone retest of the built native HTTP fixture reached the worker and returned **HTTP 403** on the authenticated typed file request after 89.62 seconds. The combined build-and-test shell had ended before its first fixture produced a verdict. The completed standalone test log is `output-native-http-retry.log`. The canonical manifests were restored and the documentation guard passed. This result keeps native HTTP File Manager qualification open independently of the endpoint hardening.

### Standalone embedded SDK composition probe

Mini Horizon is intended to support an embedded local runtime per application;
Central Horizon is optional for standalone routing and required only where the
operation explicitly depends on federated policy. This does not waive Terminal
Ship authority, AMF destination Guard, ZERO or ANP qualification.

The isolated composition fixture in `tests/horizon-embedded` uses the eleven
crates in the SDK dependency closure from Mini Horizon
`cfbad5e10c7d11fd76cd066be84399ae1c7bc3d3` and the actual Terminal
`arcum-infra` crate. All 22 upstream manifest/source Git blob hashes were
verified before compilation. The fixture workspace is deliberately smaller
than the upstream workspace: it excludes AMF, laboratory peer processes and
external transport dependencies. It introduces no dependency on Mini Horizon
in the production Terminal workspace.

Run `sh scripts/test-embedded-horizon.sh VERIFIED_MINI_HORIZON_SOURCE FRESH_ABSOLUTE_LAB_DIR`
with Rust/Cargo 1.89 or later. The helper refuses an existing lab directory,
checks the pinned upstream blob hashes and stages a locked offline test
workspace without touching an installed service. Its layout was exercised
directly on Server Lab; shell syntax and source pin checks also passed.

Server Lab `/data/arcum-lab/mini-horizon-embedded.llvqvb/test.log` records
29 passing tests, zero failures and exit 0. Two new cross-crate tests exercise
the actual embedded SDK with Central Horizon disconnected, route metadata
isolation, generation rejection, and refusal to activate the unqualified
Mini Horizon provider in Terminal. No real socket, remote command, live
SSDB/AMF Guard, ZERO permit, hybrid profile, two-host or production
qualification was performed. MH-02 through MH-06 remain open.

The separate File Manager candidate at
`/data/arcum-lab/arcum-native-admission.IznUKv/source` retains the prior
same-snapshot optimizations and experiments with a single fenced member
prepare/sign/admit path. Its workspace check was stopped during dependency
compilation under Server Lab resource pressure; canonical manifests were
restored. That uncompiled candidate is not published or qualified, and the
latest native HTTP 403 remains open.

### Observation freshness at publication

The signed native observation compatibility path rechecks the 120-second age and five-second future-skew ceiling after its native authority lookup, immediately before publishing to the volatile cache. The same freshness predicate governs eviction and projection; CPU deltas require the same Ship as well as connector and generation. This does not weaken native signature or workspace authority and does not add a transport. Focused regression T4-P01 is queued for qualification.


## Consolidated two-host carrier

Mini Horizon main `e20ae645f5ae2453f8140d455bc261163195c851` includes the exact mutual-certificate hybrid QUIC source from the two-host Shellway branch and its recorded inert-stream evidence. This is not canonical ANP, AMF destination execution or ZERO approval. Terminal's native File Manager and PTY implementation stays on the application side of the v1 infrastructure boundary. The merged Terminal tree has not received the complete workspace qualification or live runtime mount.

### Embedded discovery checks

The lab probe implements Terminal v1 Capabilities over the pinned relay
directory. It encodes the Ship separately from the resource and device,
requires an exact generation match, and excludes the expiration instant.
A zero-capacity entry cannot supply a catalog. The identifier format is used
only in the test. The probe does not mount a provider or issue a dispatch.
The local offline run passed 31 tests using the 22 pinned source files.

### Upstream recheck for the local process suite

The [Mini Horizon SDK at 8c6eac0](https://github.com/TEST11R/mini-horizon/blob/8c6eac00625513edde083085932838b2d23b0104/crates/mh-sdk/src/lib.rs)
still returns `SdkError::NotQualified` from `Runtime::production()`.
Its [CP-012 checkpoint](https://github.com/TEST11R/mini-horizon/blob/8c6eac00625513edde083085932838b2d23b0104/checkpoints/LATEST.md)
describes a laboratory runtime. The [ANP repository at 55ee28c](https://github.com/TEST11R/arcum-protocol-build/blob/55ee28ca5fd86043597c435e3f8d1b4ceb2bfdf7/README.md)
describes usable-v1 transport work without production release qualification.
These are read-only source observations. The test pin remains cfbad5e10c7d.
No remote provider was enabled.
