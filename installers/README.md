# V4 offline bundle staging

Development-only first step toward one-click installation. Requires Linux and Python 3.9+; no package installation, root, external network, service start or live data access. Use a fresh prefix whose parent is a trusted real directory owned/controlled by the installer operator. Bundle directory must be separate and trusted; no untrusted concurrent writers. No production release bundle has been built.

Command:

    python3 installers/install.py /path/to/bundle /path/to/fresh-prefix TRUSTED_MANIFEST_SHA256

Bundle contains six regular files: ssdb, arcum-operations, arcum-admin, arcum-connector, arcum-mcp, arcum-schema. The manifest.json format is JSON with format: 1, engine_revision: c2715349e4b3fdcfb517e6e86fd7510bdac91742, qualification: lab-only, and files: a map of those six exact filenames to SHA-256 digests. Obtain the manifest digest from an independently authenticated publisher; a digest supplied alongside a malicious bundle provides no authenticity. Installer verifies and stages bytes only, not executable validity. It publishes bin/, config/, data/ and manifest.json under the fresh prefix with lab-only status and services_started false. Failed staging removes temporary files and does not alter an existing prefix. Cooperative lock only; crash cleanup, signed manifest and production upgrade protocol remain open.

Test (synthetic bytes, not executable release):

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v

Next: reproducible Rust/native SSDB build, signed versioned bundles and architecture/OS checks, dedicated user/service configuration and private native socket, enrollment and qualified native schema provisioning, health checks, migration/backup/rollback, release qualification. Never represent this stage as a running application or a qualified one-click production installer.

## Signed laboratory bundle and local build (V4-002)

Requirements: Linux, Python 3.9+, OpenSSL with Ed25519 pkeyutl support, and a caller-controlled trusted parent directory. For a real build, Git, Rust >=1.89, Cargo, pinned source checkouts, and locked dependencies are required. The local runner invokes the documentation guard, installer suite, engine build, workspace tests, mapper/store/control/MCP/connector live suites and release binary build. No GitHub Actions. Run it from V4:

    sh scripts/build-local.sh /path/to/v4 /path/to/ssdb-grid /path/to/existing-lab --fetch

Omit --fetch to require cached dependencies. A fresh run directory contains logs, revisions and per-step exits. Cargo home and targets are in the lab. On private dependency fetch, use the operator's existing authorized Git access; no credentials are embedded. The runner is not a full release qualification or automatic deployment.

Given a trusted local build output directory and a separately managed Ed25519 signing key:

    python3 installers/bundle.py pack /path/to/release /path/to/new-bundle /path/to/signing-key.pem
    python3 installers/bundle.py stage /path/to/new-bundle /path/to/fresh-prefix /path/to/trusted-public-key.pem

The public key must be independently authenticated, not supplied by the bundle. Manifest bytes are signed; every binary is checked against signed hashes before staging. The manifest describes lab-only bytes, not proof of binary provenance or platform compatibility. Do not sign untrusted build output. No service starts or data migrations. Signing keys must remain separate from bundles and source. Crash recovery, automatic native provisioning, OS/architecture checks, upgrades and production signing/custody remain open. The 18 local tests use synthetic executable fixtures, not real SSDB binaries. The build runner syntax and missing-Cargo refusal were tested; its full pipeline was not executed here.

## Offline dependency import (V4-003)

Requires Python 3.12+ with tarfile data filter and zstd. Use independently authenticated SHA-256 digests, a trusted fresh prefix parent and the specific Linux x86_64 Rust 1.89.0 and registry cache archive layouts. No root, package-manager mutation or network access required. The importer copies and verifies compressed inputs, bounds decompression, restricts archive roots, rejects special/duplicate/traversal entries and uses the Python data extraction filter. The resulting toolchain and cargo-home are staged together; no executables are run. The actual prepared archives have not yet been imported or tested in the sandbox. This is dependency bootstrap, not a release installer.

    python3 installers/import_dependencies.py TOOLCHAIN_ZST TOOLCHAIN_SHA256 CACHE_ZST CACHE_SHA256 FRESH_PREFIX

After authenticating actual archive origins and importing, add FRESH_PREFIX/toolchain/1.89.0-x86_64-unknown-linux-gnu/bin to PATH, verify rustc/cargo --version, and use FRESH_PREFIX as the existing LAB_DIR for build-local.sh. Independently obtain full clean V4 and exact SSDB-GRID source checkouts and populate the pinned Cargo Git dependency using an authorized offline source transfer; the public registry archives do not include private Git source or credentials. Check all locked dependencies and host libraries with actual builds. Never run fixture binaries or infer a usable compiler from the staging tests.

## Offline source and directory sources (V4-005)

Use independently authenticated SHA-256 values and exact revisions for self-contained Git bundles of V4 and the pinned SSDB-GRID repository. Keep private repository bundles in an authorized private transfer channel; do not put them into public arc-installers. The bundle must advertise the expected commit (for example, prepare the bundle from a trusted complete checkout with that commit checked out using `git bundle create /private/path/source.bundle HEAD`). No submodule fetching or credential transfer. The importer uses clean detached Git checkouts and rejects missing locks or a mismatched SSDB pin.

    python3 installers/import_source.py V4_BUNDLE V4_SHA256 V4_REV ENGINE_BUNDLE ENGINE_SHA256 ENGINE_REV FRESH_SOURCE_PREFIX

After the Rust/cache archive import from the preceding section, prepare locked local directory sources:

    python3 installers/prepare_vendor.py FRESH_SOURCE_PREFIX/v4 FRESH_SOURCE_PREFIX/ssdb-grid CRATE_CACHE_DIR FRESH_VENDOR_DIR

CRATE_CACHE_DIR is the extracted registry/cache/index.crates.io-1949cf8c6b5b557f directory, not its parent. Both authenticated lockfiles are used; every required registry archive is checked against its locked SHA-256 and unpacked with path/type/size bounds. The pinned libssdb tree is exported from the exact engine commit. The tool writes Cargo directory-source checksum metadata, config.toml, and a manifest binding both source revisions and both lockfile hashes. No manifests or lockfiles are changed. Refuses missing or unsupported dependencies, dirty source, and existing destinations. Keep all source and vendor directories under operator control; the generated config uses absolute paths. Do not edit or relocate vendor output; regenerate instead. Cargo directory source format is based on the official Cargo source replacement contract, but actual Cargo acceptance of this output has not yet been tested in this sandbox.

After verifying the real compiler, run the full local pipeline:

    sh FRESH_SOURCE_PREFIX/v4/scripts/build-local.sh FRESH_SOURCE_PREFIX/v4 FRESH_SOURCE_PREFIX/ssdb-grid LAB_DIR --vendor FRESH_VENDOR_DIR

`--vendor` is mutually exclusive with `--fetch`; the runner checks the vendor manifest/config against exact clean checkouts and invokes Cargo with `--locked --offline` and the generated config. It does not replace host toolchain prerequisites or prove that all build scripts are offline. 17 new fixture tests passed (44 total), including real local Git bundles and synthetic locked crate archives. The actual V4 and SSDB bundles/cache/compiler remain absent from the sandbox. No native build, service activation or release qualification was obtained.

V4-006 exercised pack/stage locally on six real binaries built from verified source. All staged bytes matched the build artifacts under a disposable lab signature. This was development staging only; no services were installed or started and production release provenance is not claimed. Native runner fixture data lives under a short private temporary path recorded in the action directory.

## Interrupted fresh staging (V4-008)

Use an operator-controlled local parent. Do not run legacy and new stagers concurrently in that parent. The new stager holds a Linux parent-directory flock released on process exit, synchronizes staged files and directories, and never overwrites a visible prefix. Legacy lock directories and abandoned temporary trees are left untouched. A post-rename parent sync failure reports uncertain publication; do not delete or retry over the prefix. For a visible prefix, use the same independently trusted public key and original signed bundle:

    python3 installers/bundle.py verify-stage BUNDLE EXISTING_PREFIX TRUSTED_PUBLIC_KEY

The command re-authenticates the signed manifest, hashes the six staged binaries and verifies a fresh inactive prefix. It performs no write or activation. It verifies the currently readable bytes, not prior system-wide durability or an application upgrade. If the prefix is absent, a new stage is permitted; abandoned staging trees are not reused.

## Interrupted bundle creation (V4-009)

The packer shares the same cooperative parent-directory lock as the stager. Before publishing by rename it synchronizes the binaries, manifest and signature. If the destination is absent after an interruption, retry pack; the abandoned staging directory is not reused. If the destination is visible, verify it before taking any action:

    python3 installers/bundle.py verify-bundle BUNDLE TRUSTED_PUBLIC_KEY

This confirms the exact signed bundle bytes without staging them. A parent sync error after rename is explicitly uncertain; verification is not a power-loss guarantee. Use an independently trusted public key and do not mix legacy and current packers/stagers in that parent.

## Native Bridge fresh laboratory startup

This opt-in Linux x86_64 launcher uses the existing signed six-binary lab bundle. It does not adopt existing engines or install public/system services. The operator must provide an independently trusted bundle signing public key, a private catalog JSON (exact keys types, relations, tools, issuers), distinct Ship/account UUIDs, a short private state path, and an externally configured HTTPS reverse proxy for the exact origin. The catalog may contain registered type/version metadata with empty tool/issuer arrays; no operational grant is fabricated. Do not use an unqualified tool or issuer.

Example with operator-provided paths and UUIDs (run in an interactive terminal; keep the initial bearer private):

    python3 installers/native_lab.py install BUNDLE PREFIX TRUSTED_PUBLIC_KEY STATE --ship SHIP_UUID --master ACCOUNT_UUID --origin https://bridge.example.org --catalog PRIVATE_CATALOG_JSON --bind 127.0.0.1:8080

The native supervisor holds an exclusive state-directory lock while SSDB and Bridge are running. Both child processes inherit that lock, so a replacement supervisor must wait until they exit even if the original supervisor is lost.

The launcher provisions a fresh private SSDB database with independent authority and Ship-commercial apps, then uses arcum-schema native-ship-init/native-commercial-init with explicit exclusive fresh custody. It starts the dedicated engine and Bridge in the foreground. Bootstrap is atomic within each RACK, not across RACKs. Initial policy is LOCKED; only a 30-day explicit InventoryRead visibility grant is seeded. The initial account session lasts 900 seconds; the operator may explicitly issue a revocable development session for up to 30 days using --ttl 2592000. Browser persistence is bounded by its remaining lifetime. no operational or spending authority is implied. Reverse proxy must use HTTPS and must never expose private engine sockets, credentials, state, tokens or request bodies in logs. /health reports process liveness only. Sign-in is an operator-issued opaque account token, not production OIDC or canonical native SCP-01 account storage. Browser sign-out clears the cookie; operator revoke-user invalidates server-side sessions.

Stop the foreground supervisor with Ctrl-C. Restart using the same exact state path and independently authenticated bundle:

    python3 installers/native_lab.py run BUNDLE PREFIX TRUSTED_PUBLIC_KEY STATE

Issue or revoke a short-lived session from a separate trusted interactive terminal:

    python3 installers/native_bridge.py issue-session STATE/auth/sessions.json SHIP_UUID ACCOUNT_UUID --ttl 900
    python3 installers/native_bridge.py revoke-user STATE/auth/sessions.json SHIP_UUID ACCOUNT_UUID

The external-engine alternative is native_bridge.py launch BUNDLE PREFIX TRUSTED_PUBLIC_KEY PRIVATE_BRIDGE_CONFIG, which starts only the Bridge after verifying the stage. Do not reuse an existing state after an uncertain fresh bootstrap; inspect native evidence first. The launcher intentionally keeps runtime state outside the signed stage. No backup/restore/migration, automated production upgrade, provider/processor activation or OS service installation is claimed. No native install has been run in this batch; only compilation and syntax checks.

## Native Administration laboratory listener

Administration is separate from Bridge and uses a separate HTTPS origin,
private operator configuration, and a distinct cookie/session store.
Run the signed arcum-admin binary with ARCUM_NATIVE_ADMIN_CONFIG pointing at
an absolute 0600 JSON file. Configuration keys: bind (loopback only),
https_origin, authority ({route, connection}), issuer (32-byte Ed25519
public key), sessions (absolute private file), sources (array of
{route, connection}). Each source has its own independent native private
protected RACK; no physical/principal aliases. The authority uses Platform
purpose. Sources support ProviderCapacity, PlatformVerification,
PlatformCases, PlatformAccounting and Audit. Provider routes belong to the
exact provider Ship; other sources belong to the configured platform scope.

For each newly provisioned empty private app, create the existing six-column
commercial-v1 table using !text text text text text integer, with the pinned
native policy budgets. While exclusively holding fresh provisioning custody:

    arcum-schema native-admin-init --fresh-exclusive CONNECTION SCOPE PURPOSE

PURPOSE is platform, verification, cases, accounting, capacity or audit.
The command returns a route descriptor, never a signing key. Do not retry an
uncertain bootstrap. Use trusted independent Ed25519 custody to sign the
exact Grant::signing_bytes transcript (arcum-domain/src/administration.rs).
The grant JSON has grant and signature (64-byte array) fields. Import using
the signed binary and the same operator configuration:

    ARCUM_NATIVE_ADMIN_CONFIG=PRIVATE_CONFIG arcum-admin import-grant PRIVATE_SIGNED_GRANT_JSON

A separate native grant is required for each exact module/action/subject/object.
Initial revision 1 is active; a revocation is the signed next revision with
the same identity, target and expiry and active=false. No wildcard.
For the read-only browser listener, issue only exact Read grants.
Create a separate protected session directory and use:

    python3 installers/native_admin.py init PRIVATE_OPERATOR_SESSIONS
    python3 installers/native_admin.py issue PRIVATE_OPERATOR_SESSIONS OPERATOR_UUID GRANT_UUID --ttl 900
    python3 installers/native_admin.py revoke PRIVATE_OPERATOR_SESSIONS OPERATOR_UUID

The operator receives the short-lived token in interactive stdout only.
Start arcum-admin with ARCUM_NATIVE_ADMIN_CONFIG (no arguments) behind the
configured HTTPS reverse proxy. Do not expose engine sockets or log tokens
or body content. No live money or browser mutations. All nine module views
require current grants and real native records. This is not a complete
production installation; independent ingest, signer custody and operator
write workflows are not yet qualified.

## Native Server enrollment

See [enrollment v3](enrollment/README.md). Master issues the selected read/write/expiry token from the authenticated Bridge. Server installer automatically claims and creates/renews the native Inventory record. Do not use the retired v1/v2 registration or key-approval CLI. New generation expiry is the selected token expiration. Older device records remain until renewed.

## Arcum Terminal 4.2.0 offline installer

Build the binaries from the intended Git commit and retain the build evidence before packing. Use an independently managed Ed25519 key for signing and deliver the corresponding trusted public key separately.

```sh
python3 installers/bundle.py pack BINARY_DIR BUNDLE SIGNING_KEY --version 4.2.0 --source-revision SOURCE_SHA
python3 installers/bundle.py verify-bundle BUNDLE TRUSTED_PUBLIC_KEY --expect-version 4.2.0
python3 installers/bundle.py stage BUNDLE PREFIX TRUSTED_PUBLIC_KEY --expect-version 4.2.0
python3 installers/bundle.py verify-stage BUNDLE PREFIX TRUSTED_PUBLIC_KEY --expect-version 4.2.0
```

The installer prints the authenticated product version and source revision, also available in `PREFIX/manifest.json`. `--expect-version` rejects other versions and older unversioned bundles before publishing a prefix. Use a fresh prefix for each installed version. An existing prefix requires its original bundle to verify. The source revision records the packer's build input claim. Native service activation and data migration require separate qualification.


Versioned release restart binding: signed bundle verification, staging and native lab/Bridge launch accept `--expect-source-revision SOURCE_SHA` alongside `--expect-version`. Fresh native laboratory state records the SHA-256 of the authenticated manifest in a private `release.json`; restart checks that exact binding before starting the engine. Existing unversioned laboratory state without a binding retains legacy behavior; versioned bundles cannot implicitly adopt it. No migration or production activation is implied.

The signed Bridge launcher accepts either a private local session file or an `arcum_auth` configuration for the route’s Ship. Keep the runtime config, Auth credential JSON and any Auth CA JSON outside the signed stage in protected directories.

Use `bundle.py pack --include-enrollment --version VERSION --source-revision REV` with the existing positional arguments to produce a format-3 lab bundle with `arcum-enroll`. Use the format-3-aware stager and independent Ed25519 public key. Older bundles remain supported.

Run a verified format-3 client under its unprivileged agent account with `python3 installers/native_enroll.py BUNDLE PREFIX TRUSTED_PUBLIC_KEY STATE enroll --origin HTTPS_ORIGIN`. Supply the token through standard input. The same launcher supports `status` and `observe` with the existing state directory.

For a focused development build, pass `--build-only` after the laboratory directory and before any fetch or vendor option. This checks the pinned source and builds the engine and workspace executables, including arcum-enroll.

## Checked product packaging

From a clean Terminal checkout, run `python3 -B installers/bundle.py pack BINARY_DIR BUNDLE SIGNING_KEY --product --include-enrollment`. This derives the product version from Cargo.toml and the source revision from the Terminal Git HEAD; it refuses dirty sources and mismatched staged Terminal executable versions before signing. The SSDB version stays independent. The binaries must be trusted outputs of the exact source build; the version check does not independently prove compilation provenance. Historical explicit-version fixture packaging is unchanged.

### Developer and release engineering only: prepare a signed V2 client build

Server users do not build the SDK or run these commands. They use the Server
enrollment shell installer; SDK build preparation is a separate release step.

Use a clean trusted Terminal checkout at the exact reviewed commit, Linux with
atomic no-replace rename support, Python 3.12+, and OpenSSL 3. Obtain the reviewed
Mini Horizon V2 SDK bundle, detached Ed25519
signature, and `tools/sdk_bundle.py` from its reviewed source. Obtain the approval
for the signer's **public** key independently of the artifact delivery path. The
preflight pins the SDK version, exact bundle and verifier hashes, and the exact
two Cargo manifest/lock overlays. An SDK or lock upgrade requires review and a
preflight pin update; do not regenerate the lock to make an error go away.

```sh
python3 -B installers/stage_v2_build.py \
  --source "$TERMINAL_CHECKOUT" --expect-terminal-revision "$TERMINAL_REVISION" \
  --sdk-verifier "$V2_SOURCE/tools/sdk_bundle.py" --sdk-bundle "$SDK_BUNDLE" \
  --sdk-signature "$SDK_SIGNATURE" --sdk-public-key "$SDK_TRUSTED_PUBLIC_KEY" \
  --prefix "$FRESH_BUILD_INPUTS"
```

The preflight writes a fresh `source/`, `sdk-prefix/`, and
`v2-build-inputs.json`; it does not edit the checkout. Keep the parent under
exclusive operator control and do not reuse a published staging prefix. A
reported uncertain publication requires inspection before reuse. There are no
signing keys or tokens in the stage. Use the existing authenticated Cargo
registry and exact Git-source caches, or a separately qualified offline
vendor configuration. The older two-source vendor helper does not cover the
multi-Git Terminal lock.

```sh
cargo +1.89.0 build --locked --offline --release --workspace --bins \
  --manifest-path "$FRESH_BUILD_INPUTS/source/Cargo.toml" \
  --target-dir "$SEPARATE_TARGET" \
  --features arcum-control/horizon-lab,arcum-control/mini-horizon-v2-client,arcum-connector/horizon-lab
```

This intentionally enables the V2 client rather than substituting a compatibility
build. It does not select a runtime, enroll a server, install or activate a
service, remove legacy state, build the separate SSDB engine, or qualify a
production release. Follow the protected runtime and release procedures
separately.
