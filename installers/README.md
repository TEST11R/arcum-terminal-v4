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

For explicitly build-only work, without a native test/listener environment:

    sh scripts/build-local.sh V4_CHECKOUT ENGINE_CHECKOUT LAB_DIR --build-only
    sh scripts/build-local.sh V4_CHECKOUT ENGINE_CHECKOUT LAB_DIR --build-only --vendor VENDOR_DIR

Use trusted complete clean checkouts, Rust 1.89+ and the same locked dependency inputs. --fetch is still an explicit opt-in and cannot be combined with --vendor. Both existing full mode and build-only verify exact committed engine pin and lock bytes, the supplied vendor identity/config if applicable, documentation and stable observed source revisions. Both optimized builds write to a fresh lab run. Build-only does not run installer, Rust unit or native integration tests and does not create the native socket fixture directory. The six regular ELF outputs, their absolute paths, SHA-256, byte sizes, ELF machine/class from the headers and captured revisions/lock hashes are recorded in the local artifacts.json with tests: not-run and qualification: lab-only. This informational receipt is not a signing or staging input, does not establish platform compatibility, and never implies a native pass. Omit --build-only to execute the original test pipeline; a failed native test must remain a failure. The source/toolchain and lab directories are caller-controlled; observed drift refusal does not lock other developers.

The mode/receipt regression was executed with real disposable Git histories and inert command fixtures, not a real Rust or pinned engine build. Actual full pinned source checkout and toolchain must be provided for artifact production.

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

Before creating the vendor tree, report the complete locked registry cache gaps without preparing a destination:

    python3 installers/prepare_vendor.py V4_CHECKOUT ENGINE_CHECKOUT CRATE_CACHE --check-cache

This accepts the same exact clean Git checkouts and pinned committed lock plan as normal vendor preparation. It reads only each required ordinary .crate archive, never follows a symlink, never extracts, downloads, accesses credentials or runs Cargo. A missing cache directory is reported as missing archives, not created. JSON includes the captured revisions and lock digests, unique required and checksum-verified registry counts, a sorted list of all gaps (archive filename, locked SHA-256 and reason), and always declares build_ready and vendor_created false. Reasons include missing, checksum-mismatch, not-regular, unreadable, oversized and changed-during-read. The plan is bounded to 4096 unique registry packages with 255-byte filenames and the existing 512 MiB per-archive limit. Exit 0 means no observed registry checksum gaps, exit 3 means gaps remain, and exit 1 means the input/plan was refused; none establishes build qualification. The normal destination-based vendor preparation remains a separate fail-closed operation. Full pinned private source import, compiler, actual dependency extraction, locked build and native tests still remain independently required.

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

## Offline native backup and restore drill

Use the original Linux x86-64 versioned lab stage and the matching signed
bundle. Stop the supervisor and all other writers first. Keep the original
engine, its private keys, and its current storage generation available.
A backup alone cannot recover a lost engine. This drill never activates
restored data.

Set BUNDLE, PREFIX, KEY and STATE to the original private installation
paths. Set VERSION and REV to the verified version and full Git revision.
Choose an unused SNAPSHOT directory under a trusted private parent, outside
the bundle, stage and state.

```sh
python3 installers/native_recovery.py backup "$BUNDLE" "$PREFIX" "$KEY" "$STATE" "$SNAPSHOT" \
  --expect-version "$VERSION" --expect-source-revision "$REV"
```

Retain the returned manifest_sha256 in a separate trusted record. Set
DIGEST from that record. Do not derive it from the directory being checked.

```sh
python3 installers/native_recovery.py restore-check "$BUNDLE" "$PREFIX" "$KEY" "$STATE" "$SNAPSHOT" \
  --expect-version "$VERSION" --expect-source-revision "$REV" --manifest-sha256 "$DIGEST"
```

Backup exports ship.bin and commercial.bin with the staged SSDB tool.
The manifest binds their digests to the release, tenant, storage identities,
epochs, profiles, limits and table metadata. The backup contains no account
session file, engine keys or connection files. Protect all three files.

Before starting either export and after each native return, the supervisor
checks both original apps' exact storage identity, epoch, catalogue digest
and opaque committed-root fingerprint. It also confirms that each completed
native export still has the same digest, and that the output set contains
only the two expected export files before publishing the manifest. A detected
change stops the pair without publishing a successful manifest and preserves
partial files for inspection. The root fingerprints are transient offline
observations, not native generation proofs or new persisted manifest fields.
The original exclusive offline requirement remains mandatory; these checks
do not give the two sequential native exports an atomic cross-app guarantee,
or protect against an unrelated writer deliberately restoring observed bytes.


Restore-check validates both exports before starting the first restore.
It also verifies both original table catalogue digests and checks that each
restored `names` catalogue exactly matches the original ordered names and native
table IDs. Catalogue files must be private, single-linked and at most 256 KiB.
After each native restore return, both original source points and the
complete backup set must still agree with the initial capture and the
external manifest digest. A mismatch stops the pair without a success
receipt; partial isolated copies stay available for inspection. Recovery
reads refuse observed replacement, aliasing or modification of named
private files during fingerprinting. The format-1 manifest and native
engine authentication are unchanged.
On success it prints two labels for private directories beneath
STATE/db/restores. The original app connections and routes stay in place.
The drill does not reconnect these copies, migrate schemas, start services
or prove application-level recovery. Each run consumes additional storage.

For an offline native metadata-only regression, use the exact pinned SSDB
executable and an independently checked digest, with a fresh private fixture
parent. This creates synthetic state, never opens a listener or reconnects:

```sh
python3 tests/native_recovery_catalogue_offline.py --ssdb "$SSDB" \
  --engine-sha256 "$SSDB_SHA256" --fixture-parent "$PRIVATE_PARENT"
```

A failure may leave partial backup or restore directories. Preserve them
for inspection. Do not reuse a failed destination or treat an existing
directory as proof of completion. The supervisor lock coordinates the
native lab commands only. External SSDB writers must remain stopped.

### Testing restored data in a disposable engine

Do not run SSDB reconnect against the original Bridge engine as a way to
inspect a backup. With the pinned engine, reconnect republishes connection
files and advances the policy epoch even for existing applications. The
previously pinned Bridge routes then fail identity checks.

In a full source checkout, the optional smoke test below creates a second
fresh disposable engine for readback. It never accepts an existing state.
The smaller recovery archive supports the default smoke test only.

```sh
python3 tests/native_release_smoke.py --bundle "$BUNDLE" --key "$KEY" \
  --version "$VERSION" --source-revision "$REV" --fixture-parent "$PRIVATE_PARENT" \
  --check-restored-rows
```

Use a short private absolute parent, a non-root Linux account and the
locked offline Rust build environment. The test reads all six bootstrap
rows with the pinned client. It checks the restored Master, the commercial
fence and refusal of old route descriptors. It also checks authenticated
reads and session revocation on the original restart fixture. Neither the
test nor restore-check switches the active application to a restored copy.
