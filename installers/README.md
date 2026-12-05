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
