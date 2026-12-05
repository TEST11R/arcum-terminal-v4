# V4 offline bundle staging

Development-only first step toward one-click installation. Requires Linux and Python 3.9+; no package installation, root, external network, service start or live data access. Use a fresh prefix whose parent is a trusted real directory owned/controlled by the installer operator. Bundle directory must be separate and trusted; no untrusted concurrent writers. No production release bundle has been built.

Command:

    python3 installers/install.py /path/to/bundle /path/to/fresh-prefix TRUSTED_MANIFEST_SHA256

Bundle contains six regular files: ssdb, arcum-operations, arcum-admin, arcum-connector, arcum-mcp, arcum-schema. The manifest.json format is JSON with format: 1, engine_revision: c2715349e4b3fdcfb517e6e86fd7510bdac91742, qualification: lab-only, and files: a map of those six exact filenames to SHA-256 digests. Obtain the manifest digest from an independently authenticated publisher; a digest supplied alongside a malicious bundle provides no authenticity. Installer verifies and stages bytes only, not executable validity. It publishes bin/, config/, data/ and manifest.json under the fresh prefix with lab-only status and services_started false. Failed staging removes temporary files and does not alter an existing prefix. Cooperative lock only; crash cleanup, signed manifest and production upgrade protocol remain open.

Test (synthetic bytes, not executable release):

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v

Next: reproducible Rust/native SSDB build, signed versioned bundles and architecture/OS checks, dedicated user/service configuration and private native socket, enrollment and qualified native schema provisioning, health checks, migration/backup/rollback, release qualification. Never represent this stage as a running application or a qualified one-click production installer.
