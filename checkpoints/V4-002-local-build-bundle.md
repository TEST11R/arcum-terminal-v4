# V4-002 — Local build and signed lab bundle

Parent 717f404c30665e1868ca719010d41128c576782a; engine pin c2715349e4b3fdcfb517e6e86fd7510bdac91742. Owner requested local bulk development, download required tools, and no GitHub Actions. The actual local sandbox has Debian 13, no cargo/rustc on PATH, and DNS resolution failures for official Rust, crates.io, GitHub and Debian download hosts. A public Rust channel retrieval also failed. No VPS used. All prior source, mapping IDs and runtime gates remain.

## Implemented and checked

- installers/bundle.py: packages six allowlisted executable files into a fresh lab-only directory, hashes bytes, signs manifest with Ed25519; signature verification requires a separately authenticated public key and delegates to existing digest-verified staging. No service activation or migration.
- tests/test_bundle.py: nine new fixture tests, including wrong key, manifest/binary mutation, missing/symlink signature, bundled trust key, failed pack cleanup and existing destination preservation. Together with nine prior tests: 18/18 local tests passed with synthetic bytes/executables, not actual Rust/SSDB binaries.
- scripts/build-local.sh: clean explicit local checkouts, exact engine pin, optional locked dependency fetch, offline build, documentation guard, workspace and real native live suites, release binaries and per-step exit records. Shell syntax checked and initial missing-Cargo refusal observed (exit 2); complete runner not executed. No build or native runtime proof.
- New source/test/runner Git blob hashes match tested local files: bundle.py f09c1d1f05a6603aff22a4b1a7a6f6c3dc8f7574, test_bundle.py dba7300f78f42117f648548d19a16f004a736bc9, build-local.sh e38e1f05aac77c5079b13cd2d0dc1a1ce803e41d.

## Evidence and resume

Local workspace /mnt/data/arcum-terminal-v4-lab/source; actions /mnt/data/arcum-terminal-v4-lab/actions. [Installer test output](evidence/V4-002/bundle-tests.log), [build refusal](evidence/V4-002/build.log), [download attempt record](evidence/V4-002/download-attempts.log). Prior checkpoint remains in parent history; evidence retained. Current full documentation guard not executed locally because full repo is not materialized. No production claim or acceptance gate closed. Signed lab staging is not a one-click running deployment; independent publisher trust, actual builds, provisioning, service health, secure custody, upgrade/rollback and remaining functional gates still need qualification.
