# Native signed terminal runtime — Shellway evidence, 2026-12-08

The tested product code is the independent attestation worker commit cf98e58cc76cf60140fdb95823c9de5bf7a2ca52 plus this delivery and fixture change.

- Actual changed store, connector, domain/fleet dependency graph, control and updater compiled directly with Rust 1.89 and cached pinned dependency artifacts on srv22075. This is not a full locked Cargo workspace qualification.
- Connector suite 13 passed, 0 failed, 2.53s, as non-root; scoped AFP1 refusal, real PTY, exact replay and authority-source outage closure.
- Actual pinned SSDB terminal claim regression 1 passed, 0 failed, 24.92s.
- New actual native integration test `native_terminal_claim_to_attested_pty` passed (1 passed, 0 failed, 21.52s). Disposable native SSDB, token enrollment, explicit scope binding and grant, exact signed lease and claim, control-side ATO4 delivery, independent signing key for fresh native attestations, real /bin/cat PTY under non-root account, signed-frame output and native cancellation. The test retained CancelRequested rather than pretending local closure proves independent job completion. Test composition is one machine and one test process with distinct keys; not a separate service process or canonical ANP/ZERO.
- Documentation guard passed after both changes. The combined build's actual authenticated native HTTP read (16.80s) and separate-worker/attestor write (15.68s) both passed; no terminal regression to finite file delivery.

Live: a parallel Bridge deployment restored read-only native APIs and both device observation timers. The fresh authenticated smoke in this batch returned 200 for bootstrap and inventory but 503 for workspace. A final fresh smoke also returned 200 for login/bootstrap and 503 for inventory. Do not call live monitoring reliably available. No Ship mode, grant, deployment binary or production gate changed by this terminal batch.

Evidence directory: /data/arcum-lab/terminal-attested-runtime-20261208 (build.log, connector.log, mapper.log, e2e-build.log, e2e.log, docs.log, docs-final.log, file-read-http.log, file-write-http.log, live-final.log).
