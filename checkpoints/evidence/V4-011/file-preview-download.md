# Scoped File Manager read-only Chromium qualification

On 2026-12-06, the exact fast-browser-flow test binary (SHA-256 7acbfcd19814a26aea2d3301d00f7678cfed6c37189cba1478b647c25e86c871) completed the isolated Linux non-root fixture with pinned SSDB-GRID c2715349e4b3. The test output recorded pinned HTTPS preflight 200, canonical sign-in 200, four separate successful native worker children, and directory listing, preview and byte-exact download in Chromium. Parent test: 1 passed, 0 failed, 226.93 seconds. Writes remained disabled.

Source parent: 517883b17967a30c2d88495025ae2370b3ef7e12. Original fixture evidence: file-preview-fast.PKpGqxNJ/actions/{retest-exact.log,retest-binary.sha256,composed.status,browser-fixture-result.log}. The earlier failed cases are retained. Same-host isolated composition is not a qualification of a remote peer or separate deployment trust custody. The live Ship runtime remains unmounted.
