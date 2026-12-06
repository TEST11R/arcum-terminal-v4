# Native authenticated Bridge file listing

Pinned SSDB-GRID c2715349e4b3, real Rust Bridge listener and native file worker fixture ran on srv22075 as UID 994. The real session endpoint returned a secure cookie. Exact authorized request returned 200 with the signed listing for one scoped native directory. No session returned 401, and an authenticated request with a different Origin returned 403. The production binary remains fail-closed without a provisioned runtime. The test uses plain loopback HTTP to exercise the reverse-proxy application contract and a worker thread, not external TLS, a browser, distinct worker processes or production deployment.

Final source (test-only dependencies): pinned offline compile and documentation guard passed, native fixture 1/1 (29.60 s). File Manager helper and Bridge read/stale-selection regressions passed.

Checkout: /mnt/arcum-lab/arcum-terminal-v4/file-loopback-http.D3njgqhQ/source. Evidence: ../actions/qualification.log, ../actions/status, ../actions/qualification-http.log, ../actions/composed.status, ../actions/ui-regression.log. The development VPS Bridge was not changed.
