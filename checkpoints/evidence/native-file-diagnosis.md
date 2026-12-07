# Native File Manager admission and worker evidence

The Server Lab instrumented HTTP fixture returned 403 with a denial in authority preparation. Its output is recorded in `/mnt/arcum-lab/arcum-server-workflow.6tzJy4/native-diagnosis.log`.

A later isolated candidate started the existing five-second snapshot age window after the store read and fence recheck. It retained the original signed observation, enrollment, issuer, allocation and lease deadlines. The candidate was built with the existing offline locked Rust toolchain and exercised through the native fixture.

| Fixture | Result |
| --- | --- |
| Authenticated HTTP File Manager | HTTP 503 after the earlier HTTP 403 on the instrumented build |
| Non-root signed token and worker | Lease accepted, followed by worker `Authority` denial in `serve_unix` |

Both candidate fixture processes exited 101. The detailed logs are `native-completion-http.log`, `native-completion-token.log` and `native-completion-exits` in the same lab directory. The earlier successful lower-level run remains in `native-timing.log`. The candidate changes are isolated on the lab and the deployed and release binaries were not updated.

The next diagnostic needs to separate the worker’s signed-proof load, exact authority checks and lease expiry before a binary is eligible for promotion.
