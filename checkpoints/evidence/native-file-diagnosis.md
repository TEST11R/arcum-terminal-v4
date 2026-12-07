# Native File Manager admission and worker evidence

The Server Lab instrumented HTTP fixture returned 403 with a denial in authority preparation. Its output is recorded in `/mnt/arcum-lab/arcum-server-workflow.6tzJy4/native-diagnosis.log`.

A later isolated candidate started the existing five-second snapshot age window after the store read and fence recheck. It retained the original signed observation, enrollment, issuer, allocation and lease deadlines. The candidate was built with the existing offline locked Rust toolchain and exercised through the native fixture.

| Fixture | Result |
| --- | --- |
| Authenticated HTTP File Manager | HTTP 503 after the earlier HTTP 403 on the instrumented build |
| Non-root signed token and worker | Lease accepted, followed by worker `Authority` denial in `serve_unix` |

Both candidate fixture processes exited 101. The detailed logs are `native-completion-http.log`, `native-completion-token.log` and `native-completion-exits` in the same lab directory. The earlier successful lower-level run remains in `native-timing.log`. The candidate changes are isolated on the lab and the deployed and release binaries were not updated.

The next diagnostic needs to separate the worker’s signed-proof load, exact authority checks and lease expiry before a binary is eligible for promotion.

## Worker proof timing

The instrumented non-root fixture admitted the lease. It had 14 seconds remaining at worker proof entry and 10 seconds after refreshing the native operation. The claimed-authority check returned `Authority` with zero seconds remaining. The run finished with one failure. This confirms lease exhaustion during worker authorization in that run. The full HTTP fixture has not been qualified by this measurement.

The lab log is `native-proof.log`. The timing-only instrumentation was restored after the test and no deployed binary was updated.

## Shared-snapshot candidate

An isolated candidate read operating policy and enrollment generation on the existing native snapshot. Preparation and worker proof retained the final fence recheck, and admission and dispatch retained the expected fence in the atomic commit. The signed observation, issuer and lease deadlines stayed in effect.

The authenticated HTTP fixture returned 503 and exited 101. The separate non-root signed-token fixture passed in 107.42 seconds, including native SSDB attestation, directory listing, signature verification and cancellation denial. In that pass, the fresh resolution took 1.56 seconds and admission took 3.95 seconds.

Server Lab logs are `native-batch-http.log`, `native-batch-token.log`, and `native-batch-exits`. The candidate remains isolated in Server Lab. Neither the live nor the release binary was updated.

## HTTP delivery clock rejection

The instrumented native HTTP fixture on the shared-snapshot candidate logged the internal delivery error class `Clock` and returned HTTP 503. The fixture exited 101 after 146.13 seconds. This run classified the rejection but did not identify the specific clock check. The lab log is `native-http-class.log`. The temporary class logging was removed from the lab source after the run.

## Refresh-before-signing candidate

The isolated candidate refreshed the native operation before signing, so that refresh did not consume the signed lease lifetime. It kept the same expiry limits and exact admission checks. The pinned offline build passed, but the authenticated HTTP fixture still returned 503 and exited 101 after 163.68 seconds. This second run did not include the temporary error classification.

The Server Lab logs are `native-sign-order-build.log` and `native-sign-order-http.log`. The candidate remains lab-only. No live or release binary was updated.
