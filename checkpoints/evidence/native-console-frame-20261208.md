# Console frame-processing regression

Native Console frame processing: drain exactly one already-available bounded input frame, including header and payload, under the same fresh authority proof; immediately attempt the bounded output frame while that proof is current. Retain partial frames with their original timeout and fresh proof on subsequent steps. No widened timeouts, cache fallback, automatic replay or completion claim. A same-host HTTP integration fixture initially reproduced HTTP 503 with worker frame timeout, then passed authenticated open, input/output, resize, close and same-account different-credential rejection with stock SSDB, persistent disk, shared pacing and a non-root PTY (64.55s, exit 0). Test uses separately scoped fixture signing keys in one process and /bin/cat, not a live remote shell or browser. Canonical ANP/ZERO, independent closure and deployed runtime remain unqualified.

## Captured build/test evidence

```text
256ddc86a112d696e8bf9d803a01b1a2d99e8e39
7dc322fbfba8f8911f58a4cfaea11cbed5d949a5
0

running 1 test
test native_terminal_http_flow ... PASS native authenticated Console HTTP open/input/output/resize/close and exact credential isolation; same-host non-root PTY, no closure claim
ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 64.55s

fdfc3e635bd4e9cac895aadf2cb807d0cc5765bf20e2b77caea2f51fec64030b  /data/arcum-lab/console-frame-fix.RObVA0/terminal-e2e
337b7aa7654c45e2d7a32302137f0933db54054134da821ca348110b8df77d75  /var/lib/arcum-cfix.uyuNyr/test.log
[exit 0]
```
