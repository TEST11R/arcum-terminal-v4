# Runtime launch and integration build — 2026-12-15

At 00ea95afd709f5546706e61f473ce2970550dc98 on srv22075 `python3 -B -m unittest discover -s tests -p test_native_bridge_auth.py` exited 0 (5 passed) and `sh scripts/verify-docs.sh` exited 0. The earlier exact e00a44d startup docs also passed. Native integration build at e00a44d with Mini Horizon 3fb5ec0: original upstream dependency could not resolve offline; isolated lab-only manifest selecting the previously tested local client compatibility candidate at libssdb-range-review.ljkFpIJT/source resolved 227 packages, `lock-v3.exit` 0. Cargo check was interrupted by the gateway timeout while waiting on disk I/O, but the actual cargo process subsequently continued compiling; final exit not observed. Do not infer Rust success from gateway status. The release pin and lock are unchanged. No production service changed.

- `/data/arcum-lab/final-integration.n6ZCcdpz/bridge-runtime-launch-tests.log` and `.exit`
- `bridge-runtime-launch-docs.log` and `.exit` in the same directory
- `/data/arcum-lab/terminal-runtime-check.L3cZAHhp/lock-v3.log` / `.exit`, `check-v3.log` / `.exit` (check exit not observed)
- Local disposable graph uses exact source blobs 0bc4c74cf9db7f0724abfe7793da0a7eed7aa52e and e51c91e51943a4c4b55b913d4e8338c4f979256c. The official repository remains pinned to its original revision until portable resolution and review.
