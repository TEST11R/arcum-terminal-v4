# Server Inspector latency

Base: `9d8266549b2fb40c6b1cf282ee198a5cb0f1d74b`. Isolated cloud source: `arcum-terminal-v4-local/inventory-fix`; action logs in `arcum-terminal-v4-local/actions/inventory-fix-9d82665/`. SSDB-GRID pin unchanged.

Before the change, the authenticated live browser listed two Server resources. Selecting srv22075 left the inspector on “Resolving registered operations…” during the observation. The separate lab operator reported about 56 seconds for srv22073 after disk relocation and a proxy timeout mitigation.

The inspector no longer calls the whole Inventory graph projection before repeating resource and organization reads. It still validates the selected member InventoryRead grant and target against one fence and rechecks native state before publishing. Pending tabs expose no operations; timeout, fetch-body timeout, upstream 504, stale selection and fail-closed behavior have deterministic UI regression checks.

Targeted locked offline Rust suites: 58 passed (control, store, schema). Both Node suites and the documentation guard passed. Changed Rust files pass rustfmt; unrelated existing workspace formatting differences were left untouched. The disposable native fixture compiled, but this sandbox refused to start `ssdb serve` with `Operation not permitted (os error 1)`; the native assertions did not run. No live deployment, after-change latency measurement, remote operation runtime activation, or acceptance closure is claimed.
