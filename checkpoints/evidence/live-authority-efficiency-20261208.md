# Live Bridge authority efficiency — 2026-12-08

Product commit b745a17a02efd652675e84317abc98e5015f8766; native group regression commit 4e1f66d1daa6f2a9e3c83ea120b6d91af8d0c6fc.

The live Ship's native reads were intermittently returning 503. Replace policy Locate + Read with one bounded unique-key Match, preserving the native address/version and final fence. Do not fetch organization records for grants that do not depend on group membership. Group grants still require the exact group revision and assignment.

Actual srv22075 native enrollment/rotation fixture passed (12.85s); extended group-scoped Inventory and workspace fixture passed (19.82s), including stale authorization refusal after unassignment. Compiled store and control with existing pinned dependency artifacts. The first build was killed by host OOM; a private 1 GiB nonpersistent swap file was enabled. The first canary refused startup; the second canary passed authenticated native reads. No policy, account, enrollment or engine data changes.

The existing live Bridge binary was atomically replaced, with the previous binary preserved and rollback-on-failure. Authenticated bootstrap 200, Inventory 200, both workspace requests 200. The deployed binary hash matches the successful canary. HTTPS session 200.

Re-enabled the previously paused srv22075 observation timer after successful real signed observation. Both srv22073 and srv22075 returned fresh signed observations through authenticated live workspace API requests in the final smoke. No fabricated samples. Smoke timings: bootstrap 8.67s, inventory 8.35s, srv22073 workspace 19.45s, srv22075 workspace 17.11s. These are successful individual requests, not sustained-load reliability or interactive browser qualification.

Evidence and rollback: /data/arcum-lab/live-authority-efficiency-20261208 (build-retry.log, enrollment-regression.log, group-test.log, canary-retry.log, cutover.log, live-telemetry.log, deployed.sha256, old-operations). Swap retained temporarily because available RAM was insufficient for safe swapoff with headroom; mode 0600, no fstab entry.

Ship remains LOCKED, tools and lease issuers remain empty, FileRuntime is unmounted. Remote terminal, File Manager and other execution routes are not qualified or activated. No production gate closure. Monitoring is passive signed telemetry, not execution permission.
