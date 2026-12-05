# Native membership intent reconciliation regression

Ubuntu 24.04, srv22075, isolated laboratory; source parent 3e6b3c2f2e2448f9d08e315751abbdc317f2a2e8. Pinned SSDB-GRID c2715349e4b3fdcfb517e6e86fd7510bdac91742; offline path substitution of exact libssdb inputs used in the lab only, then manifest/lock restored. Source blobs: ship_authority.rs b92aa51046e740e548bc9e3c14500a726e9307fe; mapper_live.rs 06b1797498ebc665dcf837c0240d849dd6a8acca.

Commands and exit evidence:

- `cargo test --offline --locked -p arcum-store --lib`: exit 0, 11 passed.
- `cargo test --offline --locked -p arcum-store --features live --test mapper_live native_ship_membership_snapshot -- --nocapture`: exit 0, one passed (81.55s), one filtered out.
- `sh scripts/verify-docs.sh`: rerun after restoring Cargo.toml and Cargo.lock; initial guard during temporary substitution failed as expected.

Workspace `/mnt/arcum-lab/arcum-terminal-v4/intent-reconcile-cRxZ0W/`, logs under `actions/`. Tests exercised native Master-only mutation, same-table atomic intent, concurrent CAS, independent out-of-fence intent injection (rejected), legitimate intent retained, restart, duplicate Master denial and other Ship unchanged. No runtime, deployment, payment, critical activation or additional gate closure. Legacy store/control failures retained.
