# Native terminal admission — 2026-12-08

Source commits: 492824ec01209b1064f79e18dc613496aa2b3a0d, 635195c47a887aadf93f12b1ddfb0275bae83ddc, 6659cb088d0cfc7dadc8eea8795825e58a747db5.

Environment: srv22075 isolated lab /data/arcum-lab/terminal-admission-20261208; Rust 1.89, actual native SSDB, non-root connector account. Direct compilation of changed domain, fleet, store and connector crates using existing dependency artifacts. Cargo manifest and lock restored; documentation guard passed. Cold-cache full workspace Cargo check stopped under resource pressure; not a full workspace qualification.

Executed native mapper regression: 3 passed, 0 failed (72.71s). Actual read, write and terminal claims, substituted dispatch, forged signature, incorrect device, exact dimensions and cancellation denied. Log: mapper-regression.log.

Executed connector regression: 12 passed, 0 failed (2.55s), including terminal ATO4 open, exact operation digest, peer PID/UID, durable nonce, actual non-root PTY input/output and locked-mode revocation. Log: connector-regression-retry.log. Initial fixture assertion corrected to verify original.txt is preserved following conditional removal; no authority weakened.

This is an implemented native admission/PTY component, not an enabled browser-to-remote terminal. Independent live proof source, runtime composition and cross-host end-to-end operation are not qualified by this run. No change to live Ship LOCKED policy, permissions, SSDB pin or production gates. No new live service deployed by this batch.
