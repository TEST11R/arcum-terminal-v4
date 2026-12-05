# Current continuation — V4-011

**Only active continuation:** [V4-011 native authority fence](V4-011-native-authority-fence.md).

Engine pin: c2715349e4b3fdcfb517e6e86fd7510bdac91742. M00 development build readiness and MAP-01 profile matrix verified. Ubuntu 24 V4-010 full 108 workspace tests, actual six-bin signed staging and two native staged tests passed; Ubuntu 26 focused 49 unit and two native tests passed. V4-011 native Master-only Pilot mutation and durable fence/intent passed isolated rerun; first concurrent test failure retained. Remaining 32 gates and target runtime integration open. Legacy store/control failures retained. No GitHub Actions, deployment, payment or critical activation.

V4-011 reconciliation hardening (Ubuntu 24.04): reject physical intent rows at/beyond the authorized next-row fence, reserved row 1, row 0 and zero native versions. 11 store unit tests and the real native fenced membership fixture passed, including direct injection of an otherwise valid out-of-fence intent, valid intent reconciliation, concurrent CAS, restart and cross-Ship isolation. No additional full gate closure or runtime wiring.
