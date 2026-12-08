# Signed release and integration verification

- Integration parents: native bulk development `0c3637cbac37cf8d2d814af7910b04e737c79338` and signed release-state binding `02ab6c7fadf74ce4e43c8200c40b884e8309a3b3`.
- The native parent already contains the Mini Horizon infrastructure, parallel observation freshness and bootstrap qualification branch heads. Release-only code was kept byte-for-byte; shared documentation was combined without discarding native changes. 325 unchanged inherited files were checked against their expected Git blob IDs on the isolated server.
- Python installer/unit fixture suite: 56 passed. Node server component suite and canonical documentation guard: passed.
- Existing independently authenticated Linux x86_64 lab artifact: 4.2.0, binary source revision `809c68201841138e1d9e79d827fd0cee4ef90ba0`, pinned engine `c2715349e4b3fdcfb517e6e86fd7510bdac91742`. Signed manifest SHA-256: `27b20c72432f32a1b667392517a4e0df8541776deebc6a7e797c80a388941c21`.
- The real native fixture created its own fresh prefix and SSDB state, refused an incorrect source revision before staging, verified the exact private release-state digest, started and cleanly stopped the Bridge twice on a disposable loopback port (HTTP 200), and refused a mismatched release record before opening a listener.
- Reproduction: `python3 tests/native_release_smoke.py --bundle BUNDLE --key INDEPENDENT_TRUSTED_PUBLIC_KEY --version 4.2.0 --source-revision 809c68201841138e1d9e79d827fd0cee4ef90ba0 --fixture-parent TRUSTED_SHORT_PRIVATE_PARENT`. Requires a verified real-binary artifact and a trusted Linux x86_64 isolated lab, not production. The script retains its disposable fixture for inspection and does not activate operational grants.
- This is evidence for the signed release lifecycle and integration checkout. It is not an end-to-end qualification of the latest native File Manager, remote transport, Marketplace, upgrades, migrations or production activation. No inherited gate is silently closed.

See the logs in this directory.
