# V4-011: private Linux attestor endpoint, isolated qualification
- Source parent: b405c62cc0bb7be5e30396cdbd6b632b4a376e25. SSDB pin: c2715349e4b3fdcfb517e6e86fd7510bdac91742.
- Tested executable SHA-256: 93d026557aaf17809a3e03d34a78dc4056525fc715b4898709b262ad55f3e59e. Exact pre-evidence source tree: ec6cfa26e725696c2e4946f63865ba9048167b51.
- File authority framing and wrong-peer tests: 3 passed. Canonical manifests restored, documentation checks passed.
- First two isolated native HTTP runs returned 503 before the attestor/worker success markers (5.00 and 4.96 seconds). Cause unconfirmed; this is not a reliability pass.
- An identical-binary run with process/socket tracing passed at 19:22:08 UTC, December 6, 2026 (43.11 seconds, exit 0): native login, 401 without session, 403 with wrong Origin, 200 signed typed listing. Separate non-root attestor and worker (same fixture UID) used kernel-reported process credentials; the attestor signed a proof for the current durable native claim.
- Authorized lab: srv22075. Working directory: /mnt/arcum-lab/arcum-terminal-v4/file-attestor-peer.mhPIHKQK/source. Raw action files in ../actions/: qualification.log, qualification-http-first.log, retest-http-failed.log, trace-http.log, composed.status and qualified-binary.sha256. No trace data or fixture keys are published.
- No independent OS account custody, owner dashboard rollout, browser regression for this endpoint, or production readiness is claimed. Ordinary Bridge startup still does not mount the file runtime.
