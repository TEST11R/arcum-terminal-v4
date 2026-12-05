# V4-006 — Local build, metering evidence and signed staging

Base: 2f28afc231b63fd10e6d2961a8e6bbf0943174aa. SSDB-GRID pin:
c2715349e4b3fdcfb517e6e86fd7510bdac91742. Local cloud workspace only;
no VPS, GitHub Actions, service activation or payment.

- Offline locked Rust workspace: 103 passed, including four new metering
  cases. Installer/import fixtures: 44 passed. Rust workspace binaries
  and the pinned SSDB binary built successfully.
- Exact, already-authenticated, independently reviewed allocation evidence
  can now be reconciled. Holds, posting, provider APIs and durable evidence
  authority are not granted by this code.
- Mapper test uses the documented executable environment and a dedicated
  short fixture path. It provisioned four real native profiles, then correctly
  showed the actual engine startup refusal: Operation not permitted (os error 1).
  No native runtime gate closed.
- Six real built binaries were signed and staged with a disposable local key.
  All staged bytes matched; no service was started. This is not qualified
  release or one-click installation.
- Local worktree: arcum-terminal-v4-local/current; action records: sibling
  actions/. See [local evidence](evidence/V4-006/local-checks.txt).
