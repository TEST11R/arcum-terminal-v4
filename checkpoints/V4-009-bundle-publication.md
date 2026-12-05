# V4-009 — Interrupted signed bundle publication

Base e7af25471bad2855ba4a5d7168e4cafdf6a35b09. Engine pin
c2715349e4b3fdcfb517e6e86fd7510bdac91742. Sandbox only.

Pack and stage share a kernel-managed lock on the trusted parent. Pack
synchronizes bytes and signed metadata before rename; a failed directory
sync after rename reports uncertainty and leaves the visible bundle alone.
The read-only verify-bundle command authenticates the manifest and checks the
six exact files without staging them. No service or rollback is invoked.

53 installer/import tests passed, including actual child process loss before
and after the pack rename and a targeted directory-sync fault. Pack,
verify-bundle, stage, verify-stage and exact byte comparisons passed for
six compiled development binaries. No native gate closed.

Local worktree: arcum-terminal-v4-local/current. Logs: sibling actions/.
[Local evidence](evidence/V4-009/local-checks.txt).
