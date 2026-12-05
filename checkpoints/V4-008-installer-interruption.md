# V4-008 — Verified installer interruption

Base 0fef5eceef5682c9f39f8b2dacbfb2f148d63dbf; engine pin
c2715349e4b3fdcfb517e6e86fd7510bdac91742. Local sandbox only.

Fresh stage now uses a kernel-managed cooperative lock and synchronizes
staged data and metadata before publication, then synchronizes the parent.
A failed post-rename sync preserves the visible prefix and reports uncertainty.
The verify-stage command checks the prefix against the original authenticated
manifest and confirms its six binaries, empty data directory and inert status.
It never edits or starts that prefix.

Five tests cover read-only verification, wrong key/tampering, injected
parent sync failure, and real process kills before and after publication.
All six real built binaries passed the lab-only signed verification.
No physical power-loss, binary upgrade, or service qualification is implied.

Local worktree: arcum-terminal-v4-local/current; action logs: sibling actions/.
See [local evidence](evidence/V4-008/local-checks.txt).
