# V4-007 — Signed metering evidence

Base 5e9a7910163dc56986670d51a550313069184c9f; engine remains
c2715349e4b3fdcfb517e6e86fd7510bdac91742. Local sandbox only.

Verify two independently pinned Ed25519 signatures over a fixed-width
allocation, quote/rate, actors, evidence, interval, measured consumption and
current key epochs. The review commits to the exact meter signature. Raw
reconciliation is module-private. No authentication route, durable claim,
ledger posting, native acceptance or live payment is implied.

Tests cover valid nested signatures, altered measurements and price,
wrong/shared keys, rotated epochs, invalid partitioning and a stable
independent SHA-256 encoding vector. See [local evidence](evidence/V4-007/local-checks.txt).
Local worktree: arcum-terminal-v4-local/current; action logs: sibling actions/.
