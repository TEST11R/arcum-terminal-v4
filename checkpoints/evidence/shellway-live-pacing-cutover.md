# Shellway live laboratory Bridge cutover — 2026-12-08

Source revision d91cbd6fb789df5a9fd6582b2f6063135766974b. Verified 104 runtime source/crate-manifest Git blob hashes, zero mismatches, against the consolidated branch. Built the clean control library and operations binary on srv22075 using Rust 1.89, previously built exact pacing candidate store and existing dependency artifacts. No diagnostic logging patch in the deployed binary. This was a local artifact build, not a signed installer or a reproducible-release claim.

Candidate SHA-256: 82ca60fe8deb0a5382d46f2e5c4ec48e595fd36454f5fdd1e958877716e0532f.

Initial isolated canary startup refused native configuration. The baseline started on the identical config. A fresh candidate attempt succeeded: HTTP 200 health, 401 unauthenticated Bridge, 200 authenticated Bridge, bootstrap, inventory and both enrolled server workspaces. The initial refusal remains evidence of intermittent startup failure; no configuration validation was weakened.

Promoted the exact canary-tested binary to the existing development Bridge using the rollback-protected cutover. Old executable retained; database, configured routes, existing session credentials, Ship mode and execution grants unchanged. A temporary 180-second probe credential was issued and removed through the existing protected session-store API (which also prunes expired sessions). Post-cutover smoke: health 200, unauthenticated Bridge 401, authenticated Bridge/bootstrap/inventory and both resource workspaces 200. Bootstrap 7.42s, inventory 13.45s, resource workspaces 30.38s and 18.23s. Public HTTPS session returned 200 with certificate validation enabled. Deployed executable SHA-256 matched the candidate. SSDB and Bridge services active.

srv22073 had fresh signed observation in the live smoke. srv22075 had no fresh observation, and a subsequent one-off observation attempt was refused or uncertain. Periodic local observation remains paused. No FileRuntime was mounted: both resources remain LOCKED, zero execution tools. The read-only canary and live smoke do not prove browser sign-in, remote effects, canonical ANP, Mini Horizon attachment, or production qualification. No acceptance gate closed.

VPS evidence: /data/arcum-lab/bridge-pacing-deploy.3tUoJ9/ (source-manifest.txt, build.log, canary.log, canary-retry.log, cutover.log, deployed.sha256, old-operations). The normal Bridge site now serves the consolidated native binary, with the verified current UI assets embedded.
