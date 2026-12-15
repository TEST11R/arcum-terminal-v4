# Release and custody evidence — 2026-12-15

Recovered actual srv22075 evidence: a194d29 portable runtime library tests exit 0 (Connector 18 passed/4 ignored, Bridge 83 passed/3 ignored). Concurrent d7cae8d destination drain tests exit 0 (4 passed), 640e9ab supervisor deadline tests exit 0 (3 passed), and final Horizon-enabled release binaries at 640e9ab exit 0. Clean source and all six binary SHA-256 records rechecked. SSDB engine build at 8cf908c and Mini Horizon SDK release build at 3fb5ec0 launched separately as job_e512e56b62ad; results not yet observed. No live deployment or signed bundle claim.

Workspace `/data/arcum-lab/terminal-runtime-check.L3cZAHhp`.
Logs: `portable-runtime-tests.log`, `destination-drain-tests.log`, `supervisor-deadline-tests.log`, `final-horizon-release-bins.log`, corresponding `.exit` records; `final-horizon-release-source.txt`, `final-horizon-release-bins.sha256`. Binaries under `/data/arcum-lab/final-integration.n6ZCcdpz/targets/terminal/release`. New source requires a new release build before signing.
