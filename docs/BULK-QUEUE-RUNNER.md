# Local bulk queue runner

Development-only Python 3.9+ tooling; not part of the Rust runtime. From a trusted checkout:

    python3 scripts/run-bulk-queue.py --queue docs/reference/bulk-test-queue.json --all-local

The default is a plan. Execute only in a clean isolated Git checkout with preloaded dependencies, using a fresh evidence directory outside the tree:

    python3 scripts/run-bulk-queue.py --queue docs/reference/bulk-test-queue.json --all-local --run --evidence /path/to/fresh-lab-evidence

Use repeated --id values instead of --all-local to select a subset. The runner accepts an explicit local command allowlist, refuses ambiguous commands, skips prerequisite and blocked entries, scrubs Arcum runtime environment variables, uses offline Cargo and independent target/tmp directories, bounds each command and records exact Git HEAD, exit status, logs and timeouts. It never marks qualification or production gates complete. Run only trusted repository code; this is not an OS security sandbox. Manual native and browser prerequisites remain separate.

Local Python fixture verified command selection, rejection, skipped prerequisites, environment scrubbing and JSON evidence on a disposable Git checkout. No project Rust test is implied by that fixture.
