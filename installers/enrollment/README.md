# Arcum Terminal V4 — full-access Server enrollment v2

Linux x86_64 native enrollment client. Published signed package: https://github.com/TEST11R/arc-installers/tree/ef026d89927dcc87dd04d13071f3a1aa4c4c7cd8/arcum-terminal-v4/enrollment-v2.

Prepared devices can install/update and claim a one-time token in a single command (use the configured HTTPS origin):

```sh
curl -fsSL https://raw.githubusercontent.com/TEST11R/arc-installers/main/arcum-terminal-v4/enrollment-v2/pull.sh | sh -s -- https://YOUR-BRIDGE:PORT TOKEN
```

On a fresh device, run without TOKEN to generate the local identity, then the authorized operator issues the ticket for that public key. Existing devices retain their key and state. Use `./run.sh enroll --server TOKEN` after installation; prefer stdin to avoid shell-history/argv exposure. Control-plane custody issues first enrollment via `native-enroll issue CONFIG RESOURCE PUBLIC_KEY`, or exact generation replacement via `native-enroll replace CONFIG RESOURCE PUBLIC_KEY EXPECTED_GENERATION`. Both grant all nine defined capabilities, read_only=false. Use `./run.sh status` to inspect the receipt. The current ticket is spent atomically with generation replacement. No root privilege or operational daemon is installed; the existing independent admission and adapter requirements are not bypassed. Verify the installer commit independently before running. Package SHA256 7071964504d4d9bce20b07a3588c0ac2a5384216a4aa953dcd06cc96558d804e.
