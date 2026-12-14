# Arcum V4 Server enrollment v3

Only supported native enrollment workflow: sign in to Bridge as Master, choose Enroll server, select New server or an existing server to renew, set read/write scope and expiration, then copy the generated installer command. The token is one-time and grants access only until its selected timestamp. Existing enrolled generations without timestamps remain intact until renewal. No manual registration, public key approval or resource wiring. The device generates and protects its own key.

```sh
curl -fsSL https://raw.githubusercontent.com/TEST11R/arc-installers/main/arcum-terminal-v4/enrollment-v3/pull.sh | sh -s -- https://YOUR-BRIDGE:PORT TOKEN
```

Run as root on Linux x86_64 with systemd, curl, OpenSSL, xz and coreutils. The root wrapper creates the dedicated non-root user, runs the verified installer under that user, and enables a signed observation timer. Existing standard state is preserved on update. The native client receives the token via stdin; avoid shell history and protect the generated command. Verify installer commit and release key independently. Direct CLI `run.sh enroll --server TOKEN` is available after installation; prefer stdin. Token redemption is native; the shell script is not a security boundary. No remote execution daemon is installed. Public commit f343b9c04926a1edb9a9825f9188199c8375d738; SHA256 96b9146976e94a398b247bfe320e50d0dae04cb51c10fee8846a3e49e0a7d120.

### Enrollment lifecycle
The current native source reconciles a repeated signed claim and reports its verified result; a replacement claim is intended to rotate the existing generation under the control plane. The packaged signed v3 binary is unchanged and may report less detail. Verify that binary and its control-plane behavior before relying on token rotation or revocation. The installer reuses the verified release binary and active observation timer when their checks succeed. No additional execution components are activated by this patch.

Server components development: the next backend revision explicitly revokes a linked predecessor token in the generation-replacement transaction. Older unlinked claims remain fenced by their retired generation. The public signed package has not changed in this batch; the file and terminal transport/runtime are not installed or activated by this candidate.

The enrollment shell forwards the native claim result and exit status. It does not infer idempotence or revocation from local status text; a native client that omits those details will not have them invented by the wrapper.
