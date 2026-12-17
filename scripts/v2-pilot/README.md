# Terminal V4 → Mini Horizon V2 two-VPS FileRead pilot

Baselines: Terminal V4 `85d96e635decade3b9c0ac6ca8586c062a8f455f` (review branch) and Mini Horizon V2 SDK `c4ac70b15e582538c18ca67b66f05f4dfd3315bd`. Python 3 standard library only. The driver is an HTTP client, not an approvals producer, authority, or worker. It does not start services, provision memberships, mint grants, or make network requests to an arbitrary URI.

## Run only after independent isolated deployment

1. Use the designated development host as primary and a separate isolated destination. Use the authorized gateway strictly for routing. Keep live users, services, and persistent data out of this run. Establish exact software artifact digests and actual protected launcher configuration separately. The reviewed stock `arcum-operations` startup must select `file_backend: "native-v2"`, have actual Arcum Auth for the matching OAuth client, and load a currently installed V2 application/manifest/release pin plus the separate live per-resource grant. The V4/ANP transport can be used as a carrier, not as an alternate task authorization path.
2. Use a fresh dedicated Ship/member with zero own jobs, a distinct read-only enrolled destination worker, and independently assigned exact visibility, stat and read tool/grant IDs. Seed one regular single-linked, harmless, locally random, positive-length file named `arcum-v2-pilot.bin` in the disposable destination worker file root only. Record byte length (at most 32768) and SHA-256 from the destination before the first operation. Do not put the file or its content on the primary.
3. The only driver destination is the dedicated stock Bridge listener at `127.0.0.1:<port>` on the primary. `origin` is its exact configured browser HTTPS origin and is sent solely as an HTTP header. This intentionally does not exercise browser cookies or a TLS proxy. Keep all inputs private, owned by the invoking nonprivileged user, and mode 0600. Use an actual short-lived designated Arcum Auth member access token in the bearer file, never in the command line. Do not substitute a demo session/issuer or log private config.
4. Fill a private JSON with exactly these keys: `port` (1024–65535), `origin`, `ship`, `resource`, `visibility`, `stat_tool`, `stat_grant`, `read_tool`, `read_grant`, `fixture_size`, `fixture_sha256`. The IDs must be canonical non-nil UUIDs. `stat_tool` and `read_tool` are distinct. The same underlying read grant may be used only if the real Bridge resolves it for both tools.

```sh
python3 terminal_v2_file_acceptance.py \
  --pilot /private/pilot.json \
  --runtime-pin /private/exact-runtime.json \
  --bearer-file /private/disposable-member-access-token
```

The driver first reads the authenticated own-job view, dispatches exactly one FileStat, requires one new succeeded native job, then passes its nonzero 32-byte inode identity into exactly one FileRead at offset zero. It requires a second distinct succeeded native job and checks the returned data length and SHA-256. It does not print data or a bearer. Refusal/timeouts are not retries; reconcile authoritative jobs before considering any fresh run.

## Acceptance evidence and what is missing

`browser_and_native_job_checks_pass` is a **necessary result, not full qualification**. The local pin check verifies only the contents of the supplied configuration, not the live PID or cross-host relationship. Before calling the pilot a pass, separately verify that actual protected stock launchers consumed the exact configs and publish only sanitized evidence: two VPS identities and pinned worker generation; two exact job IDs, matching signed enrolled device receipts and operation/result digests; one successful independently observed exact closure for each job, established before native slot release. A successful ANP exchange, the projected own-job rows, and the worker signed receipt alone are not independent evidence. Keep the actual signatures/evidence in the disposable private deployment log. Since browser file output does not expose a job ID, the driver requires a fresh isolated member and exactly one new job around each operation; an additional job or a changed existing row fails.

Verified source blockers at the above Terminal SHA:

- `crates/arcum-control/src/native_supervisor/service/owner/configured.rs` insists on five distinct non-root UIDs (Bridge, supervisor, owner, local worker peer, evidence peer) and a protected local UID/PID-pinned worker and evidence socket. It does not provision an authenticated cross-host grant-control path. The configured Horizon file carrier does not replace the control path.
- `crates/arcum-control/src/native_supervisor/service/owner.rs` requires `Bind` before queueing and an independent `Closed` after comparing the destination receipt, backed by an actual external evidence process. `destination.rs` explicitly says a correlated signed device receipt is **not** independent closure. Neither an `Accepted` stub nor a forwarded worker receipt is an acceptable substitute.
- `crates/arcum-control/src/native_files.rs` creates each fresh random lease nonce at native admission. The stock owner consults a protected `<lease.nonce>.json` with the exact lease and operation, first before signing and then at subsequent checks. The reviewed stock paths contain a reader/validator but no dynamic independent approval producer that can legitimately create that exact proof before the first check. An isolated pre-approved identity/operation policy needs an explicit independently authenticated issuance path; do not skip the exact lease check or seed a fictional approval.
- Do not use the existing separate-child HTTP fixture as a replacement. It covers related HTTP/SSDB/worker components, but it does not establish installed V2 plus the independently wired cross-host owner path.

Local verification: `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v` passed six preparatory tests. The TCP test used only a temporary loopback test server, not a product daemon. Neither VPS was modified or exercised by this driver. No real member token, destination closure proof, or end-to-end acceptance was obtained in this batch.
