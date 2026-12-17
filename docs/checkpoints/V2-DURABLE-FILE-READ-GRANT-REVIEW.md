# Opt-in durable V2 FileRead grant

This staged review depends on the distinct driver enrollment from
`review/terminal-v4-enrollment-token-file-driver-20261217`
(`5425f023ce3b296b41bfb40882a0a6b9c27095f9`) and its non-default
`file-driver-enrollment-review` feature, plus the sealed FileRead grant
review. The application association must already be installed by the
separate authority workflow. No role, POSIX right, or root invocation is
substituted for its proof or for the token-derived File Manager grant.

- The protected store API consumes the opaque, single-use reviewed grant.
  It checks the original Unix and monotonic deadline and evaluates the
  original Master membership, application association, exact brought-in
  resource, enrolled device generation, runtime read binding, and original
  spent-token-derived driver proof at the same native fence passed to CAS.
  It refuses previous records of either format; the allocator never accepts a
  caller-selected row address. It inserts a v2 grant and exact create intent
  together. A failed/uncertain CAS is not retried. The API has no HTTP,
  browser, installer, or launcher exposure.
- The new kind `MINI_HORIZON_V2_FILE_READ_GRANT_V2` uses the same grant-ID
  uniqueness key as V1. A row of the old kind cannot be substituted. The
  record binds the exact current installed app row revision, approved
  requester context, exact FileRead tool and version, capability/operation
  and resource scope, resource and device generation revisions, connector
  and device key, and the original driver metadata (including spent install
  token id, generation and administering membership). It records issue
  time, expiry and grant revision. It contains no token secret, private
  signing key or file path.
- The opt-in ordinary V2 resource lookup requires the configured FileRead
  tool/version. It reads only this versioned kind, rejects revoked/expired
  rows and exact pin or row revision mismatches, and independently re-reads
  the current Master, app row, resource, enrollment, runtime read binding and
  token-derived driver on a single checked fence. Driver or token revocation,
  replaced device/key/generation, remapped link or drifted policy/membership,
  missing read binding or expired issuer all refuse. The older two-argument
  reader refuses under this feature. Both the default legacy build and its
  configuration are unchanged.
- The product must still acquire valid current Arcum Auth/Ship operation
  authorization, ensure FileStat/pinned FileRead and filesystem scope, and
  verify signed independent closure. This change does not grant FilesWrite,
  approve an OAuth association, qualify the runtime or cgroup platform, or
  add a grant revocation endpoint. It recognizes revoked state and derives
  refusal from current device, token, driver, app and policy state.

**Evidence boundary:** pure Rust negative tests exercise format, expiry,
revision, target, ordinary read pin and policy mismatch using in-memory
fixtures. The exact opt-in control selector is compile-checked with the
reviewed feature declaration. No verification here writes to SSDB, starts a
service, or connects to either VPS. Any later live pilot requires disposable
reviewed deployment data and independent end-to-end evidence.
