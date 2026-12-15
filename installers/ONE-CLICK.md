# Bridge one-command laboratory installation

Portable integrated candidate: SSDB-GRID pin 8cf908cdb58191fc8eaae2d98c18da84b4f1ba90 differs from c79369139058319d808599322df94fa7bd1aa439 only by the optional libssdb zeroize manifest range and documentation. Engine source and engine Cargo.lock are unchanged; engine qualification at this candidate remains required. The same SSDB pin is used for the official Terminal client and engine as required by AGENTS.md. Existing signed bundles at previous pins remain recognized for staging, not automatically authorized for migration. Mini Horizon SDK is source-pinned at 3fb5ec0e60e94edf2003284c2889fafc0a8bca3d; AMF 11e70ad36e7e586ab9de1e8e9dd64447a3575960; ANP 6f2b655b0bff0efe4d2a24af19ab16c7ff384a91. The tested 227-package lock uses exact Git sources, no sibling workspace or local overrides. AMF retains its own pinned vendor client internally; Terminal directly consumes the official SSDB-GRID client. Rust 1.89.0 on srv22075: locked offline cargo check for both Horizon-enabled crates and test targets exit 0, source e6b327c plus precisely these dependency changes. Registry replacement only supplies cached crates. Full native tests, release binaries and actual service qualification remain pending. The legacy two-source --vendor helper is not sufficient for this multi-Git lock; use authenticated Git source caches and locked offline build (or separately qualified cargo vendor).

Destination executable activation: `arcum-connector horizon-files CONFIG` runs the existing pinned Horizon application listener and persistent file carrier under the enrolled non-root device identity. It reads the existing enrollment record/key without minting or replacing credentials, excludes protected runtime paths from exported file roots, and accepts exact nonce/expiry/capability submissions only from the configured local Unix owner UID/PID. Each dispatch still uses the existing independent attestor proof wire and verifies current enrollment, signed native claim and device key. The control reply is explicitly a device receipt, not independent closure. Local owner shutdown drains admitted work. No public grant API, shell, synthetic approval or production qualification. The deployment-side authority owner, attestor process, cross-host grant coordination and independent per-operation closure still require integration. Rust compilation pending.

Signed launcher integration: existing Bridge `run` and `service` commands and the foreground native launcher now accept `--runtime-config` for independently enrolled state. The private sidecar path is propagated to `ARCUM_NATIVE_RUNTIME_CONFIG` without copying credentials into the signed release. External Auth and exact `required_runtimes` matching are mandatory; missing or mismatched sidecar prevents startup before SSDB starts. Fresh installation still provisions state separately before enrollment; no synthetic route or supervisor is created. Fresh `install` now accepts the same protected sidecar only with external Auth, records its exact required runtime flags in new state, validates them before activation, and passes the sidecar path to the user unit. No signing key bytes enter the signed prefix. Normal binary validates native enrollment and provider pins. Native Rust build, signed operational service activation and cross-host verification remain pending.

Use a trusted checkout of this repository and the independently verified public key and source revision for the signed bundle. Use a dedicated non-root Linux x86_64 account with Python 3.12 and OpenSSL. Choose a short, fresh private path under a protected existing directory. The HTTPS reverse proxy is an external prerequisite.

```sh
sh installers/bridge-install.sh install BUNDLE_DIR NEW_ROOT TRUSTED_PUBLIC_KEY --version 4.2.3 --revision VERIFIED_40_HEX_TERMINAL_REVISION --origin https://YOUR-BRIDGE --bind 127.0.0.1:8080
```

The installer authenticates the bundle and release identity before creating a root, provisions a fresh Ship and Master using the existing native bootstrap, uses private pacing and state, and starts the existing supervised loopback Bridge in the foreground. The initial short-lived local session credential is printed only on an interactive terminal. The default catalogue includes the Server type but no tools or issuers; supply an independently authorized private catalogue with `--catalog` if needed. There is no remote execution authority added by this installer.

For unattended preparation only append `--prepare-only`; use the existing native session issuer under the authorized local account to obtain a login. Restart with:

```sh
sh installers/bridge-install.sh run BUNDLE_DIR ROOT TRUSTED_PUBLIC_KEY --version 4.2.3 --revision VERIFIED_40_HEX_TERMINAL_REVISION
```

A failed bootstrap preserves its partial state for inspection; do not retry over that state. This entrypoint does not adopt an existing database, create a system-wide service, terminate another Bridge, install a TLS proxy or activate a production release. It does not replace the token-only Server enrollment installer. Production activation remains gated.

### Supervised user service

After preparation, use a stable, trusted checkout and protected paths without spaces. Keep the signed bundle and verification key available on every restart. Under the dedicated lab account, with a user systemd manager and no existing arcum-bridge.service, run

```sh
unit=$(sh installers/bridge-install.sh service BUNDLE_DIR ROOT TRUSTED_PUBLIC_KEY --version 4.2.3 --revision VERIFIED_40_HEX_TERMINAL_REVISION) || exit 1
systemctl --user enable --now "$unit"
```

The service command verifies the staged release and state binding before writing a private unit under ROOT. It refuses a conflicting unit file. Activation is explicit. The user manager must be running for automatic restarts. The unit rechecks signatures at startup and allows the supervisor to shut down Bridge before SSDB. To deactivate, run `systemctl --user disable --now arcum-bridge.service`. This preserves the installation and database. Do not move or repurpose the checkout while enabled.

### Offline laboratory switch and rollback

Stop and disable the current user unit before switching. Keep a consistent offline backup and both signed bundles. Eligible format 3 builds share the same major and minor version and have identical canonical SSDB and schema binaries. The trusted release signer must separately approve bidirectional state compatibility. The Ed25519 signature covers ASCII `arcum-lab-reversible-v1` followed by the two lowercase manifest SHA-256 hex digests in ascending order, one field per line with a final LF. Keep signing keys off the installation host.

```sh
sh installers/bridge-install.sh switch OLD_BUNDLE ROOT TRUSTED_PUBLIC_KEY --version OLD_VERSION --revision OLD_SHA --to-bundle NEW_BUNDLE --to-version NEW_VERSION --to-revision NEW_SHA --pair-signature PAIR_SIG
```

Omit `--to-version` for two builds of the same version. Start using `run` or generate the user unit using `service` with `NEW_BUNDLE`, `NEW_VERSION`, and `NEW_SHA`. Roll back offline with the same compatibility signature and the source and destination bundles, versions, and revisions reversed. The switch only replaces the release binding under the supervisor lock. It retains both prefixes and does not migrate or rewind database contents. If publication is interrupted, repeat the exact switch command before starting services. A staged prefix alone never activates a release.

### Native provider concurrency

For a deployment that separately provisions signed file and terminal providers, the private Bridge configuration accepts independent `file_limits` and `terminal_limits` objects. Omission keeps four file operations and eight terminal sessions. For example, `"file_limits":{"total":20,"per_user":8,"per_resource":4}` permits twenty active file requests overall. Supply all three positive fields. File totals cannot exceed 64, and neither subordinate limit can exceed the total. A relay occupies one user slot and a slot on each participating resource through completion of the native worker. These settings grant no resource access and do not mount a provider.

### One-command user service activation

The explicit `--enable-user-service` option on `bridge-install.sh install` provisions a fresh signed Bridge and requests activation of its dedicated user unit in the same interactive command. It refuses existing unit names and never replaces an existing installation. A failed or uncertain activation preserves state for operator reconciliation. Unexpected listener exit, including status zero, is a supervisor failure; engine shutdown is bounded within the unit stop budget. Existing foreground and prepare-only modes are unchanged. User service manager and external HTTPS remain prerequisites; production and remote execution are not qualified.

Append `--enable-user-service` to the fresh install command above. The local user manager must already be running; the option is incompatible with `--prepare-only`. A successful command reports service-manager acceptance, not HTTP or application readiness. No lingering or system-wide service is configured. If activation is uncertain, inspect `systemctl --user status arcum-bridge.service` and the private state before any retry. Do not repeat fresh installation over the existing root.


### Fresh installation with external Arcum Auth

The signed fresh Bridge installer accepts `--arcum-auth-config PRIVATE_JSON --ship SHIP_UUID --master ACCOUNT_UUID` to select an independently provisioned Arcum Auth provider. The private document uses the existing native `arcum_auth` configuration schema; the explicit Ship and Master must match its bindings. The installer validates the provider configuration and private credential paths before provisioning. No local account session store or bootstrap bearer is issued in external mode. The supervised launcher checks the existing state and release bindings and accepts exactly one authentication mode, including external Auth on restart. Native Auth introspection and membership checks remain mandatory; no account mapping is inferred, no fallback is installed, and no existing database is migrated.

Append the three options to the existing signed install command. The operator must independently provision the Auth service credential, HTTPS trust, tenant, audience, scope and account mappings beforehand. The Master mapping must identify the intended account for the newly created Ship. External mode can be used with `--prepare-only` or `--enable-user-service` without an interactive token terminal. The existing Rust runtime validates the HTTPS provider and authenticates human accounts; this installer does not provision Arcum Auth itself, verify its availability, or grant remote execution. Keep credentials outside all signed release prefixes. The local session issuer is not available for an external-mode installation. Existing signed state with a local session file is unchanged.

For an already initialized and enrolled external-Auth Bridge, select the matching required runtime flags in the private bridge.json, provision the exact private runtime sidecar and independent supervisor, then use `bridge-install.py run BUNDLE ROOT KEY --version VERSION --revision SHA --runtime-config /PROTECTED/runtime.json`. The same option is supported by `service` to publish an explicit unit; the previous unit is not replaced. No runtime config is inferred from a browser request.
