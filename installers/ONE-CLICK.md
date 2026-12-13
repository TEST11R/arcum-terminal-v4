# Bridge one-command laboratory installation

Use a trusted checkout of this repository and the independently verified public key and source revision for the signed bundle. Use a dedicated non-root Linux x86_64 account with Python 3.12 and OpenSSL. Choose a short, fresh private path under a protected existing directory. The HTTPS reverse proxy is an external prerequisite.

```sh
sh installers/bridge-install.sh install BUNDLE_DIR NEW_ROOT TRUSTED_PUBLIC_KEY --version 4.2.3 --revision VERIFIED_40_HEX_TERMINAL_REVISION --origin https://YOUR-BRIDGE --bind 127.0.0.1:8080
```

The installer authenticates the bundle and release identity before creating a root, provisions a fresh Ship and Master using the existing native bootstrap, uses private pacing and state, and starts the existing supervised loopback Bridge in the foreground. The initial short-lived local session credential is printed only on an interactive terminal. The default catalogue includes the Server type but no tools or issuers; supply an independently authorized private catalogue with `--catalog` if needed. There is no remote execution authority added by this installer.

For unattended preparation only append `--prepare-only`; use the existing native session issuer under the authorized local account to obtain a login. Restart with:

```sh
sh installers/bridge-install.sh run BUNDLE_DIR ROOT TRUSTED_PUBLIC_KEY --version 4.2.3 --revision VERIFIED_40_HEX_TERMINAL_REVISION
```

A failed bootstrap preserves its partial state for inspection; do not retry over that state. This entrypoint does not adopt an existing database, create a system service, terminate another Bridge, install a TLS proxy or activate a production release. It does not replace the token-only Server enrollment installer. The current combined candidate still needs a signed executable bundle and full native verification.
