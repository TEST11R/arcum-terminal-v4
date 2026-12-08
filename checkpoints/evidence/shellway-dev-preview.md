# Authenticated Bridge development preview

Development only. This path renders source-verified UI against the existing authenticated native Bridge API; it is not a replacement runtime or a production release.

## Publication

Use `python3 scripts/stage-bridge-dev-preview.py --source ASSET_DIRECTORY --root PROTECTED_PREVIEW_ROOT --manifest TRUSTED_BLOB_MANIFEST.json`.
The manifest contains exactly the four original Git blob hashes for bridge.html, bridge.js, bridge.css and server-files.js from the chosen reviewed source revision. The helper refuses changed or missing inputs, stages immutable releases, and atomically replaces the current symlink. It does not change proxy configuration, accounts, grants, execution, or database state.

The development reverse proxy must use exact authenticated GET/HEAD locations for /v4/dev-preview, /v4/dev-preview/bridge.js, /v4/dev-preview/bridge.css and /v4/dev-preview/server-files.js. Its internal authorization subrequest must check the current native /v4/bridge session; never serve these paths directly without authentication. Retain the native Bridge CSP, no-store, nosniff and referrer policy. The existing API routes are not overridden. Use current/bridge.html and the three matching assets under current/. The normal Bridge remains unchanged. This preview currently does not pin asset URLs per HTML request; publish while no critical browser action is underway and reload the preview after promotion.

## Shellway lab evidence

- srv22075, dedicated /data laboratory; latest UI assets compared against branch bulk/shellway-move-destination-guard.
- Four original Git blob hashes: bridge.html eb7d1624c30c5b6b6999293606f44472656c2aa2; bridge.js db95434b6bad6df42eefdab0eeceb9dcca7ed170; bridge.css 6feee693516468a0935ca807a0ab87d82deb4240; server-files.js 911bfb267a9886deb98818b638bc7264e2e57e26.
- Node syntax passed. Two identical publications produced the same release digest; three unmodified assets compared byte-for-byte; a deliberately incorrect Git hash was refused and the current link remained unchanged.
- Nginx candidate validation and reload succeeded. Local HTTPS probe with certificate verification disabled: all four unauthenticated preview paths 401; internal authorization URI externally 404; existing /v4/session 200. The authenticated browser path and certificate validation were not established by this probe.
- Preview location /v4/dev-preview on the existing V4 laboratory TLS listener. Rollback: restore the saved pre-preview proxy configuration and validate before reload. No service binary, engine, credential or authority mode changed. No acceptance gates closed.
