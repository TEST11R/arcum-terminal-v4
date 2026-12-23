# Server workspace components

File Manager is mounted by the native Bridge only for an active Server workspace with a qualified runtime and matching current operation grants. Its GUI supports directory navigation, file previews, bounded downloads, new file uploads and folder creation against the connector's configured private managed root. It does not browse the Bridge host. Existing files are not overwritten, renamed or removed by this adapter. Directory listings are bounded previews (32 entries); reads/downloads are bounded to 32 KiB and new files to 2 KiB.

Terminal uses the pinned latest stable npm versions observed in this laboratory: @xterm/xterm 6.0.0 and @xterm/addon-fit 0.11.0. The renderer requires an injected qualified PTY transport, forwards actual UTF-8 input bytes and viewport sizes, and disposes on disconnect. The native connector PTY requires current exact signed TerminalOpen authority and rejects root execution. No network PTY runtime is enabled by this batch.

## Build and test

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm test
npm run test:browser
npm run stage -- /absolute/path/to/new-assets-directory
```

The stage script verifies installed versions against the lock, copies browser ESM assets and upstream MIT licenses, rewrites local imports, includes the Bridge client, attaches the authenticated page style nonce at the three pinned xterm stylesheet constructors, and emits a deterministic SHA-256 manifest. Serve these as authenticated same-origin assets when the qualified terminal transport is integrated; include xterm.css and no CDN. Browser dev dependencies are laboratory-only and must not be included in a runtime bundle.

The browser test uses real headless Chromium and a disposable loopback-only filesystem fixture and a test transport callback. It verifies the actual UI, not remote execution. The Rust connector tests independently drive real Linux file operations and PTY I/O under an unprivileged account. The native mapper test uses the real pinned SSDB engine in disposable storage, never the live Ship database.

Rename / move uses separately granted FileMove with both paths bound to the request; destination is relative to the qualified private root and never overwritten. Regular files only. The Linux PTY primitive now has a monotonic idle-expiry watchdog; remote transport is still gated.

Terminal transport methods may return promises; input and resize calls are serialized. Input is split into at most 8192-byte frames, output is nonempty Uint8Array at most 32768 bytes, pending bytes are bounded (64 KiB input / 256 KiB output) and at most 128 events are queued. Excess, rejection, remount and disconnect close the session; the transport must independently enforce actual authority, cancellation and durable worker closure.

The Rust ATV4 packet codec and lease-bound connector session enforce frame direction, nonce, sequence and bounded input/output. The xterm renderer still requires a qualified browser transport; the codec alone does not activate a remote shell.

The browser-side ATV4 codec and packet-channel binding use the identical header/nonce/sequence rules and reject malformed or replayed output. The adapter exposes xterm's asynchronous send/resize/close contract without selecting a network endpoint or creating authorization. Asset staging includes terminal-wire.mjs in the reproducible manifest.

Terminal disconnect hardening: the browser packet adapter bounds outstanding sends to five seconds, cancels pending work on disconnect, and closes the underlying channel immediately rather than awaiting an unresponsive peer. Explicit peer Close on the Rust PTY session discards queued work, closes the PTY and permits exactly one empty Closed notice; this is not independently signed job closure evidence and cannot release authority slots. No new listener, grant, or wire version.

Edit text and Delete file use separately authorized exact-content operations. Small plain private files only (2 KiB); stale content refuses mutation. No automatic retry or recursive deletion. These remain candidate tools until the runtime is qualified and mounted.

After an acknowledged mutation, the File Manager clears stale entries and reports a failed refresh separately. No mutation is automatically repeated. The Chromium fixture exercises a successful create followed by an intentional listing failure.

Run `node inventory-browser-test.mjs` with the existing pinned Chromium and
Puppeteer dependencies to exercise the actual Bridge HTML in an isolated
loopback fixture. It checks quick options, exact Server v1 module mapping,
unsupported resource versions, missing File Manager authorization and the
Servers filter. The fixture accepts only GET requests and does not qualify
the native File Manager HTTP path or remote xterm.
