# Terminal V4 V2 native client review checkpoint

This is a development review, not a deployment or signed product release. The ordinary compatibility checkout and lockfile do not require V2. The offline V2 build runner installs and verifies a digest-pinned signed source SDK, stages an optional Cargo dependency outside the checkout, rejects unexpected changes to the lock, and verifies the installed SDK after the build.

The V2 adapter requires a separately verified deployment pin, a configured native-memory budget, and exact current per-operation grants. The configured FileStat and FileRead tools have independent identifiers and versions. Directory listing and file stat stay in Terminal's existing authenticated metadata path. Only an authorized, successfully and independently closed FileStat can supply the bounded metadata used to admit a later file read. The reader must still have fresh Terminal and V2 authority; unsupported operations do not fall back.

## Verified in development

- Compatibility Terminal build succeeded on the staged integration baseline. The review checkout kept the original compatibility lock.
- The Rust 1.89 offline graph resolved the installed V2 SDK without changing existing dependency pins. A disposable signed SDK passed portable staging and installed-tree verification, and the generated lock matched the tested graph byte for byte.
- Four selected Terminal tests passed against the staged product code, covering exact pinned startup, no fallback, explicit provisioning, and native read custody including separate file tools and stale access. The V2-capable operations binary built successfully and reported `arcum-operations 4.2.3` in an inert version check. No service or listener ran during this check.

## Required before calling the integration functional

Wire a trusted installed deployment factory into the normal operations entry point and verify the real configured Terminal session. The checkout has a protected composition hook, but the ordinary executable does not construct its own trusted V2 factory. Preserve fail-closed behavior until verified app enrollment, current Ship/device scope, approved transport, and independent per-operation closure are available. Prove separate browser metadata and read calls for one harmless file, identify the actual V2 task and attempt and execution host separately from transport, and verify the result and independent closure. An installed SDK, a local capture test, or a successful version check is not a cross-host pilot or production release.
