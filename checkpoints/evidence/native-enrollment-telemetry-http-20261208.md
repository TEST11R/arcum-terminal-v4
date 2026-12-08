# Native enrollment and signed telemetry HTTP regression

Real native SSDB persistent-storage integration regression `native_enrollment_observation_http_flow` passed in 14.96s. On a disposable fresh LOCKED Ship, the public enrollment claim route accepts a signed read-only token claim, reconciles the same signed request, and accepts signed device observations. Authenticated workspace displays generation and CPU delta, rejects tampered/replayed samples, and clears the observation when a replacement token rotates the generation. The old token and retired device are refused. File Manager and terminal stay denied; no execution binding, grant, issuer, or unlocked mode created. Same-host loopback HTTP fixture, not cross-host enrollment, browser, or canonical carrier qualification.

Build: `/data/arcum-lab/observe-http.wJR1SE/terminal-e2e`, SHA-256 `2405cb6a2ec0621e6202a1c9a1583f01e38ae5cc6357eb7c51c5a1d536c12029`.
Log: `/var/lib/arcum-obs.TmpR4Y/test.log`, SHA-256 `355ee29e78b8dac7b851380212c123b53b2882790ae82102ef057e124762e0ab`, exit 0.
