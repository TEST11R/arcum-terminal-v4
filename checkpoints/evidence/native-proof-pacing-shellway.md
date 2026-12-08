# Native authority pacing — Shellway laboratory

Source branch: bulk/shellway-native-proof-pacing. Product change: aad6538e4bf6fdea91410186aa8f0a42bd9e6168.

The pinned SSDB engine enforces per-principal proof rate and live-nonce limits. A Weak-only local registry lost its pacing history when the last authority reader was dropped, even while the native proof window remained active. Retain a strong, bounded per-caller budget, reclaim only inactive callers whose complete wake-window history has aged out, and refuse a new caller at capacity instead of evicting active history. No server-side rate cap, proof lifetime, lease ceiling, policy, or grant changes.

## Actual results on srv22075

- Baseline native write authority test failed with `Engine("the server rejected the request")` under the verified pinned engine.
- Three focused extracted Rust proof-window and registry tests passed.
- Built the exact candidate arcum-store source using Rust 1.89 and the existing pinned dependency artifacts; linked a disposable native mapper integration test. The test used the source-verified SSDB binary from the 4.2 laboratory release, SHA-256 cf8ab16319081e8453c1aabc4a91abfefe025a24e93a7133cf30b5f68976df0a, built at SSDB pin c2715349e4b3fdcfb517e6e86fd7510bdac91742. No mock authority.
- `native_current_claimed_file_write_authority` passed (1 passed, 0 failed, 23.41 seconds) as non-root arcumv4agent in fresh disposable storage. Signer refusal, exact claimed snapshot, substituted dispatch, forged lease and cancelled job were exercised.
- The companion actual native read authority test also passed (1 passed, 0 failed, 23.48 seconds).
- Baseline independent-worker HTTP file write fixture still returned 503 after correcting the protected configuration directory. Diagnostic instrumentation in the isolated build confirmed `Claim(Engine("the server rejected the request"))`. The corrected pacing source was then built with the actual control/connector crates and the same pinned dependencies. Both native HTTP fixtures passed as non-root: FileCreate (15.88s, separate worker and independent write-attestor children, exact byte verification) and directory listing (15.43s, separate worker). Both exercised login and anonymous/wrong-origin denial. Cross-process proof coordination under concurrent load, cross-host transport and the browser remain separate qualification requirements.
- Live observation delivery was accepted from the enrolled srv22075 agent; srv22073 service logs also recorded successful generation-2 observations. Subsequent live bootstrap API probe timed out and returned an HTTP error. Do not claim reliable live monitoring or an end-to-end live File Manager.
- No new execution authority, live binary promotion, or canonical gate closure.

Lab evidence: /data/arcum-lab/native-write-qualification.gpxYXJ (mapper-diagnostic.log, proof-budget-test.log, pacing-native-build.log, mapper-pacing.log, http-pinned.log, http-diagnostic.log, mapper-read-pacing.log, pacing-http-build.log, http-pacing.log, http-read-pacing.log).
