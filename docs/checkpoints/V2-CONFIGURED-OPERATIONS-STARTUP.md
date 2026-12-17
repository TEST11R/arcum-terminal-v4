# Configured V2 startup through the normal Operations launcher

The protected runtime sidecar can select `file_backend: "native-v2"` and supply `v2_installed`. Operations uses that factory through the same external Arcum Auth and scoped Ship registry startup boundary. The selected OAuth client must match the account authority configuration. An absent or mismatched setup is refused without falling back to compatibility.

The factory requires an exact Ship-scoped installed app link and a distinct current app-resource grant. It checks the configured manifest fingerprint and the running Operations binary against the release manifest pinned by the installed authority. These readers make no database mutations, do not issue grants and still require Terminal's independent per-operation member and result-closure checks. An artifact hash comparison is not a substitute for installer signing or rollout qualification.

Rust 1.89.0 locked offline: three scoped-store record tests, seven product V2 tests and the Operations binary build passed. The actual launcher refused missing installed configuration, mismatched OAuth client and a compatibility configuration carrying V2 pins. Matching OAuth in the V2 configuration reached the deliberately unavailable Ship authority store and stopped. No listener, live data, remote operation or production deployment was involved.

The launcher code is wired. The new records must still be provisioned by the actual authority and verified in a live pilot. A successful cross-host read and independently observed closure are not yet established.
