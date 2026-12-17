# V2 startup readiness and Console provisioning

The protected V2 client now requires the exact current resource binding before reporting startup readiness. This does not dispatch a task. File admission and result capture still recheck authorization independently. The shared Console mounter is crate-visible, so both protected provisioning paths compile without widening its public API.

Rust 1.89.0, Linux: locked offline `cargo test -p arcum-control --features horizon-lab,mini-horizon-v2-client --lib native_v2` passed all five selected product tests. The locked `arcum-operations` build and inert `--version` check passed and reported 4.2.3. The prepared dependency lock added only the verified Mini Horizon V2 SDK at 0.1.0, as in the prior review build. No service was started.

This does not supply an installed deployment factory, assert live Ship authority or change the ordinary executable's backend. The live pilot and cross-host result are not yet qualified.
