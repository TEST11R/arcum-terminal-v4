# Protected startup requires an installed V2 client

The protected V2 factory now returns an installed client, not an arbitrary client opened with a newly enrolled local identity. Startup attaches the independently expected current installed revision, then checks exact resource authority before readiness. It does not issue a grant or dispatch work during startup.

The Terminal consumer built against a separately lab-signed SDK assembled from Mini Horizon V2 `c4ac70b15e582538c18ca67b66f05f4dfd3315bd`; SDK bundle SHA-256 `dd2ae9fd427c7f8cdabf09ae19448d7afca07fcca4923b1a89704789ee8572d4`. Signature and installed files verified before and after the Rust 1.89.0 locked offline build. Seven selected product tests passed, including existing deployment revision acceptance and denial of stale revision or missing resource authority. The actual Operations binary built and reported 4.2.3 without a listener.

This enforces the protected factory's contract. It does not supply the factory to the stock launcher, deploy credentials, or qualify a live cross-host operation.
