# Pin the Arcum Auth client for the protected V2 path

The protected V2 provisioner requires a configured exact OAuth client ID in the existing external Arcum Auth account configuration. It keeps existing tenant, account, access-token, audience and scope checks. A pinned account session also needs matching client association, a non-invocation credential, a current issuance time and an issued token ID. Compatibility configurations without the optional OAuth client pin keep their existing behavior.

Linux, Rust 1.89.0: six selected V2 tests and three Arcum Auth identity tests passed with the same locked offline dependency graph. The two selections overlap on the exact-client test. The actual Operations binary built and reported 4.2.3 without starting a listener.

Separately, pinned canonical Arcum Auth revision `5c028fa67d5ff35d99acb6637dfbe6f6dcf45612` built locked/offline. A fresh loopback-only disposable Auth instance using a file rack enrolled two separate OAuth clients, carried one client through the PKCE flow, returned that exact client during introspection, distinguished a non-app-bound operator token, and rejected the app-associated credential after revocation. No live server or credential was used.

These are account-to-client checks, not V2 deployment enrollment, trusted installed provider qualification, or a Ship/device operation grant. The protected path still requires the separately verified deployment factory, and the live cross-host read remains unverified.
