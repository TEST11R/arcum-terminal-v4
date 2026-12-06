# Scoped local File Runtime composition

Compose the peer-verified Unix transport with exact per-resource route pins,
independently supplied current host evidence, and pinned distinct lease and
dispatch keys. Reject inconsistent hosts, observations and signing keys before
opening a socket. The existing native authority admission, receipt and
independent closure checks are unchanged. No runtime was mounted in Bridge;
this does not enable remote file access.

On Ubuntu 24.04, the locked control compile, connector test build and
documentation guard passed against pinned libssdb. In a disposable private
RAM-backed directory, the actual Unix worker ran as the unprivileged
connector user. It denied a modified dispatch signature, listed a real file
under the exact signed lease and dispatch, returned a verified signed receipt,
and refused to reuse the same nonce. Trusted test-only authority is locally
provisioned by the fixture; this does not qualify real SSDB-to-Bridge wiring
or an independent production attestation provider.
