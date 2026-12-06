# Composed native file flow

The trusted attestor library verifies the provisioned dispatch signature,
revalidates the exact member/claimed lease through SSDB, and issues a
short-lived proof under a separately pinned key. The worker remains an
unprivileged UID and validates proof, lease, dispatch and nonce before
using its private file root. The controller verifies the signed reply
against the durable claim. No signer key is installed in a live service.

The Ubuntu 24.04 test ran the pinned native SSDB engine and real connector
file worker under the dedicated non-root lab account, on disposable
RAM-backed storage. It read a real private directory, verified the reply,
and denied forged dispatch signatures and attestation after cancellation.
Rerun passed in 34.91 seconds. The first compilation failures from test
imports and a shadowed local variable are retained in the lab actions.
No browser endpoint, independent worker closure service, cross-host
transport or live activation was qualified. No GitHub Actions.
