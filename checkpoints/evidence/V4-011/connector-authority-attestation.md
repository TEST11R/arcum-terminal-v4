# Connector current-authority attestation

The optional loader validates a dedicated attestor key against an exact
versioned dispatch and every authority field the worker consumes. The
attestation is short-lived and cannot outlive the job lease, authority or
dispatch signer. The device, issuer, dispatcher and attestor keys are separate.
An unavailable or unqualified proof source fails closed. No authority service,
transport, Bridge injection or live activation is supplied by this resume.

Ubuntu 24.04: locked connector test build and documentation checks passed.
The existing fixture ran under the non-root connector account. The real
signed directory listing and signed receipt succeeded; tampered independently
signed authority, a forged dispatch and replay were denied. A fixed laboratory
proof source supplies the signed input. No GitHub Actions.
