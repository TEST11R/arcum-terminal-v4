# Durable claimed-file authority

The isolated native fixture uses pinned SSDB and normal mode, enrollment,
binding, grant, lease, claim and cancellation APIs on a disposable private
RACK. A provisioned attestor can verify the exact current member read
against the live slot, durable dispatch, current authorization and final
fence without mutating rows or obtaining permission to resend.

Ubuntu 24.04: documentation guard and locked store unit suite (14 tests)
passed. The pinned native process accepted the current directory-list
claim and denied a different dispatch ID, a modified lease signature and a
cancellation-requested job. The native test completed in 25.96 seconds;
no live Bridge, SSDB deployment, job or permission was changed. No GitHub Actions.
