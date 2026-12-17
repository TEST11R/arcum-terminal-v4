# Bounded preflight for a separate V2 FileRead grant

The store preflight depends on the exact reviewed enrollment-driver implementation
(`review/terminal-v4-enrollment-token-file-driver-20261217`,
`5425f023ce3b296b41bfb40882a0a6b9c27095f9`) and its already-existing
non-default `file-driver-enrollment-review` feature. It changes neither endpoint
admission nor the stock V2 resolver. It never inserts, activates, updates, or
revokes a grant.

Under one current native SSDB fence it independently verifies the exact current
Ship Master context, active installed application pin and row revision, typed
active FileRead tool under the protected deployment's exact V2 capability,
operation and resource-scope mapping, and exact brought-in resource and active
enrolled connector generation, key and revisions. It checks the current native
read policy and issuer. The existing opaque driver reader revalidates the
explicit admin File Manager intention, spent installation token, exact
generation, admin issuer membership/policy and expiry. Caller-supplied root,
sudo, broad capability, raw driver flags or path rights are not evidence.

The draft is for a new grant id; an existing V1 grant row for that identifier
(including ACTIVE or revoked) cannot stand in for evidence. The pilot draft
expiry must be in the future, at most five minutes out, and no later than the
device/driver and runtime issuer expiry. The sealed result only lasts up to ten
seconds and is not serialized. Its opt-in recheck repeats these same live reads
on the exact original fence and refuses changes, expiry, scope mismatch or
clock regressions. A monotonic deadline also bounds the in-memory review. It does not refresh the original deadline. A changed token,
device generation, policy, role, resource, application association or existing
fence cannot be treated as previously approved.

## Why this does not write a row

The existing `MINI_HORIZON_V2_RESOURCE_GRANT_V1` row expresses app+resource
pins and active/revoked state only. Its ordinary reader still lacks expiry,
current enrollment, and driver-token checks. Writing a raw ACTIVE row could
continue granting the V2 captured read after any one of those facts is gone.
Do not adopt an old V1 ACTIVE row as the successor to this receipt.

A future qualified record and reader must jointly pin and check: reviewed
application linkage including row/deployment revision; Ship and policy
revision; grant id/revision/state, authenticated issuing Master and membership
revision, issued-at and expiry; exact FileRead capability/operation, approved
tool/adapter identity and versions and exact app resource scope; resource id
and revision; connector id, enrolled key and generation id/number/revision;
driver enrollment-intent/token binding, revision and expiry. A writer needs
the approved separate issuer and a current native fenced CAS with audit and
reconciliation; a later reader must revalidate the same facts and expire or
refuse by default, including on driver or issuer revocation, never accepting
an older raw V1 ACTIVE row in place of an expiring typed grant. Terminal's
separate member/Ship operation authority, exact target/file scope and signed
independent closure remain necessary.

Bounded local tests cover request shape, typed tool/capability and exact
device/membership checks through the reviewed helpers, time limits, and read
policy changes. Tests do not use a live grant reader, mint an ACTIVE row,
connect to a server, or claim that V2 FileRead is enabled.
