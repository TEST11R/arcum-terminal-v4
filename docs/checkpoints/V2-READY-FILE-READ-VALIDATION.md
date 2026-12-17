# Local grant-only workflow after the separately authorized READY transition

This reviewed local entry depends on the release/authenticated lab-app writer
and the explicit driver-enrollment / typed FileRead grant review. It is not
an installer, policy changer, or browser action. A grant-only CAS is explicit. It does not
alter the original LOCKED-only app administration command.

The locked lab's provisioning and actual operation admission are separate:
an exact grant CAS can prepare authority while LOCKED, but Terminal lease
admission refuses operations in LOCKED. The native `ShipPolicyStore::set_mode`
adapter writes the policy, shared fence, and `@mode-intent` together. Its
domain transition increments the policy revision; a signed-token-derived
driver and a scoped resource grant stamped under LOCKED become invalid at
the READY revision. An ACTIVE app link is policy-independent but must still
be the same exact current app row, link revision, and OAuth association.

The old `set_mode` caller bool is not independently authenticated
policy-management authority. A later READY transition, if separately reviewed,
must prove explicit policy authority for the exact action, scope, current
Master and fence, and preserve the genuinely audited mode request/reason.
Do not set a boolean, reuse a LOCKED grant, or invoke anything as root to
make a lab look ready. The validator reconciles an existing audited READY
receipt against current native policy; reconciliation does not establish
that a missing transition authority was ever qualified.

After a genuinely authorized transition, reopen the same isolated private
lab RACK at the correct current policy revision/fence, explicitly issue an
enrollment token with File Manager driver permission and redeem it for the
exact READY-revision device generation, configure the current read binding
and tool, and validate the exact installed app association and grant draft.
An earlier driver token, enrollment or grant does not revive. This entry does not switch operating phase, renew the app, or re-enroll a device. The default review mints no authority.

```text
arcum-admin review-v2-lab-file-read /absolute/private/review.json [--commit]
```

Only Linux builds with both existing non-default reviewed authority features,
Horizon and the V2 client expose this local command. It accepts one absolute
protected config and only the optional explicit grant-only `--commit` switch; no token argv or root. It uses the
protected no-TTY stdin Auth helper, independently pinned exact HTTPS loopback,
fresh first-party OAuth association for the same current original BootstrapV1
Master, privately controlled same-UID local Unix RACK, and exact READY
policy/request/reason/actor/timestamp/scope. It checks the original expected
physical fence throughout, including the current app/device/driver proof.
Dry run reports no records were written. Explicit commit consumes the
opaque combined READY+grant review, tied to the original non-root registry,
Master and physical fence. The CAS re-reads current READY, current app,
resource and freshly token-derived driver, checks the original review
deadline and live independent OAuth association immediately before the
existing create-only grant+audit CAS. No existing record can be used as a
fallback; a rejected or uncertain result requires reconciliation of the
exact grant ID rather than a retry.

Focused in-memory checks cover LOCKED refusal, stale/wrong mode audit,
changed actor/reason, and time/order mismatches; CLI checks cover unsupported
switch, invalid config and non-mutating default dispatch. There is no live
READY transition, authenticated production access, successful grant issuance
or VPS activation in the test evidence.

Protected config fields (no secrets embedded as runtime args):
`lab_root`, `auth_config`, `expected_auth_origin`, `route`,
`connection`, `bootstrap_reason`, `ready_request`, `ready_reason`,
`expected_ready_fence`, `installed_application`, `app_link_revision`,
`candidate_grant`, `resource_revision`, `generation_id`,
`generation_revision`, `device_public_key`, `expires_at`, and
`file_read` (exact protected `capability`, `operation`,
`resource_scope` and typed FileRead `tool`). The only credential input is
the same bounded non-TTY stdin used by the separate protected app command.
