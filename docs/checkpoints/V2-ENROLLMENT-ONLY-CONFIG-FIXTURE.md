# Inert enrollment-only configuration fixture

Based on Terminal V4 `b45995463ec17f567d68cd4d84aff2538804fd4d`. The
fixture is deserialization and runtime-selection evidence only. Do not launch
it, use its synthetic identifiers/ports, or regard a parse as READY,
enrollment, network isolation, or runtime proof. Neither the fixture nor
this patch installs proxy rules or introduces/changes any server route.

## Protected deployment contract (not executed)

A future reviewed lab would run the independently signed stock
`arcum-operations`, no arguments, with required canonical owner-only
`ARCUM_NATIVE_BRIDGE_CONFIG`. The launch wrapper must **refuse** if that
setting or its protected file is missing; absence would otherwise select
the unrelated ordinary/demo branch. Keep `ARCUM_NATIVE_RUNTIME_CONFIG` and
ordinary/demo/files environment settings absent. Use the dedicated reviewed
nonzero loopback bind, exact distinct lab HTTPS origin and current protected
private TenantAuthority RACK descriptor in the same private lab. Use only
the exact previously reviewed external Arcum Auth profile; `sessions` remains
null. File and Console requirements are false; Tools, relations and issuers
are empty; the catalogue has only `server` version 1. No commercial or
observation service is configured. The real READY scope must be independently
established; don't transplant the fixture's revision or any retired scope.

The listener still registers other Bridge routes internally, so an
independently reviewed TLS ingress must restrict the exact lab SNI/authority
and Origin, with no wildcard, cross-origin fallback or exposed plaintext
backend. Default deny every method/path except these exact combinations:

| Request | Admission |
|---|---|
| `POST /v4/ship/install-token` | Private enrollment operator path; exactly one Origin equal to the reviewed TLS origin; native endpoint still requires current authenticated Master and explicit requested read-only driver intent. |
| `POST /v4/enrollment/claim` | Private installer path on that same TLS origin; preserve the existing token-only signed installer claim (no browser session required). Restrict to the dedicated lab carrier rather than treating an Origin header as identity. |
| `GET /health` | Optional internal liveness check from the dedicated lab only; never readiness. |

No file, console, Admin, inventory, login, write/delete, V1 fallback, public
routes, or request/credential/body logging on this ingress. The TLS reverse
proxy, authorization controls and cleanup are future isolated qualification
gates, not tested here.
