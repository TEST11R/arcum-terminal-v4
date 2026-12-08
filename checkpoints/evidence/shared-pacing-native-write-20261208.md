# Shared caller pacing: native write evidence

Shared caller pacing partial qualification (2026-12-08): exact f209319 source compiled in the prior lab; stock pinned SSDB and independent non-root worker/attestor successfully completed authenticated native HTTP FileCreate, including durable receipt verification and exact file contents, in 16.53s on a RAM-backed disposable fixture under /run on srv22075. Shared ledger recorded 133 reservations, at most 17 in a sliding second and 48 in five seconds. The same binary with a disk-backed fixture returned HTTP 503 in 146.39s without a confirmed write. This is a real native local pass, not durable-storage latency qualification, reboot/invalid-ledger qualification, cross-host execution or live activation. Preserve remaining T4-PACE-SHARED-01 and T4-U01 requirements. No production database, services or permissions changed.

## Ledger wait split, local only

The 6-second proof budget no longer includes the ledger lock wait. A slow lock is not reported as a rate refusal. The engine caps are unchanged. On this sandbox, four `arcum-store` tests passed: invalid magic, a future timestamp, a group-writable directory, a full burst that waits and then reserves one more slot, and a reopen that still sees both reservations. The disk-backed HTTP 503 was not re-run. This does not close T4-PACE-SHARED-01 or T4-U01. No VPS disk, service, or release binary changed.

## Captured output

```text
2b3274da8eba83456f88a7d9a4d0dfc5c6d05a58bb973aa475f6a29429989459  /run/arcum-write.kdBxoF/result.log
e4162e578bb0e9c8bc4c75c14d187992e548805dcdd518318214e40c24f5bee0  /data/arcum-lab/pacing-correct.4Ea145/result.log
5bf67b8c6dd6372b11f9864ecb5b0b1c0286d703692ddb42ef90ca0714961b68  /data/arcum-lab/pacing-correct.4Ea145/flow
b80645595ba9906f0b1752212f3972f5bf4350fe10d1bf3d89d90e3efcce6dfa  /data/arcum-lab/pacing-correct.4Ea145/ssdb
0

running 1 test
test native_disposable_file_write_http_flow ... 
running 1 test
test native_http_write_worker_child ... 
running 1 test
test native_http_write_attestor_child ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out; finished in 6.59s

ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out; finished in 6.68s

PASS native HTTP write via independent worker and attestor children
PASS native login, TLS-proxy origin contract, anonymous/wrong-origin denial, and signed typed directory listing over loopback HTTP to a separate kernel-verified worker process
ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out; finished in 16.53s

4db0f70855ca95cbe7b8093484cd9eca564bf720e3c0c930eb3f5e843eb5ada7  /run/arcum-write.kdBxoF/lab/claim-2cd7d221846e/http-private-files/created.txt
4db0f70855ca95cbe7b8093484cd9eca564bf720e3c0c930eb3f5e843eb5ada7  -
[exit 0]
```
