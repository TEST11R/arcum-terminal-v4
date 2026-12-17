# Independent signed-operation approval consumer

The file owner can use a separately provisioned, UID/PID- and key-pinned approver for FileStat and FileRead. This mode is mutually exclusive with the existing protected-directory input. A refusal, invalid response or unavailable approver cannot fall back to the directory or ask the ordinary Bridge for a credential.

The signature is bound to a fresh approval challenge, the complete lease, the exact canonical operation and expiry, and the digest of the credential presented. The owner retains its real Arcum Auth re-introspection, scoped policy and claim checks; this change does not authorize the underlying operation or establish independent closure.

Rust 1.89.0, locked offline: all 13 focused supervisor tests passed. The broader control suite passed 101 tests with three ignored and one baseline-only Unix-listener test filtered after its existing sandbox EPERM was reproduced. The no-default-features compatibility check passed. No service was deployed. The actual independent issuer and persistent-worker closure service still need to be wired and verified in the live pilot.
