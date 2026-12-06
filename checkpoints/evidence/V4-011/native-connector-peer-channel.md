# Linux native connector peer channel

Adds a nonblocking-connect Unix channel using a trusted socket path, restricted
parent and socket ownership, exact kernel peer UID and per-I/O timeouts.
It does not perform any operation admission or enable a Bridge route. The
existing dispatcher still must supply signatures, an exact lease and verified
connector authority. This is local IPC, not a qualified cross-host transport.

Ubuntu 24.04 compiled the locked test target with pinned libssdb. The first run
failed because the laboratory TMPDIR exceeded the Linux Unix socket address
limit. The same binary subsequently passed the whole control unit suite using
TMPDIR=/dev/shm (48 passed, one test intentionally ignored as root). The ignored
test ran separately under the dedicated non-root connector account and passed a
real bidirectional socket exchange. No GitHub Actions or live execution.
