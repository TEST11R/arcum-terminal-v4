# Authenticated listener file mount

The listener accepts a separately supplied trusted FileRuntime. The trusted HTTPS origin is validated and an exact single Origin must match. The enrollment configuration does not authorize the file endpoint, and the ordinary binary still starts without a file runtime. No live changes.

On srv22075, docs passed. The first control run had 50 passes, 1 ignored, and 1 Unix socket-path failure (SUN_LEN). Re-running the exact compiled test binary using TMPDIR=/dev/shm produced 51 passes and one intentionally ignored non-root peer fixture. Working directory: /mnt/arcum-lab/arcum-terminal-v4/file-http-mount.UK01rsYg/source. Raw records: ../actions/qualification.log, ../actions/qualification-short-tmp.log, ../actions/short-tmp-binary.sha256, and ../actions/short-tmp.status. A positive signed file response on HTTP has not been claimed by this commit.
