# Additive exact b459 Terminal V4 enrollment adapter: inspection only

This is an offline review artifact, not a public installer or claim runner. There is deliberately **no execute/claim switch**, no network request, no privileged wrapper, no elevation, no service or registry command, no staging into installation paths, no write to requested enrollment state and no legacy fallback. A valid review-only result does not allow or invoke enrollment.

## Exact package and trusted code

The source contract is Arcum Terminal V4 4.2.3, b45995463ec17f567d68cd4d84aff2538804fd4d, lab-only signed format 3 and engine 8cf908cdb58191fc8eaae2d98c18da84b4f1ba90. The adapter Pins exact manifest SHA 3b86f3e8a9e8fb4e7f07f9f277a7b1933633db3a576ca09c44e0509b872994a4, existing detached manifest signature eb098f0acd1cc32a95ca5bc61403a091ff4f42f879ac504bdf0e34e9386a4725, separately obtained exact lab public PEM 2b33c6364e547729b6d1b95d3735e01e393b72702347fcad5f007d41c75ae4ec, and 2,454,992-byte raw b459 native ELF 0421baa7c4bd977ec6983db025b6601ae15a45e8e7edf11f4593521366669130. The previous public v3 compressed capsule and its detached signature do not stand in for any of these bytes and are not consulted.

The operator must separately supply an approved local stock-code directory containing exactly the two unchanged b459 stock verifier modules and exact previously reviewed embedded runner printout:

- stock/bundle.py b459 Git blob 16034c61faef2189c7f08daa0d78c5ca669555cd; SHA 1a832261be427b47b1df339202281b92288a253a788c97b3069dc95df104ba39.
- stock/install.py b459 Git blob 309964fad98f08dacd6a8f5afda42d9dfa7c9b60; SHA 310e6369f159e7f9b87d658bb97a4a09052ef75c8b8299d0f9335e1fe2c9d9a6.
- stock/run.sh reviewed embedded helper SHA 35788acda3a471ab8b071c1cb82c62ee71d8fc52cc2cdb48da0cb4eb316605cd. Its exact contract is arcum-enroll enroll STATE HTTPS_ORIGIN with bounded private stdin and no positional token. It is a verified payload companion only; the adapter never executes the helper or a native binary.

The adapter independently checks code/import directory file set, pins and canonical no-follow/single-link protected source policy. The actual verification runs the **unmodified stock bundle.verify_bundle function** in fixed system Python isolated from user/site module inputs, with a scrubbed standard system PATH, no caller stdin, and no CLI path to stock pack/sign/stage. It rechecks the existing detached signature and all seven exact binary hashes; private temporary manifest/signature copies from stock code are cleaned up. No signing or private key needed.

## Inspect-only use (under an already approved read-only setup)

Run the supplied adapter with fixed local arguments only:

    /usr/bin/python3 -I -S -B inspect_b459_enrollment.py --bundle ABSOLUTE_PINNED_B459_BUNDLE --stock-code ABSOLUTE_PINNED_STOCK_CODE --public-key ABSOLUTE_INDEPENDENT_PINNED_LAB_PUBLIC_PEM --fresh-state ABSOLUTE_PRIVATE_PARENT/state --origin https://reviewed-bridge.example

Linux same real/effective non-root UID only. The stock verifier requires the precise package binaries to be 0700; bundle directory is 0700 and accessible to that same dedicated UID. Existing signed bytes, each input artifact, stock code and separately pinned public key must be backed by an already approved kernel read-only mount. Source protection and pins are both mandatory; a writable alias in the reviewed venue is not acceptable. Canonical absolute paths, protected owner ancestry, no source symlinks or hardlinks. The requested state leaf is checked absent/no symlink under its caller-owned canonical 0700 parent and not in the code/package. It is never created. The HTTPS origin must be canonical authority only; no credentials, path, query, fragment, scope suffix or arbitrary shell interpolation. It is not contacted.

Optional --check-empty-private-stdin ABSOLUTE_PRIVATE_PARENT/EMPTY_FILE is an inert descriptor-custody check only. Redirect stdin from that same empty owner-only 0600 file, opened read-only, in the private state parent. Reject any different inode, non-empty input, positional text, symlink, terminal, untouched offset mismatch or non-read-only FD. It reads no stdin material and requires no real enrollment secret. Do not supply an actual bearer. No argument or flag accepts one.

The existing signed native client can open/create a state directory, lock and device key before validation and dials absolute system curl for a valid claim. A future production-authorized online action needs a separately qualified HTTPS target/provenance/execution policy, a strict pre-validation/custody path and independent handling of committed/uncertain claim receipts and active service state. Do not workaround this by dropping readonly policy, fake offline curl, storing a credential or passing an unreviewed transitive helper. Inspection output is a fixed status, never a claim, enrollment, activation, version upgrade or prior-state cleanup.

## Evidence and limits

Eight local tests passed. Tests exercised immutable fixture policy denial, default no execution/path/token behavior, fresh-state detection before verifier, public/helper/manifest hashes, origin shape, and empty metadata-only descriptor checks. One isolated test uses the actual unchanged stock verifier, existing independently signed b459 package and exact existing public key; only the mount guard is injected in that test because the executor's artifact path is writable. The normal inspected path refuses that mount. Tests contain no real credential or claim, no connector invocation, no key generation, no endpoint or service, no link changes to production, and no deployment. Positive venue read-only admission and actual enrollment remain unqualified.

## Run the review tests

Provide three canonical paths to the already reviewed local artifacts:
`ARCUM_B459_REVIEW_BUNDLE` (the directory with the signed format-3 manifest and
seven exact binaries), `ARCUM_B459_REVIEW_PUBLIC_KEY` (the separate verified public
PEM), and `ARCUM_B459_REVIEW_STOCK_CODE` (the three pinned stock-code files listed
above). These files are not shipped by this review branch. Run
`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_inspect_b459_enrollment`
from this directory. Tests skip explicitly when the fixture paths are not
provided. Only the test injects mount metadata, never the inspector CLI.
