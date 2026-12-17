# Terminal V4 enrollment: developer notes

Server users only need [the single Terminal V4 enrollment script](https://github.com/TEST11R/arc-installers/tree/main/arcum-terminal-v4).
The Bridge presents a checksum-pinned command and a separate one-time token.
The token belongs at the installer prompt, not in the command.

The Terminal review wrapper remains a source fixture for the embedded helper
in the public shell. The current public script pins immutable v3 binary parts,
verifies the compressed release digest and Ed25519 signature, and embeds the
reviewed helper with its managed-enrollment diagnostic updated to name enroll.sh. It forwards the native claim result and exit status
without guessing from local inventory or state. Managed enrollment enables
only signed observations after the native claim succeeds. Terminal Operations,
Mini Horizon V2, SDK staging, and runtime deployment are developer tasks,
covered separately in [the installer development guide](../README.md).

Publish the additive script first, then use its exact checksum in the Bridge.
The prior immutable payload stays available. A revised public enrollment
script and its Bridge checksum must be staged together before directing users
to it: a checksum mismatch must refuse rather than run unverified code.
