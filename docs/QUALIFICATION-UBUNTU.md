# Later host qualification

Complete Terminal host qualification remains open. MAP-002 isolated mapper integration passed on both Ubuntu 24.04 and 26.04; see [actual logs](../checkpoints/evidence/MAP-002/). This is not whole-application qualification.

Required when a lab host exists:

- Ubuntu 24.04 and 26.04, install once, upgrade the control plane and connector in place, same connector identity, no re-enrollment.
- SSDB-GRID engine and Terminal on separate sockets and ports, data on the designated lab volume.
- Recovery from the updater backup, and a failed upgrade resumed from the journal.

Sandbox evidence does not satisfy this file.
