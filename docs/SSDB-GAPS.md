# SSDB-GRID gaps observed at `c271534`

Engine and client: `TEST11R/ssdb-grid` `build/canonical-grid` commit `c2715349e4b3fdcfb517e6e86fd7510bdac91742`.
Terminal links `libssdb` feature `client` only.

| Limit | Evidence | Terminal behavior |
|---|---|---|
| Wake is pinned at enrollment | A different `wake_maximum` fails with “pinned”. The same value is a no-op. | Enrollment is 1000 per 60 seconds. The process paces to that pin. It does not open extra enrollments. |
| Commit is at most 16 changes on one table | Client rejects a larger or unordered batch. | Inserts are one allocator change plus at most 15 rows. Cross-table `put_many` is several commits. |
| Match is not a page | A filter that would return more than `limit` is rejected. | `list_capped` maps that to `StoreError::Limit`. |
| Integer and projection pages are at most 64 rows | Developer reference for contract v2. | `PAGE_ROWS` is 64. Text fields are not sent to the integer index. |
| Integer page is not tenant-partitioned | The index orders by value then row. | Visible rows are dropped after the read. `more` follows the index. |
| Projection page is not a tenant filter | Row order, including every tenant. | `/v1/pages` is platform-only and sets `tenant_filter` false. |
| Finished column migration is not reversed | `migrate abort` requires an open marker. | Non-nullable additions are refused. Recovery is backup and restore. |
| `ssdb grid enable` stays refused | No signed placement catalog. | Not used. |
| VAULT is not an ordinary session | Profile check before connect. | `Directory::open` returns `StoreError::Vault`. |
| No remote terminal in this client | The client has no host session. | `pty` is one local program. `remote` is false. |

This is not a production release. Complete Ubuntu qualification of Terminal remains open; MAP-002 isolated mapper passed on both targets.

MAP-002 experimentally confirms PUBLIC/PRIVATE/VAULT profile provisioning; unsupported SHARED and independent protection profile labels, reference column, changed wake pin and GRID activation are refused. Private profile is mapped by pinned engine source to on-demand protected policy; full protection remains unqualified. Per-principal native read-only enrollment is not expressed by this CLI: both table grants are installed, read_columns/write_columns switches rejected. Keep credentials at trusted control plane. See [MAP-002 laboratory evidence](../checkpoints/evidence/MAP-002/).

MAP-008 restores native DROID/SWITCH/VAULT lifecycle in the target diagrams. The ordinary libssdb client still refuses VAULT before connect. No Terminal critical activation, native state telemetry, independent custody or immediate verified closure qualification is added. See canonical Mapper MAP-10.


MAP-010 READY is Terminal policy only, not a new native profile. Ordinary VAULT refusal and unsupported PRIVATE/STANDARD/SHARED remain unchanged; SSH/provider critical operations are gated.
