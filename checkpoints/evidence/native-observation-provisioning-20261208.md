# Native observation provisioning

Fresh native lab installer now pins `observation_master` to the canonical bootstrap Master. The installed 4.2.1 Bridge on srv22073 was updated using its existing private initialization metadata and clean service restart; prior configuration preserved. Health 200, malformed observation 422, unregistered invalid observation 403, formerly 404. Real disposable native bootstrap using signed 4.2.1 binaries confirmed the generated configuration and listener, clean shutdown, and regression unit test passed. No execution authority or account session was created. No positive enrolled observation or remote execution qualified.

Disposable fixture: `/data/arcum-observation-test.jSVVjL`. Backup on srv22073: `/data/arcum-421/state/bridge.pre-observation-20261208.json`.
