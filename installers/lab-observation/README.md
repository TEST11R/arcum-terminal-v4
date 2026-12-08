# Arcum 4.2.0 two-server lab rollout

The live Bridge binary and the isolated lab install use the signed 4.2.0 build from 809c68201841138e1d9e79d827fd0cee4ef90ba0. The live Bridge restart passed its public HTTPS health check and the previous executable was retained for rollback.

Both enrolled lab devices had inactive observation timers. With the timer drop-ins in this directory, srv22075 submits on UTC second 05 and srv22073 on UTC second 35. Apply each file to the corresponding existing timer only. Resetting the relative schedules prevents those schedules from triggering alongside the UTC calendar. Both devices reported fresh signed observations in authenticated workspace reads after the change.

| Host | Existing timer | Drop-in file |
| --- | --- | --- |
| srv22075 | `arcum-v4-lab-observe.timer` | `srv22075.conf` |
| srv22073 | `arcum-v4-observe.timer` | `srv22073.conf` |

The installed drop-in name is `40-arcum-lab-stagger.conf` under the timer's directory in `/etc/systemd/system/`. Removing that file, reloading systemd and restarting the timer restores its previous schedule.

Authenticated live reads passed for Bridge and its assets, Ship bootstrap, grants, jobs, orders, inventory and both workspaces. The two workspace reads took 8.7 and 9.5 seconds. The local JavaScript checks for Bridge reads, File Manager helpers and terminal protocol passed.

The live Ship is locked. Both resource workspaces report unbound connectors, zero eligible tools and no File Manager runtime. The rollout qualifies neither live file operations, xterm, service control nor enrollment mutations. Browser-driven verification was unavailable in this session.

VPS evidence is in `/mnt/arcum-lab/arcum-terminal-4.2.dEFNfA/feature-check-staggered.log`. The previous Bridge executable is `/mnt/arcum-lab/v4-demo-NUjKsE/bin/arcum-operations.rollback-4.2.0.F29bm9`.
