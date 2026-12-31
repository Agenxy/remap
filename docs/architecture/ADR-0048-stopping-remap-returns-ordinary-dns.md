# ADR-0048: Stopping Remap's services on Linux returns ordinary DNS

- Status: Accepted
- Date: 2026-12-31
- Deciders: Remap lead
- Amends: ADR-0036

## Context

On 30 December 2026, on a Linux computer, `systemctl stop remapd` followed by
`systemctl start remapd` left every name unresolved for 82 seconds, until the
resolver supervisor was started by hand.

The supervisor's unit was bound to the daemon's by `Requires=` and `PartOf=`.
Stopping the daemon stopped the supervisor, and starting the daemon does not
start it again. The link still pointed at the daemon, which had no plan and
refused every query. A supervisor stopped on its own left the same state, and
stopping the sockets as well left nothing listening at all.

ADR-0036 covers a daemon that fails. It did not cover a person or a tool
stopping the services.

Testing a restart of the computer showed a second fault. When the selected
network adapter did not exist yet, the supervisor treated that as a conflict
and exited at once, five times in six seconds. systemd then gave up on it, and
no mapped name resolved until someone started it. The adapter was reported as
present with an empty name, because `nix` does not recognise the missing
result of `if_indextoname`.

## Decision

**The supervisor does not stop with the daemon.** Its unit has
`Wants=remapd.service` in place of `Requires=` and `PartOf=`. It stays to do
what ADR-0036 asks of it: publish the plan to a daemon that comes back, or
restore ordinary DNS when none does. `Wants=` still starts the daemon when
systemd restarts the supervisor after a bypass.

**Ordinary DNS returns whenever the supervisor ends.** systemd runs
`remap-linux-system stand-down` as the unit's `ExecStopPost=`: after a stop at
any point of the supervisor's work, including its startup, after a failure, and
after a crash or a kill. While the link still uses Remap's DNS, it finishes a
journaled step that was cut off, adopts other settings the network changed, and
then performs the bypass of ADR-0036 through the same journaled, compare-first
restoration. It keeps trying for up to 10 seconds while the link is settling.

A cut-off return to Remap DNS is undone instead, which ends bypassed. No other
step is undone, because that would forget the activation, and an installation
without one cannot start or be repaired. The supervisor's own startup had that
fault and now keeps the record too, except while an installer creates it.

The supervisor does not do this itself. A process that is starting, failing or
killed cannot be relied on to clean up, and a stop that arrives between two
automatic restarts finds no process at all.

The next start finds a bypassed record and returns Remap DNS after a period of
daemon health. A requested stop is not a fault, so it owes the 5-second base.
After a failure the period grows as in ADR-0036, so a supervisor that keeps
failing does not switch DNS back and forth.

It writes nothing when:

- an install, update, repair or removal is running. That operation stops the
  supervisor itself and accounts for the link. The step learns of it by testing
  the lifecycle lock, which it never keeps. Because that test can briefly hold
  the lock, a lifecycle operation tries for it for a quarter of a second;
- the installation is not complete, as after an interrupted update. `make
  recover` accounts for the link then;
- the computer is shutting down or restarting. Its link settings end with it;
- the link no longer uses Remap's DNS, since names already resolve there. Only a
  cut-off bypass is still finished, and a cut-off return to Remap DNS undone;
- systemd-resolved is not running, or the adapter is gone. Waiting for
  systemd-resolved here would delay its own restart, which waits for this step
  and then starts the supervisor again.

**A lifecycle operation stops a supervisor that is about to restart.** It used
to stop only an active one, and relied on stopping the daemon for the rest.

**A missing adapter is waited for.** The supervisor keeps waiting for an
adapter that does not exist yet, as during startup. The installed unit names the
adapter by its index and its name, so an adapter that returns with a new index,
as a USB adapter does when it is plugged in again, still needs `make update`. A
different interface at the same index is still a conflict.

## Consequences

- Stopping either service, both in either order, or the sockets too, leaves
  ordinary names working. Mapped names stop until the services run again.
- `systemctl stop remapd` alone does not keep Remap off. The next DNS query
  starts the daemon through its socket, and so does the supervisor when it
  restarts. To turn Remap off, stop `remap-resolver` as well.
- `systemctl restart remap-resolver` now interrupts mapped names for about 5
  seconds. Ordinary names keep working.
- Removing Remap while its services are stopped still asks for `make recover`
  first, as before.
- When the supervisor crashes, mapped names stop for 5 seconds or longer, where
  they used to keep working while systemd restarted it. In exchange, ordinary
  names no longer depend on that restart.

## Verification

Unit tests cover what is left to do after each journal phase, which refusals
are tried again, the lock test, the missing
adapter, which states count as running, and the unit text. The rest was measured on Ubuntu 24.04 (ARM, `NetworkManager`)
in a virtual machine with simulated cables, asking for one ordinary and one
mapped name ten times a second:

| Action | Ordinary names fail for |
| --- | --- |
| Stop, then start `remapd` | 0.5 s |
| Stop `remapd` and its sockets | 0.8 s |
| Stop `remap-resolver` | not at all |
| Stop both, in either order | not at all |
| Stop both and the sockets | not at all |
| Restart `remapd` | 0.8 s |
| Stop `remap-resolver` during its startup | not at all |
| Kill `remap-resolver`, stop it before its restart | not at all |
| Kill `remap-resolver` | not at all |
| Kill `remapd` | 0.8 s |
| Freeze `remapd` | about 10 s, as before |

When Remap DNS returned after a stop, at most one ordinary query in a run
failed.

A repair while systemd waited to restart the supervisor completed. After a
restart of the computer, and after an adapter that appeared 50 seconds
late, Remap DNS returned without help.

The supervisor was also ended at 30 random moments, 22 of them by a kill, while
the network's DNS servers were being changed. Each time the adapter was back on
ordinary DNS within 2 seconds, the installation stayed whole and Remap DNS
returned. After a crash of systemd-resolved, ordinary names returned within 0.2
seconds.
