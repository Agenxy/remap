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

**A stopped supervisor restores ordinary DNS first.** On a stop request it
performs the bypass of ADR-0036, through the same journaled, compare-first
restoration, within 10 seconds. The next start finds a bypassed record and
returns Remap DNS after 5 seconds of daemon health. A requested stop is not a
fault, so it carries the base period and never a longer one.

It writes nothing when:

- an install, update, repair or removal is running. That operation stops the
  supervisor itself and accounts for the link. The supervisor learns of it by
  testing the lifecycle lock, which it never keeps;
- the computer is shutting down or restarting. Its link settings end with it;
- the record is not active, or the link no longer holds exactly Remap's state.

**A missing adapter is waited for.** The supervisor keeps waiting for an
adapter that does not exist, as at startup or while a USB adapter is unplugged.
A different interface at the same index is still a conflict.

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
- A supervisor that is killed, rather than stopped, restores nothing. systemd
  restarts it a second later.

## Verification

Unit tests cover the decision to restore, the lock test, the missing adapter
and the unit text. The rest was measured on Ubuntu 24.04 (ARM, `NetworkManager`)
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

When Remap DNS returned after a stop, at most one ordinary query in a run
failed.

After a restart of the computer, and after an adapter that appeared 50 seconds
late, Remap DNS returned without help.
