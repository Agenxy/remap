# ADR-0049: A pulled cable does not hide the computer's other connections

- Status: Accepted
- Date: 2026-12-31
- Deciders: Remap lead
- Amends: ADR-0036

## Context

On a Linux computer with a cable and a second connection, pulling the cable
left every name unresolved for 6 seconds. The same computer without Remap
switches to the second connection with no lookup lost.

`NetworkManager` keeps a device activated for about 6 seconds after its cable is
pulled, in case it returns. Remap's DNS on that device has the exclusive
priority, which makes `NetworkManager` leave out the DNS of every other
connection. systemd-resolved stops using a link without a physical connection
at once, so for those seconds it has no DNS server at all.

## Decision

When the selected adapter has no physical connection for 0.4 seconds, the
supervisor restores ordinary DNS with the bypass ADR-0036 defines.
`NetworkManager` then offers the DNS of the other connections immediately.

- **What is read.** The carrier flag of the device's `InterfaceFlags` property.
  A change to the property wakes the supervisor, and it also looks once a
  second. If `NetworkManager` cannot answer, the connection counts as present
  and nothing changes.
- **The 0.4 seconds** keep a brief interruption, such as a Wi-Fi handover, from
  removing Remap DNS.
- **The return.** Remap DNS returns as after any bypass, but the wait starts
  only when the connection is back, and a lost connection does not lengthen
  it. A cable that keeps dropping causes at most one change per 5 seconds.
- **Only `NetworkManager`.** systemd-networkd and systemd-resolved do not hide
  one link's DNS because of another's.

## Alternatives considered

- **A lower priority.** With a positive priority `NetworkManager` lists the other
  connections' servers but still does not let them answer ordinary names while
  the first device claims every name. Lookups failed for the same 6 seconds.
- **A shorter wait in `NetworkManager`.** That is a setting for the whole
  computer and not Remap's to change.

## Consequences

Mapped names usually return 5 seconds after the cable is back, where they
returned after about 1 to 3 seconds before. After recent faults the wait those
faults earned still applies. Ordinary names no longer wait.

## Validation

Measured on Ubuntu 24.04 with `NetworkManager` and two simulated cables, asking
for one ordinary and one mapped name ten times a second:

| Event | Ordinary names failed before | After |
| --- | --- | --- |
| Cable pulled, second connection up | 6.0 s | 0.4 s |
| Second connection removed | 0 s | 0 s |

Unit tests cover the wait after a lost connection, the journal line and the
subscription. Real network hardware and a real Wi-Fi handover have not been
tested.
