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

When the selected adapter has had no physical connection for 0.4 seconds, or
2 seconds on Wi-Fi, the
supervisor restores ordinary DNS with the bypass ADR-0036 defines.
`NetworkManager` then offers the DNS of the other connections immediately.

- **What is read.** The kernel's `carrier` value for the interface, which is
  what systemd-resolved acts on. A device whose `NetworkManager` entry stands for
  something else, such as a modem's control port, is therefore judged by the
  interface that carries the traffic. If the kernel does not say, the
  connection counts as present and nothing changes.
- **When.** A `NetworkManager` device change wakes the supervisor, and it also
  looks once a second. The value must stay lost for the whole limit.
- **The limits** are meant to keep a brief interruption from removing Remap DNS.
  Wi-Fi has the longer one because an adapter that changes between access
  points loses its connection for a moment.
- **The return.** Remap DNS returns as after any bypass, but the wait starts
  only when the connection is back, and a lost connection does not lengthen
  it. A cable that keeps dropping removes and returns Remap DNS at most once per
  5 seconds.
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

An update while the cable is out succeeds and says that ordinary DNS is in
effect. The installer's last check used to call it a failure, although the
update had been committed.

## Validation

Measured on Ubuntu 24.04 with `NetworkManager` and two simulated cables, asking
for one ordinary and one mapped name ten times a second:

| Event | Ordinary names failed before | After |
| --- | --- | --- |
| Cable pulled, second connection up | 6.0 s | 0.4 s |
| Second connection removed | 0 s | 0 s |

Unit tests cover how the kernel's value is read, a connection that returns in
time, a stop during the wait, the wait afterwards, the journal line and the
subscription. Real network hardware and a real Wi-Fi handover have not been
tested.
