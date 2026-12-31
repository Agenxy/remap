# ADR-0047: A missing name is forgotten within seconds

- Status: Accepted
- Date: 2026-12-30
- Deciders: Remap lead
- Amends: ADR-0033

## Context

On 28 December 2026 a name was looked up shortly before somebody mapped it.
Remap answered it correctly from the moment the mapping existed, but programs
on the Mac still could not find it for at least a minute, until the system's
DNS cache was cleared by hand.

Remap forwards a name nobody mapped and passes the upstream's answer on. For a
name that does not exist, that answer says how long clients may remember it.
For `.internal` it comes from the root servers and allows up to a day. macOS
and systemd-resolved keep such answers below Remap, where a new mapping cannot
reach them.

Remap's own answers never had this problem. They live for one second.

## Decision

When an upstream says that a name, or the kind of address asked for, does not
exist, Remap lowers the lifetime of that answer to five seconds before passing
it on. It recognises such an answer by the `SOA` record in its authority
section, as RFC 2308 defines it. It lowers every record in that section, never
raises a lifetime, and leaves every other byte alone. DNSSEC signatures stay
valid, because they cover the original lifetime and every cache already counts
the remaining one down.

This applies to every name, since any name can be mapped.

ADR-0033 kept the forwarder from rewriting answers. That still holds for what
an answer says. Only how long a client may keep a negative one changes.

## Alternatives

**Clearing the system's cache after every change** would also cover a public
name that was looked up, and so remembered, before it was overridden. On macOS
and Linux it needs root, so it would give the privileged helper a new command.
It stays open as a later step.

**Answering `.internal`, `.lab` and `.test` without asking upstream** would
keep those names on the computer. It would also break networks that serve
`.internal` themselves, and would not help names with any other ending.

## Consequences

- A new mapping is reachable within seconds, even if it was looked up first.
  A system cache may still enforce a minimum of its own.
- Repeated lookups of a missing name reach the upstream more often: at most
  once every five seconds for each name and record type a client keeps asking
  for.
- A public name that was looked up before it was overridden can keep its old
  address until that answer's own lifetime ends, as before.
