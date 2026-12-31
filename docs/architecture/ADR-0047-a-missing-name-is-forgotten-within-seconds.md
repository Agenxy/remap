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
macOS and systemd-resolved keep such answers below Remap, where a new mapping
cannot reach them. systemd-resolved keeps them for up to two hours. macOS was
seen to give a missing `.internal` name 30 hours.

## Decision

When an upstream says that a name, or the kind of address asked for, does not
exist, Remap lowers the lifetime of that answer to five seconds before passing
it on. It recognises such an answer by the `SOA` record in its authority
section and the absence of any record but aliases in its answer section. It
lowers every record in those two sections, never raises a lifetime, and leaves
every other byte alone. DNSSEC signatures stay valid, because they cover the
original lifetime and every cache already counts the remaining one down. An
answer with a transaction signature (TSIG) is left alone, since that signature
covers every byte.

This applies to every name, since any name can be mapped.

ADR-0033 kept the forwarder from rewriting answers. That still holds for what
an answer says. Only how long a client may keep a negative one changes.

**This does not solve the problem on macOS**, where it was first seen. macOS
keeps any missing name for at least about 77 seconds. For an answer from the
root servers, which is what `.internal` gets, it ignores the record's lifetime
and uses a field inside the `SOA` record. Changing that field would break the
record's DNSSEC signature. Only clearing the system's cache helps there.

## Alternatives

**Clearing the system's cache after every change** would also cover a public
name that was looked up, and so remembered, before it was overridden. It needs
root, so it would give the privileged helper a new command. macOS needs it, and
it will have its own decision.

**Answering `.internal`, `.lab` and `.test` without asking upstream** would
keep those names on the computer. It would also break networks that serve
`.internal` themselves, and would not help names with any other ending.

## Consequences

- On Linux a new mapping is reachable within seconds, even if it was looked up
  first. On macOS it can still take from about a minute to more than a day.
- Repeated lookups of a missing name reach the upstream more often: at most
  once every five seconds for each name and record type a client keeps asking
  for.
- A public name that was looked up before it was overridden can keep its old
  address until that answer's own lifetime ends, as before.
