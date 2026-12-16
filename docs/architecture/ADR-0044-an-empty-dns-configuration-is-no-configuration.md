# ADR-0044: An empty DNS configuration is no configuration, and a bypassed activation says so

- Status: Accepted
- Date: 2026-12-16
- Deciders: Remap lead
- Amends: ADR-0036

## Context

On 15 December 2026 at 20:39 PT, the macOS 27.4 upgrade migrated MacMarine's
network preferences. Wi-Fi's DNS entity, which Remap had set to
`{"ServerAddresses": ["127.0.0.1"]}`, came out of the migration as
`{"ServerAddresses": []}`. Remap had captured no DNS entity for Wi-Fi before
activation, so its record held a prior configuration of nil.

ADR-0036 compares a service Remap owns with two configurations: what Remap
installed and what was there before. When the service holds neither, another
agent changed it, and Remap defers: it writes nothing and waits for that
agent to put Remap's configuration back. The empty list matched neither
configuration byte for byte, so the supervisor deferred to an agent that did
not exist. No agent would ever restore Remap's configuration. Every name the
owner mapped stopped resolving for 3 hours 47 minutes, until someone put
`127.0.0.1` back by hand.

Throughout, `remap system status` reported `DNS: active (0 effective
service(s))` and `Recovery needed: no`, and the MCP status was clean. Only the
doctor's lookup line said a name did not resolve.

Deactivating would also have failed: restoring compares in the same way, so
Remap refused to restore a service that had changed outside Remap.

## Decision

### A configuration that names nothing equals none

A DNS configuration whose every value is an empty list, dictionary or string
matches an absent configuration, in both directions. macOS resolves through
the network's own servers for both, so there is no difference to protect. A
server address, search domain, port or any other value is a choice someone
made, and never matches.

So the upgrade's migration leaves the service at its prior state as far as
Remap can tell. That is the state Remap's own restore produces. Under an
active record, the existing path commits Remap's configuration again
(ADR-0036, "Remap's own restore under an active record"). The write replaces
only an empty list and Remap's own state, and it is compare-and-set like
every other. Deactivating after such a migration succeeds and leaves the
empty list in place.

The owner who clears the DNS servers in System Settings while Remap is on
gets the same answer: Remap takes the resolver back. Turning Remap DNS off is
`remap-system deactivate`, as before.

### An activation that macOS bypasses is never reported as healthy

Status reads, without writing, why macOS does not use an active record:

- `E_RESOLVER_DNS_CHANGED_ELSEWHERE`: another app or setting changed the
  service's DNS servers. Status names the service as the owner sees it, such
  as Wi-Fi, and says that removing those servers in System Settings brings
  Remap back.
- `E_RESOLVER_HELD_ELSEWHERE`: another app, such as a VPN, holds the
  resolver. Remap answers again when it lets go.
- `E_RESOLVER_RECLAIMING`: nothing holds the resolver against Remap, and the
  supervisor takes it back on its next pass.

`remap system status` shows `DNS: on, but macOS is not using it: …` with the
reason and its code, in place of `active`. `remap-system status` changes its
headline the same way. Both JSON forms add a `dnsHeld` object with
`reasonCode` and `meaning`. An older reader ignores it, and an older service
omits it.

The reading is not part of the installer's approval state. That state must
not change between a preview and its commit, and this reading changes
whenever the network does.

## Consequences

- An OS upgrade that empties a service's DNS no longer stops Remap. It is
  reasserted within one supervisor pass.
- A real foreign change is still left alone, and now says so in status.
- Regression tests reproduce MacMarine's before and after pair exactly, and
  fail without this change.
- Still to do: the MCP `remap_status` and the doctor come from `remapd`, which
  does not yet receive this reading from the root supervisor. A deferral that
  lasts while mappings exist should also raise a notification for the owner.
  Both need a supervisor-to-daemon report and will follow under this ADR.
