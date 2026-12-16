# ADR-0042: A peer's signed record is served while it refreshes

## Status

Accepted, 2026-12-15. Amends ADR-0016 (peers are Supgangs) on how long a
resolved peer is reused.

## Context

On 15 Dec the owner's browser showed `502 E_GATEWAY_PEER_UNAVAILABLE:
Supgang did not answer for the peer in time` on `agenxy.internal`, a
`supgang+http` mapping to pro. Other agents saw the same thing on the
circuits, wireworks and review names during deployments on 12 and 14 Dec.
In each case, a direct Supgang connection to the same service returned 200.

The gateway learns where a peer is by running `supgang --json resolve
<peer>`. That call is allowed `RESOLVE_TIMEOUT`, 5 s. It normally takes
about 50 ms. Two things put it in front of almost every request:

- A plaintext-in-tunnel service (`supgang+http`) needs only the peer's node
  identity. That lookup was never cached, so every request started a
  `supgang` process. Most of the owner's peer mappings are of this kind.
- A TLS peer service was cached by (peer, service) for at most five minutes.
  After that, the next request waited for Supgang again.

Under load (a load average of 80 to 150 on MacMarine that night), and while
Supgang's service was busy with its own loop work, the call took longer than
5 s. The request then failed, even though a record that Supgang had signed
as valid for hours was already in hand.

## Decision

1. **One record per peer.** The resolver remembers each peer's whole signed
   record, keyed by the peer selector. It reads both a service's destination
   and the node identity from that record. A node lookup no longer starts a
   process when the record is known.
2. **Fresh, then stale, then gone.** A record is *fresh* for five minutes
   (`PEER_CACHE_LIMIT`), or until it expires if that is sooner. It is
   *stale* from then until its own signed `expires_at`, and *gone* after
   that. The record's expiry is checked on every lookup, against the system
   clock. An expired record is dropped and never served, as before.
3. **Stale is served while one refresh runs.** A request that finds a stale
   record is answered from it at once, and a single background refresh of
   that peer starts. A request never waits on Supgang for a peer whose
   signed record is still valid, except to ask about a service that record
   does not list (6).
4. **A refresh keeps or drops the record by what Supgang said.** If Supgang
   was slow, could not be run, or exited without an envelope
   (`Unavailable`), the stale record is kept: nothing contradicted it. So is
   an error envelope about this computer's own Supgang rather than the
   peer: Supgang reports a busy, unresponsive or misconfigured local service
   in the same `status:"error"` envelope as a refusal. Its stable `code`
   decides where Supgang sends one (`service_unresponsive`, `service_busy`,
   `service_unavailable`, `local_state_invalid`); an unknown code counts as
   being about the peer. Without a code, the messages Supgang uses for those
   faults decide, matched whole or with only Supgang's own detail after
   them, so a refusal that merely begins with the same words stays a
   refusal. `local_state_invalid` can last, and while it does, a revocation
   is seen only at the record's signed expiry, the bound decision 4 sets
   for an unavailable Supgang. If Supgang refused the peer, or answered with something that is not a
   current record, the record is dropped, and the next request waits for a
   fresh answer. The same rule applies to every lookup of Supgang: the
   background refresh, the first lookup of a peer, and the lookup in (6).
5. **Newer answers win, and refusals win over overlapping records.** Each
   lookup takes a ticket from a counter when it starts. A record is applied
   only if no lookup of the same peer that started later has already been
   applied. A slow lookup that comes back with a record after a later one
   heard Supgang refuse the peer is discarded, so a revoked peer is not
   cached again. A refusal, or any answer that is not a current record,
   always drops the record, even one from a lookup that started later but
   overlapped it: briefly asking Supgang again is better than serving, for
   up to five minutes, a peer it has just refused. A lookup whose record was
   discarded answers with what superseded it: the newer record, or the
   refusal that applied. An "unavailable" from a lookup that started before
   one already applied changes nothing. A record that comes back more than
   twice `RESOLVE_TIMEOUT` after its ticket was taken is not used, and its
   lookup says it came too late; this lets the per-peer marker of a dropped
   record be pruned after that time. Neither a superseded nor a late answer
   counts as Supgang being unavailable, so neither opens the window in (7).
6. **A service missing from a remembered record is asked about again.** A
   record that lists no service by the requested name is refetched once
   before `NoService` is returned, so a newly advertised service is seen at
   once. A record read less than a second ago is not refetched.
7. **One blocking lookup per peer at a time, per resolver.** A peer with no
   usable record is looked up behind a per-peer gate. Concurrent requests
   for it wait on that one lookup rather than each starting `supgang`. If
   that lookup finds Supgang unavailable, the peer answers `Unavailable` at
   once for the next 2 s (`UNAVAILABLE_FOR`), so the requests that were
   waiting fail together instead of each waiting out another
   `RESOLVE_TIMEOUT`. This never hides a usable record. At most one
   background refresh runs per peer, and its claim is released however its
   task ends.

## Consequences

- Once a peer has been resolved, a slow or stalled Supgang no longer causes
  `E_GATEWAY_PEER_UNAVAILABLE`, for as long as the peer's record is signed
  as valid. Supgang's own fix, answering `resolve` from a snapshot outside
  its main loop, makes the first lookup fast too.
- **Revocation is seen later for plaintext-in-tunnel peers.** Every
  destination still comes from a record Supgang signed and that has not
  expired, and the TLS client still accepts only the key that record pins
  (ADR-0016). But a peer used through `supgang+http` was looked up on every
  request before this change; now its revocation is seen within
  `PEER_CACHE_LIMIT` (five minutes) when Supgang answers, and only at the
  record's own signed expiry while Supgang is unavailable. A TLS peer
  service was already reused for up to five minutes; it now has the same
  bounds.
- Serving a stale record can mean dialling an address the peer has since
  left, or a key it has since rotated:
  - A moved peer fails to connect.
  - A rotated key fails the pin check.
  Either way the request fails closed with the existing upstream errors, and
  the refresh that was started picks up the new record.
- Lookups are coalesced per resolver, not per machine. Within one resolver,
  at most one blocking lookup and one background refresh run per peer; the
  lookup in (6) is not gated and may run beside a refresh. The gateway
  builds one resolver when Supgang is present at start, but builds one per
  connection when it was not, and the machine stream carrier
  (`machine_carry.rs`) builds one per use when it discovers Supgang or is
  given its path. Those resolvers share neither records nor gates. Before
  this change, a page with many assets started one lookup per asset.
- The per-peer bookkeeping does not grow without bound, even though
  request Host labels under ADR-0032 templates can name arbitrary peers. A
  gate exists only while a lookup holds or waits on it. A peer's marker of a
  dropped record or of a recent unavailability is pruned once it no longer
  matters, at most `2 × RESOLVE_TIMEOUT` later. Records are kept only for
  peers Supgang has signed a record for.

## Tests

- `peer_cache::tests`:
  - fresh, then stale, then gone;
  - an expired record is dropped whatever the monotonic clock says;
  - an older record cannot override a newer record or refusal;
  - a refusal wins over a record from an overlapping lookup;
  - an answer too old to order is dropped as too late;
  - an older unavailability does not replace a newer refusal;
  - an unavailability answers for a moment and never shadows a record;
  - spent bookkeeping is pruned;
  - only one refresh per peer, released even when its task panics;
  - one lookup per peer at a time, and the gate goes with its last holder.
- `peer::tests`, on a paused clock with stand-ins for Supgang:
  - with a Supgang that never answers, a stale but signed record is served
    at once and is still served after the refresh times out, while an
    expired record waits out `RESOLVE_TIMEOUT` and fails `Unavailable`;
  - eight concurrent requests for a peer with no record all fail within one
    `RESOLVE_TIMEOUT`, and no gate stays behind;
  - a refresh answered with a refusal, an expired record, an unknown schema
    or a malformed answer drops the record; one that cannot reach Supgang
    keeps it;
  - a missing service asked about again and refused drops the record, and
    one in a record read just now is not asked about again;
  - a slow record overtaken by a refusal answers with the refusal, and one
    overtaken by a record answers with that record; neither opens the
    unavailable window;
  - an answer too late to order says so and does not block retries;
  - a fresh record answers node lookups without asking Supgang;
  - an unknown peer reports why it failed.
