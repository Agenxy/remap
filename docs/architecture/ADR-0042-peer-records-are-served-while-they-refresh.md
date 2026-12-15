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
   signed record is still valid.
4. **A refresh keeps or drops the record by what Supgang said.** If Supgang
   was slow, could not be run, or exited without an envelope
   (`Unavailable`), the stale record is kept: nothing contradicted it. If
   Supgang refused the peer, or answered with something that is not a
   current record, the record is dropped, and the next request waits for a
   fresh answer.
5. **One lookup per peer at a time.** A peer with no usable record is looked
   up behind a per-peer gate. Concurrent requests for it wait on that one
   lookup rather than each starting `supgang`. At most one background
   refresh runs per peer.
6. **A service missing from a remembered record is asked about again.** A
   record that lists no service by the requested name is refetched once
   before `NoService` is returned, so a newly advertised service is seen at
   once.

## Consequences

- Once a peer has been resolved, a slow or stalled Supgang no longer causes
  `E_GATEWAY_PEER_UNAVAILABLE`, for as long as the peer's record is signed
  as valid. Supgang's own fix, answering `resolve` from a snapshot outside
  its main loop, makes the first lookup fast too.
- **Trust is unchanged.** Every destination still comes from a record Supgang
  signed and that has not expired. The TLS client still accepts only the key
  that record pins (ADR-0016). Serving a stale record can mean dialling an
  address the peer has since left, or a key it has since rotated:
  - A moved peer fails to connect.
  - A rotated key fails the pin check.
  Either way the request fails closed with the existing upstream errors, and
  the refresh that was started picks up the new record.
- At most one `supgang resolve` runs per peer at a time, whatever the
  request rate. Before this change, a page with many assets started one per
  asset.
- The per-peer bookkeeping grows with the number of distinct peers a
  mapping names, which is bounded by the registry.

## Tests

- `peer_cache::tests`:
  - fresh, then stale, then gone;
  - an expired record is dropped whatever the monotonic clock says;
  - only one refresh per peer;
  - one gate per peer.
- `peer::tests`:
  - with a resolver command that never finishes, a stale but signed record is
    served in under a second and survives the failed refresh, while an
    expired record waits out `RESOLVE_TIMEOUT` and fails `Unavailable`;
  - a fresh record answers node lookups without running Supgang;
  - an unknown peer reports why it failed.
