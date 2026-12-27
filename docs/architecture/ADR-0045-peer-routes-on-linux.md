# ADR-0045: Peer routes on Linux: the service sees its own home, and may use ports below 1024

- Status: Accepted
- Date: 2026-12-27
- Deciders: Remap lead
- Amends: ADR-0008, ADR-0026, ADR-0033

## Context

A name can lead to another of the owner's computers through Supgang, the
optional provider of reach (ADR-0016, ADR-0026, ADR-0033). On Linux that had
only been tested in parts. On an installed Linux host no such name worked:

- Remap looked for Supgang's socket only in the macOS location.
- The service ran with `ProtectHome=yes`. It could see neither the `supgang`
  command nor Supgang's state, so every peer request failed as "Supgang did
  not answer".
- The check on who owns the socket compared it with the owner of the home
  directory, which is root in a service's private view of `/home`.
- `remapd` binds a peer computer's ports itself on Linux and had no right to
  one below 1024. `ssh=22` or `web=80` could never be held.

## Decision

### Supgang is found by its own rules

The state directory is `SUPGANG_STATE_DIR` if set. Otherwise it is
`~/Library/Application Support/org.agenxy.supgang` on macOS, and
`$XDG_STATE_HOME/supgang` or `~/.local/state/supgang` on Linux. The socket and
the process behind it must belong to the account `remapd` runs as.

A variable set only in a login shell does not reach a system service. An owner
who moves Supgang's state sets the same variable on the service with
`systemctl edit remapd`.

### The service sees its own home and no other

`remapd` runs as the account that installed it. When that account's home is
directly under `/home` and its path is safe to write in a unit file, the unit
has:

```ini
TemporaryFileSystem=/home:ro,mode=0755
InaccessiblePaths=-/root -/run/user
BindReadOnlyPaths=-/home/ada
```

Any other home keeps `ProtectHome=yes`, which hides `/home`, `/root` and
`/run/user`. A home elsewhere, such as `/srv/ada`, is not hidden by it and
stays readable as usual. A home deeper in `/home`, such as `/home/corp/ada`,
is hidden, and peer routes do not work there.

The home is shown whole on purpose. The first version of this change showed
only Supgang's state and two program directories, and independent review found
it unsafe. systemd mounts as root and follows links, so the account could
replace such a directory with a link into another account's private home and
then read files there through the service. This was reproduced on Ubuntu 24.04.
`/home/ada` itself is safe because its parent belongs to root. A link inside
it to another account's home leads nowhere in the service's view, and one to
any other place opens only what the account could open anyway.

A home that is mounted only at login, as with systemd-homed, may be missing
when the service starts. Peer routes then fail until
`sudo systemctl restart remapd`.

`ProtectHome=tmpfs` looks equivalent to the first line and is not. The `/home`
it makes is writable by every account, and Supgang refuses state below such a
directory.

So `remapd` can read, and cannot write, everything its own account can read in
its home, as it always could on macOS. Before this it saw no home on Linux.
The install and update previews say so.

### `remapd` may listen below 1024, and its children may not

The unit grants exactly one capability, `CAP_NET_BIND_SERVICE`, in both the
bounding and the ambient set. `NoNewPrivileges=yes` stays. Under
`--systemd-sockets`, `remapd` clears its ambient set before it starts any
other thread, so the `supgang` command it runs does not inherit the right.

The capability does not say which address a port is on. `remapd` binds only
inside `127.77.0.0/16`, for ports the owner listed, and refuses any other
address in code (ADR-0033). On macOS root creates those sockets one at a time.
Doing the same through the Linux supervisor was considered. It would keep the
capability out of `remapd`, and would add a second root path that takes
requests from it. One narrow capability is the smaller authority.

A port that a service already holds on every address still cannot be held, and
the name then fails rather than reach that service. An ssh server usually
holds 22 that way.

## Consequences

- Names for a peer's web service and for a peer computer work on an installed
  Linux host. This was shown on Ubuntu 24.04 with two real Supgang members: an
  HTTP route, a peer's web page on port 80, and its ssh greeting on port 222.
- Every account on the computer can reach Remap's listeners, on Linux as on
  macOS. Remap does not tell accounts apart. Where some accounts run untrusted
  code, the host's firewall has to stop them.
- Supgang stays optional. Without it nothing else changes.
- Tests cover the state directory rules, the generated unit, the homes it
  refuses, and the unit's capability sets. That the running service's ambient
  set is empty was checked on an installed host, on every thread, and has no
  automated test.
