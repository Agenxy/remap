# ADR-0045: Peer routes on Linux: a narrow view of Supgang, and ports below 1024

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

### The service sees Supgang and nothing else in a home

`remapd` still sees no home directory, with one exception. When the installing
account's home is directly under `/home` and its path is safe to write in a
unit file, the unit has:

```ini
TemporaryFileSystem=/home:ro,mode=0755
InaccessiblePaths=-/root -/run/user
BindReadOnlyPaths=-/home/ada/.local/state/supgang
BindReadOnlyPaths=-/home/ada/.local/bin
BindReadOnlyPaths=-/home/ada/.cargo/bin
```

Any other home keeps `ProtectHome=yes`, and Remap works without peer routes.

`ProtectHome=tmpfs` looks equivalent and is not. The `/home` it makes is
writable by every account, and Supgang refuses state below such a directory.

What this gives `remapd`, in full: read access to the programs in those two
directories and to Supgang's state, which includes this computer's Supgang
keys. `remapd` already runs as the account that owns those files and already
runs that account's `supgang` command. It could not read them before. This is
the smallest view in which `supgang resolve` works, because that command reads
its state directly. If Supgang later answers `resolve` over its socket alone,
the state directory should be replaced by the socket.

The paths are read when the service starts. After installing Supgang for the
first time, restart Remap once: `sudo systemctl restart remapd`.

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
- Supgang stays optional. Without it the three paths are skipped and nothing
  else changes.
- Tests cover the state directory rules, the generated unit, the homes it
  refuses, and the exact capability sets.
