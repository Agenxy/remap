# ADR-0046: The Linux service can run as an account of its own

- Status: Accepted
- Date: 2026-12-27
- Deciders: Remap lead
- Amends: ADR-0008, ADR-0045

## Context

`remapd` runs as the account that installed it. That fits a personal computer:
the owner manages names without `sudo`, and Supgang is found in their home. It
does not fit a shared one. Every local account can reach `remapd`, and the
installing account is often an administrator. The unit's hardening
(`NoNewPrivileges`, a read-only file system) keeps a compromised `remapd` from
using `sudo` directly. It could still read that account's home, SSH keys
included, and log in with them.

The root helper has always kept the service account apart from the person who
installs. Only the source workflow offered no choice.

## Decision

`REMAP_LINUX_ACCOUNT=<account>` on `make install` or `make update` names the
account `remapd` runs as. The default is unchanged. The account must exist and
may not be root. Remap neither creates nor removes accounts.

An update keeps the installed account, read from the installed unit, unless
another is named. The preview states the account and what it may do.

An install that finds mappings kept from a different account stops and asks for
the account, so a reinstall cannot move the service back without a word.

`sudo remap` manages the installed registry, whichever account runs the
service. Root finds it through its owner and mode. `remapd` already admitted
root and its own account only, and still does. The owner of that directory could
swap the socket for one of root's, so on Linux the client compares the listening
account with the directory's owner before it sends anything.

With a dedicated account:

- The person manages names with `sudo remap …`; without `sudo` they are told so.
- `remap web` and `remap mcp` need `sudo` as well, and run as root while open.
  The web interface keeps its loopback address, per-run secret and origin check.
  Running them without root is future work.
- The service sees no home directory unless the account has one directly under
  `/home`. The tutorial creates one without a home.
- The install checks the finished service with `sudo`, as the person's own
  account cannot ask it.
- Names for other computers through Supgang need Supgang to run as that
  account. Without it they answer that Supgang is unavailable.

`DynamicUser=` was considered. Its account exists only while the service runs,
and the root helper authenticates `remapd` by a fixed account that must be
known before the service starts.

## Consequences

- A compromised dedicated `remapd` can answer every DNS lookup the computer
  sends through it, change Remap's names, and listen below 1024. It sees no
  other account's home under `/home` or `/root`, no SSH keys there, and has no
  `sudo` rights.
  Files elsewhere follow the account's normal permissions and groups, so the
  account should be made for Remap and belong to no other group.
- Tests cover the choice, that updates and reinstalls never change it silently,
  that root is refused, who finds the installed registry, and that nothing is
  sent to another account's listener.
