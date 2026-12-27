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

With a dedicated account:

- The owner manages names with `sudo remap …`. Root finds the installed
  registry through its owner and mode, and `remapd` already admits root and its
  own account only. No other account gains
  access; `remap` tells it that the service runs as another account.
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

- A fault in a dedicated `remapd` reaches Remap's own names and the right to
  listen below 1024, and no person's files or `sudo` rights.
- Tests cover the choice, that an update keeps it, that root is refused, and
  who finds the installed registry.
