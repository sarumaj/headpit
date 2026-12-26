# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

<!-- markdownlint-disable MD013 -->

## Unreleased

## 0.5.1 - 2026-12-26

### Fixed

- layout after an upgrade, aligned forms and a footer at the bottom

## 0.5.0 - 2026-12-25

### Added

- policy in plain words and a QR code for a new key
- phone layout, needs-attention overview and clearer lists
- live approvals in place, safer decisions, keys and expiry

### Fixed

- time left keeps its minutes under two days and its hours under a week

## 0.4.0 - 2026-12-24

### Added

- sign-out link, display name and one plain identity per request

### Dependencies

- update all patch dependencies

## 0.3.1 - 2026-12-14

### Dependencies

- update docker.io/library/golang:1.27.5-trixie docker digest to 0927a69
- update docker.io/library/golang docker tag to v1.27.5
- update module go.yaml.in/yaml/v3 to v4

## 0.3.0 - 2026-12-07

### Added

- *Connect a device* on the overview: how to join with the Tailscale app on a computer, a phone
  or the macOS and Windows apps, with the login server filled in and the command to copy.
- A new pre-auth key comes with the whole `tailscale up --login-server … --auth-key …` command.
- Each page explains briefly what it is for: nodes, tags, key expiry, routes, users, keys, the
  policy, SSH approvals and root grants.

### Fixed

- Every form's `POST` was refused as cross-origin: under `Referrer-Policy: no-referrer` a browser
  sends `Origin: null`. The check now trusts the browser's `Sec-Fetch-Site` and falls back to
  `Origin` or `Referer`; the referrer policy is `same-origin`.
- The interface, README and examples no longer name one particular deployment: the root grant
  file format is documented for any policy generator.

## 0.2.0 - 2026-12-06

### Added

- `listen: systemd` takes the socket of a systemd `.socket` unit, which can limit who connects
  to the proxy's group (`examples/headpit.socket`).
- `auth.trusted_proxies`: the identity header counts only from these addresses; a TCP listener
  beyond loopback needs them.
- `auth.required_groups` and `auth.required_users`: only a person in one of these groups or
  named in the list gets in, a check of headpit's own behind the proxy's. `auth.groups_header`
  and `auth.groups_separator` fit other proxies than Authelia (Authentik's `|`, a repeated
  header as oauth2-proxy sends); the README shows the settings for several proxies.
- `ssh.decisions_file` keeps approvals and refusals across restarts, so a decided session no
  longer shows as waiting again.
- Waiting sessions name the person whose device asks; on a phone they are cards with the
  buttons in reach.
- The keys page lists usable pre-auth keys and hides used and expired ones behind a link.

### Fixed

- `auth.dev_user` is refused unless headpit listens on loopback.
- A policy that is empty or larger than the form limit is no longer saved (database mode).
- A pre-auth key shown once no longer disappears when a new SSH request reloads the page.
- An exit node's two routes (`0.0.0.0/0`, `::/0`) are approved together and counted as one.
- Saving unchanged tags no longer fails; clearing a tagged device's tags is explained.
- Tables with badges or buttons (keys, offline nodes) keep their columns.
- Tagged devices show as tagged, not as the user `tagged-devices`; the registration method
  reads as words; *Disable expiry* only shows when the key expires.
- An invalid `HEADPIT_PENDING_WINDOW` is an error instead of being ignored.
- The release's image job checks out with the job's token, so it also works for a private
  repository.

## 0.1.0 (2026-12-06)

### Added

- Unified Headscale web interface covering nodes, users, pre-auth keys, API keys, ACL/SSH policy,
  and read-only Headscale configuration and health.
- Tailscale SSH approval queue parsed from Headscale's log with one-click Approve/Refuse actions,
  direct auth ID links (`/approve/<id>`), live polling, and recent decision history.
- Optional temporary root grant management for a policy generator.
- Prometheus metrics (`/metrics`), loopback health endpoint (`/healthz`), static multi-arch release
  binaries, and minimal `scratch` container image.
