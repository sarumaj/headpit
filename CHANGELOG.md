# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.1.0 (2026-12-06)

### Added

- Unified Headscale web interface covering nodes, users, pre-auth keys, API keys, ACL/SSH policy,
  and read-only Headscale configuration and health.
- Tailscale SSH approval queue parsed from Headscale's log with one-click Approve/Refuse actions,
  direct auth ID links (`/approve/<id>`), live polling, and recent decision history.
- Optional temporary root grant management compatible with `headscale-policy`.
- Prometheus metrics (`/metrics`), loopback health endpoint (`/healthz`), static multi-arch release
  binaries, and minimal `scratch` container image.
