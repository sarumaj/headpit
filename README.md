# headpit

A lightweight, self-contained Go web interface for [Headscale](https://headscale.net) (v0.29+).
A single static binary with no JavaScript build pipeline, strict reverse-proxy authentication, and
first-class support for Tailscale SSH check approvals and temporary root grants.

## Features

- **Connect a device:** the overview shows how to join the network with the Tailscale app
  (`tailscale up --login-server …` on a computer, the server setting on a phone, Headscale's own
  macOS and Windows pages); a new pre-auth key comes with the whole command to run. The server is
  Headscale's `server_url` from `headscale.config_file`, else `public_url`.
- **Explained as it goes:** each page says in a sentence or two what it is for (tags, routes,
  ephemeral and reusable keys, the policy, SSH checks).
- **Overview:** waiting Tailscale SSH requests first, live online/offline node counts, a "Needs
  attention" list (devices whose key expired or expires within a week, with a new key one click
  away; reusable keys and API keys running out, headpit's own first), active temporary root
  grants, a one-click 1-hour ephemeral pre-auth key, and active temporary and offline devices
  (with their owner and what brings them back).
- **On a phone:** every list turns into cards with labelled fields, the menu is one row that
  scrolls, and buttons and links are at least 44 pixels high.
- **SSH approvals & root grants (`/ssh`, `/approve/<id>`):**
  - Parses Headscale's `SSH check pending` log lines and polls live every 3 seconds: a new
    request shows up on an open overview or SSH page in place, without a reload (a key shown
    once and a half-filled form stay), at once when a phone brings the page back, and an
    unreadable log or a failed poll is said as such, never shown as an empty queue.
  - Each request names who asks from which device for which account on which server; a root
    request is marked, says whether a temporary root grant runs there, and asks before
    approving. After a decision headpit names it and offers the next steps.
    Headscale has them only in its log (text format), so a filter writes them to
    `ssh.pending_file`, e.g. a service running
    `journalctl -f -o cat -u headscale | grep --line-buffered 'SSH check pending' >> pending.log`.
  - Approve or refuse sessions via Headscale's `/api/v1/auth/approve` and `/api/v1/auth/reject`
    endpoints, or inspect any `hskey-authreq-...` ID directly.
  - Optional time-bounded root grant files for a policy generator ([below](#root-grants)).
- **Nodes (`/nodes`, `/nodes/<id>`):** filter by online/offline/servers/exit nodes/ephemeral/
  pending routes, sort by last seen or key expiry, instant search, register devices
  (`hskey-authreq-...` or `mkey:...`), rename, edit ACL tags (a person's device is converted
  to a tagged one only on purpose), approve subnet and exit routes, expire or disable expiry,
  and delete nodes. Expiring a server or a device that never expires asks for its name typed;
  removal sits in a danger zone.
- **Users (`/users`):** list with node counts, create, rename, and delete users.
- **Keys (`/keys`):** create, expire, and delete pre-auth keys (ephemeral, reusable, ACL tags) and
  API keys, showing newly generated secrets exactly once. The form starts as a family device's
  key (one-time, a day) with presets for a server (tagged, reusable) and a temporary device
  (ephemeral, an hour), and keeps its values after an error. A new key comes with the command
  for a computer and, for a phone, the server and key to copy or as a QR code to scan.
- **Policy (`/policy`):** the policy in plain words (who may reach what, who may use SSH where
  and as which account, with or without approval, the groups with their members, and for each
  device who can reach it), read-only HuJSON in `file` mode, a live HuJSON editor in `database`
  mode, and validation via `/api/v1/policy/check`.
- **Who is signed in:** the top bar and the footer show the person's display name (the proxy's
  `Remote-Name`, else the user name) and, with `sign_out_url`, a link to the proxy's sign-out.
  The interface is in English only.
- **Settings & operations (`/settings`, `/healthz`, `/metrics`):** Headscale health and latency,
  read-only parsed `config.yaml` (with secrets redacted), node IP backfill, and Prometheus metrics.

## Screenshots

Taken against a throwaway Headscale with invented users (alice, bob, carol) and four Tailscale
clients in containers (laptop, nas, phone, and web, a tagged server).

The overview: node counts, an SSH session waiting for approval, a running root grant, the quick
ephemeral key and how to connect a device.

![The overview with a pending SSH session, a root grant and the steps to connect a device](docs/screenshots/overview.png)

The same page in the dark look, which headpit shows unless the system asks for a light one.

![The overview in the dark look](docs/screenshots/overview-dark.png)

Nodes, filtered by state, with pending routes marked; below, registering a device by its ID.

![The nodes list with addresses, tags and pending routes, and the form to register a device](docs/screenshots/nodes.png)

One node: its details, its name and tags, and a subnet route waiting for approval.

![A tagged server's page with its details, tags and a subnet route to approve](docs/screenshots/node.png)

SSH approvals and root grants: approve or refuse a waiting session, grant root on a server for a
while.

![The SSH page with a waiting session and an active root grant](docs/screenshots/ssh.png)

## Security model

- **No built-in login or session cookies:** `headpit` expects a reverse proxy or an
  authentication front-end ([below](#authentication)) to authenticate every request and name the
  person in a header. Requests without that header receive `403 Forbidden`.
- **Only the proxy names the person:** whoever reaches `headpit` could set `Remote-User`, so it
  listens where only the proxy connects. Best is a socket of systemd's that only nginx's group may
  use (`listen: systemd`, [examples/headpit.socket](examples/headpit.socket)); else loopback. A
  TCP address beyond loopback (a container) needs `auth.trusted_proxies`, the proxy's addresses;
  other senders' headers are ignored. `auth.dev_user` (a person for requests without the header,
  for development) works only on a loopback address.
- **One identity, plainly spelled:** the user header must hold one name (copies with the same
  value count as one; differing copies, as from a proxy that adds instead of replacing, are
  refused) of letters, digits and `._@+-`, at most 128 bytes. Other names (`DOMAIN\alice`, one
  with a space) get `403`: check the proxy's names before upgrading from 0.3. The display name is
  only shown and falls back to the user name when it is missing, repeated with differing values
  or unprintable.
- **Who may use it, checked again:** with `auth.required_groups` or `auth.required_users`, only a
  person in one of those groups or named in the list gets in, also when the proxy's rule lets more
  people through.
- **CSRF protection:** every `POST` must come from headpit's own pages: the browser's
  `Sec-Fetch-Site` must be `same-origin`; without it (an older browser), `Origin` or `Referer` must
  match `public_url`.
- **Strict headers:** sends `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: same-origin`, `Cache-Control: no-store`, and a strict `Content-Security-Policy`
  with no inline scripts or styles.
- **Least privilege:** reloads the Headscale API key dynamically from disk (compatible with systemd
  `LoadCredential=`), never needs Docker socket access, and writes only the optional grants
  directory.

## Configuration

See [examples/headpit.yml](examples/headpit.yml) and [examples/headpit.service](examples/headpit.service).

| Key                      | Environment override                   | Description                                               |
| ------------------------ | -------------------------------------- | --------------------------------------------------------- |
| `listen`                 | `HEADPIT_LISTEN`                       | TCP address (`127.0.0.1:3380`), `unix:/path` or `systemd` |
| `base_path`              | `HEADPIT_BASE_PATH`                    | URL prefix (`/admin` or empty for `/`)                    |
| `public_url`             | `HEADPIT_PUBLIC_URL`                   | Public origin used for `Origin` CSRF checks               |
| `sign_out_url`           | `HEADPIT_SIGN_OUT_URL`, `SIGN_OUT_URL` | Link of "Sign out" (proxy logout; default: no link)       |
| `auth.user_header`       | `HEADPIT_USER_HEADER`                  | Trusted proxy header naming the admin (`Remote-User`)     |
| `auth.name_header`       | `HEADPIT_NAME_HEADER`                  | Header with the display name, only shown (`Remote-Name`)  |
| `auth.trusted_proxies`   | `HEADPIT_TRUSTED_PROXIES`              | Proxy addresses or CIDRs, for a non-loopback TCP listen   |
| `auth.groups_header`     | `HEADPIT_GROUPS_HEADER`                | Header with the person's groups (`Remote-Groups`)         |
| `auth.groups_separator`  | `HEADPIT_GROUPS_SEPARATOR`             | Separator in the groups header (`,`; Authentik: `\|`)     |
| `auth.required_groups`   | `HEADPIT_REQUIRED_GROUPS`              | Groups that may use headpit (any one; default: no check)  |
| `auth.required_users`    | `HEADPIT_REQUIRED_USERS`               | People who may use headpit, besides those groups          |
| `headscale.url`          | `HEADPIT_HEADSCALE_URL`                | Headscale API URL (`http://127.0.0.1:8380`)               |
| `headscale.api_key_file` | `HEADPIT_API_KEY_FILE`                 | Path to Headscale API key (or `CREDENTIALS_DIRECTORY`)    |
| `headscale.config_file`  | `HEADPIT_HEADSCALE_CONFIG_FILE`        | Optional read-only Headscale `config.yaml`                |
| `headscale.policy_file`  | `HEADPIT_HEADSCALE_POLICY_FILE`        | Optional read-only Headscale `policy.hujson`              |
| `ssh.pending_file`       | `HEADPIT_PENDING_FILE`                 | Optional file with Headscale `SSH check pending` lines    |
| `ssh.decisions_file`     | `HEADPIT_DECISIONS_FILE`               | Optional file keeping decisions across restarts           |
| `grants.dir`             | `HEADPIT_GRANTS_DIR`                   | Optional directory for `<host>.json` root grants          |
| `grants.settings_file`   | `HEADPIT_GRANTS_SETTINGS_FILE`         | Optional settings JSON (`hosts`, `max_minutes`)           |

## Authentication

headpit has no login of its own: it takes the person from a header that an authenticating proxy
sets, and optionally their groups from another. Any proxy that authenticates every request and
overwrites those headers works, as long as its user names fit headpit's (letters, digits and
`._@+-`, [above](#security-model)); these are the settings for common ones.

| Proxy                                  | `user_header`          | `groups_header`      | `groups_separator` |
| -------------------------------------- | ---------------------- | -------------------- | ------------------ |
| Authelia (nginx `auth_request`, Caddy) | `Remote-User`          | `Remote-Groups`      | `,`                |
| Authentik (proxy outpost)              | `X-authentik-username` | `X-authentik-groups` | `\|`               |
| oauth2-proxy (`--pass-user-headers`)   | `X-Forwarded-User`     | `X-Forwarded-Groups` | `,`                |
| Tailscale Serve                        | `Tailscale-User-Login` | (none)               |                    |

- **The proxy must set the headers on every request**, replacing what the visitor sent; with
  nginx's `auth_request`, take them from the authentication answer (`auth_request_set`) and
  `proxy_set_header` them. A header the proxy does not set is the visitor's to forge.
- **Who may use headpit** is the proxy's rule first. `auth.required_groups` (any one of them) and
  `auth.required_users` repeat the check inside headpit, so a wider rule at the proxy does not open
  it. A proxy that names no groups (Tailscale Serve) uses `required_users`.
- **A group header sent once per group** (as oauth2-proxy can) is read in full, as is one header
  with a separator.
- **The display name** (`auth.name_header`, Authelia's `Remote-Name`) should come from the proxy
  too, or be cleared there: it is only shown, but a visitor's own would be shown to them. With
  `name_header: "-"` headpit shows the user name only.
- **Signing out** is the proxy's: set `sign_out_url` to its logout with a way back, for Authelia
  `https://auth.example.org/logout?rd=https%3A%2F%2Fmesh.example.org%2Fadmin%2F`.
- A proxy that sends a signed token instead (Cloudflare Access, Pomerium's JWT) needs a proxy in
  front that turns it into headers: headpit does not verify tokens.

Example for Authelia behind nginx:

```nginx
location ^~ /admin {
  auth_request /internal/authelia/authz;
  auth_request_set $user $upstream_http_remote_user;
  auth_request_set $groups $upstream_http_remote_groups;
  auth_request_set $name $upstream_http_remote_name;
  proxy_set_header Remote-User $user;
  proxy_set_header Remote-Groups $groups;
  proxy_set_header Remote-Name $name;
  proxy_set_header Remote-Email "";
  proxy_pass http://unix:/run/headpit.sock:;
}
```

```yaml
sign_out_url: https://auth.example.org/logout?rd=https%3A%2F%2Fmesh.example.org%2Fadmin%2F
auth:
  user_header: Remote-User
  name_header: Remote-Name
  groups_header: Remote-Groups
  required_groups: [admins]
```

## Root grants

Headscale's policy decides which accounts a Tailscale SSH session may use. headpit can hand out
root on one host for a limited time without editing that policy itself: it writes a grant file,
and a policy generator of yours (a script that renders the policy and reloads Headscale) adds a
rule for root on that host while the grant lasts. Every session still waits for an approval when
the rule uses `check`.

- `grants.settings_file` is read, never written: the hosts that may get a grant and the longest
  grant in minutes (default 120), e.g. `{"hosts": ["web", "db"], "max_minutes": 60}`.
- `grants.dir` holds one file per host, `<host>.json`, written atomically:
  `{"until": 1767225600, "by": "alice"}` (`until` in Unix seconds, `by` the person who granted it).
  Revoking deletes the file; an expired file counts as no grant.
- The generator watches the directory (e.g. a systemd `.path` unit), renders the policy, and does
  so again when a grant expires.

## Running

Validate a configuration file and its referenced credentials before starting:

```sh
headpit check -config /etc/headpit/config.yml
headpit serve -config /etc/headpit/config.yml
```

With `listen: systemd`, start the socket, which starts `headpit` on the first request:
`systemctl enable --now headpit.socket`.

The container image listens on loopback unless told otherwise: run it with
`HEADPIT_LISTEN=0.0.0.0:3380` and `HEADPIT_TRUSTED_PROXIES` set to the proxy's address.

## Licence

Licensed under the [GNU General Public License v3.0 or later](LICENSE).
