# Installation (clean host, container)

This is the complete path from an empty Linux host to a working, TLS-fronted bridge that an MCP client can use. The admin UI is a single-page app (Nuxt) served by the same process as the API, at the same URLs as before. Commands marked "verified" or described as observed were run against an image of this repository; most of them were first run on the earlier Express-based image, and the ones re-run on the Nuxt image are listed under "Automated check of this procedure". Anything not exercised is marked.

## 1. Prerequisites

| Need | Notes |
|---|---|
| Linux host, 1 vCPU / 512 MB is enough for one mailbox | Any distribution that runs Docker. |
| Docker Engine with the Compose v2 plugin (`docker compose version`) | The image is built on the host: it needs outbound internet for `npm`, Go modules and `apt` during `docker build`. Tested with Docker 29. |
| `openssl` and `git` | To generate secrets and fetch the source. |
| A DNS name pointing at the host, ports 80 and 443 open | For TLS. The name becomes `BASE_URL`. |
| Outbound TCP to your mail server's IMAPS port (993) | TLS only; there is no plaintext fallback. |
| An IMAP account (host, port, user, password or app password) | Password login only (XOAUTH2 is on the backlog). |

## 2. Get the code

```bash
git clone <this repo> imap2mcp && cd imap2mcp
```

Do **not** run `docker compose build` yet: Compose refuses to even parse `docker-compose.yml` until `.env` (step 3) defines `BASE_URL` and `SESSION_SECRET` (`required variable BASE_URL is missing a value`). The image is built in step 4 with `docker compose up -d --build`.

The image runs as the non-root user `node` (uid 1000), keeps `dumb-init` as PID 1, contains the built web UI and server (`.output/`), the Go sidecar and the audit export CLI, and has a Docker `HEALTHCHECK` against `/healthz`. The process listens on `0.0.0.0:$PORT` (default 3000).

## 3. Provision secrets and configuration

The **master key** encrypts mailbox passwords. It lives in a file outside the image and outside `data/`, so a copy of the database alone is useless.

```bash
mkdir -p secrets data
openssl rand -hex 32 > secrets/imap2mcp_key
chmod 600 secrets/imap2mcp_key
```

The container user (uid 1000) must be able to read the key and write `data/`. If you are logged in as uid 1000 (check with `id -u`) you are done; otherwise:

```bash
sudo chown 1000:1000 secrets/imap2mcp_key data
```

(An unreadable key shows up as `FATAL: Cannot read ENCRYPTION_KEY_FILE ... EACCES`; see TROUBLESHOOTING.)

**Back the key up now, through a different channel than the database** (password manager or secret store). Without it, stored mailbox passwords cannot be recovered (RECOVERY.md, "Lost master key").

Create `.env` next to `docker-compose.yml` (Compose reads it automatically):

```bash
cp .env.example .env
sed -i "s#^BASE_URL=.*#BASE_URL=https://mcp.example.com#" .env                      # your public https URL
sed -i "s#^SESSION_SECRET=.*#SESSION_SECRET=$(openssl rand -hex 32)#" .env
chmod 600 .env
```

`BASE_URL` decides the OAuth issuer and the token audience (`${BASE_URL}/mcp`). Choose it once; changing it later invalidates every issued token. With an `https://` URL the session cookie is `Secure`, HSTS is sent and exactly one proxy hop is trusted (step 5).

Other settings (`REGISTRATION_MODE`, `ALLOW_PRIVATE_HOSTS`, `LOG_LEVEL`, `AUDIT_*`, ...) are described in `docs/OPERATIONS.md`. If your mail server is on a private address (LAN, VPN), list its exact host name in `ALLOW_PRIVATE_HOSTS`.

## 4. Build, start and check health

```bash
docker compose up -d --build                          # first build takes a few minutes (compiles the Go sidecar and builds the web UI)
docker compose ps                                     # STATUS becomes "Up ... (healthy)" within ~30 s
curl -s http://127.0.0.1:3000/healthz                 # {"status":"ok"}
curl -s http://127.0.0.1:3000/readyz                  # {"status":"ok","checks":{"db":"ok","key":"ok","sidecar":"ok","migrations":"ok"}}
```

(`HOST_PORT` in `.env` changes the published port; the compose file binds it to `127.0.0.1` only.)

- `/healthz` is liveness: the process is serving.
- `/readyz` is readiness: database readable, master key loads and decrypts a real stored secret when one exists, sidecar answers a ping, all migrations applied. `503` with the failing check set to `"fail"` otherwise. Both endpoints are unauthenticated, rate limited (120 requests per minute per client IP), uncached, and contain no host names, ids or secrets.

## 5. TLS and reverse proxy

Do not expose port 3000 directly. Put a TLS-terminating proxy in front and point it at `127.0.0.1:3000`. Ready-made examples:

- `deploy/Caddyfile.example` (Caddy 2; automatic certificates). Validated with `caddy validate`.
- `deploy/nginx.conf.example` (nginx; bring your own certificate, for example from certbot). Syntax-checked with `nginx -t` and exercised with a request through nginx 1.30 over HTTP/2: `/healthz`, OAuth metadata with `https://` URLs, and `/mcp` answering 401 without a token.

Requirements the examples already meet; keep them if you write your own:

1. Forward `X-Forwarded-For` and `X-Forwarded-Proto` and **overwrite** any client-supplied values. The app trusts exactly one hop (the last `X-Forwarded-For` entry) when `BASE_URL` is https; with more proxies in a chain the client IP seen by the rate limiters would be wrong.
2. Do not buffer responses and allow long reads: MCP over Streamable HTTP may answer with `text/event-stream`. The examples set `flush_interval -1` (Caddy) and `proxy_buffering off` plus a 1 h read timeout (nginx).
3. Keep the host name equal to the host in `BASE_URL`.
4. Do not override `Cache-Control`. The app serves the content-hashed web UI files under `/_nuxt/` with `public, max-age=31536000, immutable` (observed on the image) and marks the HTML shell and the JSON API `no-store`; compressing (gzip/zstd) at the proxy is fine and the examples do it.

Reload the proxy with its usual command (`sudo systemctl reload caddy` or `sudo nginx -t && sudo systemctl reload nginx`; not exercised here), then check from outside:

```bash
curl -s https://mcp.example.com/readyz
curl -s https://mcp.example.com/.well-known/oauth-authorization-server | head -c 200   # URLs start with https://
```

### Trying the proxy locally (no public DNS)

To rehearse the TLS setup on your own machine, use `https://localhost:8443` as `BASE_URL` (set it in `.env` and run `docker compose up -d`) and a Caddy that listens on that name and port with its internal CA. Caddy must reach the published port of the bridge, so either run it on the host network or point it at the host's published port:

```
# Caddyfile.local
localhost:8443 {
	tls internal
	reverse_proxy 127.0.0.1:3000 {      # use your HOST_PORT
		flush_interval -1
	}
}
```

```bash
docker run -d --rm --name caddy-local --network host -v "$PWD/Caddyfile.local:/etc/caddy/Caddyfile:ro" caddy:2
curl -k https://localhost:8443/readyz                       # -k: the internal CA is not trusted by your system
docker exec caddy-local cat /data/caddy/pki/authorities/local/root.crt > caddy-root.crt
curl --cacert caddy-root.crt https://localhost:8443/healthz  # verified without -k
```

Expect a certificate warning in the browser (and `curl` exit code 60 without `-k`) until you trust that root certificate. The host part of `BASE_URL` must match the Caddy site name, and the port must be the one Caddy listens on (8443 here); otherwise OAuth issuer and redirects point to the wrong place. This was run with Caddy 2 on Linux (`--network host` does not work the same on Docker Desktop for macOS/Windows; publish the port there and use `host.docker.internal` as upstream, not exercised here). Stop it with `docker rm -f caddy-local`.

## 6. First-run bootstrap

On the first start without an admin the log shows a one-time token:

```bash
docker compose logs imap-bridge | grep -A1 "bootstrap token"
```

Open `https://mcp.example.com/setup`, paste the token and choose the admin password (at least 12 characters). After that `/setup` returns 404 permanently; there is no reset route (see RECOVERY.md for the offline procedure). To pick the token yourself, set `ADMIN_BOOTSTRAP_TOKEN` (at least 32 characters) in `.env` before the first start and remove it afterwards. Treat the first-run log as sensitive until setup is done.

Sign in at `/login`. `GET /` redirects to the dashboard (`/dashboard`), which sends you to `/login` (or to `/setup` before the first admin exists) when you are not signed in.

## 7. Add a mailbox

1. **Mailboxes -> Add mailbox**: label, IMAP host, TLS port (usually 993), username, password (use an app password if your provider requires one).
2. On the mailbox page press **Test connection**. A success shows the server's folders.
3. Pick the **Drafts folder** and **Save Drafts folder**. `create_draft` only ever writes there; without it, draft grants are disabled.

After saving, the mailbox page shows the connection status **unknown**. It stays that way until the bridge has actually connected (first successful tool call or connection test); it is not an error. The admin session is a sealed (encrypted and signed) cookie, so a restart or a recreated container does not sign you out; it ends after 24 hours, on logout (which signs out every browser), when the owner password is reset, or when `SESSION_SECRET` changes (OAuth tokens are unaffected by any of this).

If the test says the host resolves to a private address, add the exact host name to `ALLOW_PRIVATE_HOSTS` in `.env` and apply it with `docker compose up -d`.

> **`docker compose restart` does not re-read `.env`.** It restarts the existing container with the environment it was created with. After any change to `.env` (or `docker-compose.override.yml`) run `docker compose up -d`, which recreates the container when the configuration changed. (Verified: with `LOG_LEVEL` changed in `.env`, the container still reported the old value after `restart` and the new one after `up -d`.)

If the test reports a certificate error, the server certificate must be valid for that host name. For a private CA, create `docker-compose.override.yml` next to `docker-compose.yml` (Compose merges it automatically) and put your CA certificate (PEM, may contain several certificates) at `certs/private-ca.pem`:

```yaml
# docker-compose.override.yml
services:
  imap-bridge:
    volumes:
      - ./certs/private-ca.pem:/etc/ssl/private-ca.pem:ro
    environment:
      NODE_EXTRA_CA_CERTS: /etc/ssl/private-ca.pem      # Node TLS: connection test, writes, and sidecar reads via the TLS relay (default)
      SIDECAR_EXTRA_CA_FILE: /etc/ssl/private-ca.pem    # Go sidecar TLS, used only with IMAP_TLS_RELAY=off
```

```bash
chmod 644 certs/private-ca.pem      # must be readable by uid 1000 inside the container
docker compose config               # check the merged result
docker compose up -d
```

The sidecar refuses to start if `SIDECAR_EXTRA_CA_FILE` does not contain a valid PEM certificate (log: `SIDECAR_EXTRA_CA_FILE contains no certificates`; `/readyz` shows `sidecar: fail`), so use the real CA file, not a placeholder. Verified: the merged config shows both variables and the mount, and the container starts healthy with a valid PEM; a handshake against a server using that CA was not exercised. Certificate validation cannot be switched off.

## 8. Connect an MCP client (OAuth)

Point the client at `https://mcp.example.com/mcp`. It must support MCP authorization (OAuth 2.1, PKCE S256, public client); see `docs/CLIENTS.md` for what has been verified and what has not.

- `REGISTRATION_MODE=dynamic` (default): the client registers itself, which creates an inert record with no access.
- `REGISTRATION_MODE=admin`: create the client under **Clients -> Add client** and give its `client_id` to the client.

On first connection the client sends you to `/oauth/authorize`. Log in if asked, then tick, per mailbox, what this client may do (read, draft, organize) and approve. Afterwards refine the rules per folder and operation under **Clients -> your client**, revoke grants or tokens at any time (effective on the next call).

Verify the whole chain end to end, for example with your client's own connector UI: `list_mailboxes` returns the mailbox (note its `id`) and `list_folders` with `{"mailbox": "<id>"}` returns its folders.

The seven tools and their arguments (the mailbox is always the `id` from `list_mailboxes`, not its label):

| Tool | Arguments |
|---|---|
| `list_mailboxes` | none |
| `list_folders` | `mailbox` |
| `search_messages` | `mailbox`, `folder`; optional `text`, `from`, `to`, `subject`, `since`, `before` (`YYYY-MM-DD`), `unseen`, `flagged`, `limit` (1-50), `cursor` |
| `read_message` | `ref`; optional `include` (`["headers"]`, `["body"]` or both). A message with only an HTML body comes back as plain text (`convertedFrom: "text/html"`); `html: "raw"` returns the markup instead. With the body, `attachments` lists `part`, `filename`, `contentType`, approximate `size` |
| `get_attachment` | `ref`, `part` (from `read_message` attachments). Returns metadata, then the file: images inline, text types as text, other types (PDF, Office) as a base64 resource. Max 10 MB |
| `create_draft` | `mailbox`, `subject`, `body`; optional `to[]`, `cc[]`, `inReplyTo` |
| `move_message` | `ref`, `destination` (folder name) |
| `set_flags` | `refs[]` (1-25), optional `add[]`, `remove[]` |

`ref` is the object `{"mailbox", "folder", "uidValidity", "uid"}` exactly as returned by `search_messages`, `create_draft` or `move_message`. A minimal command-line OAuth + PKCE walk-through, for testing without a client, is in `docs/CLIENTS.md` ("Trying it with curl").

## 9. Operate

- Logs: `docker compose logs -f imap-bridge` (JSON lines).
- Access audit: **Audit log** in the admin UI, or `docker compose exec imap-bridge node dist/audit/cli.js --format csv`.
- Stop/restart gracefully: `docker compose stop` / `docker compose restart` (waits up to 20 s; exit code 0). `restart` keeps the old environment; after editing `.env` use `docker compose up -d`.
- Upgrade: `docs/UPGRADING.md`. Problems: `docs/TROUBLESHOOTING.md`, `docs/RECOVERY.md`.

## Automated check of this procedure

`npm run smoke` (`scripts/smoke.sh`) builds the image and runs it against a TLS fake IMAP server, covering health endpoints, bootstrap, OAuth plus an MCP tool call, restart persistence, the upgrade path with a pre-migration backup, a failing migration, and missing/wrong key behavior. It prints `SKIP: ...` and exits 0 if Docker is unavailable. It does not cover the reverse proxy or a public DNS/TLS setup.

On the Nuxt-based image these checks were run and passed (10 of 10): public `no-store` health endpoints, non-root start and the image `HEALTHCHECK`, the web UI shell and its hashed assets with the security headers, health rate limiting, `/setup` plus mailbox plus OAuth plus an MCP tool call through the JSON API, graceful stop and restart persistence, wrong key (503 on `/readyz`, recovery by re-entering the password), missing/malformed key refusing to start, the upgrade path with a mode-0600 pre-migration backup and a failing migration leaving the database untouched. Also run by hand on that image: the audit export CLI (`node dist/audit/cli.js`, against an empty migrated database) and `require('better-sqlite3')` from the working directory (what the manual-backup and owner-reset commands in UPGRADING.md and RECOVERY.md use). The rest of this page (reverse proxy, TLS rehearsal, private CA override, real MCP clients) was not re-run for the Nuxt release.
