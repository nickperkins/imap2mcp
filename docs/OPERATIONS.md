# Operations

Step-by-step installation: `docs/INSTALL.md`. Upgrades and rollback: `docs/UPGRADING.md`. Symptoms: `docs/TROUBLESHOOTING.md`. Recovery: `docs/RECOVERY.md`.

## Deployment checklist

1. Run behind an HTTPS reverse proxy; set `BASE_URL` to the public https URL. The MCP resource (token audience) is `${BASE_URL}/mcp`; changing `BASE_URL` later invalidates every issued token (audience mismatch) and clients must re-authorize.
2. Create the master key outside the data directory and outside the image:
   ```bash
   openssl rand -hex 32 > secrets/imap2mcp_key && chmod 600 secrets/imap2mcp_key
   ```
   `docker-compose.yml` mounts it as a secret at `/run/secrets/imap2mcp_key` and sets `ENCRYPTION_KEY_FILE`. The file may contain 64 hex characters or a base64 32-byte key.
3. Set `SESSION_SECRET` (>= 32 characters) via your secret mechanism.
4. Make `data/` writable by uid 1000 (the container user) and persistent; the key file must be readable by uid 1000.
5. Start, read the bootstrap token from the log, finish `/setup` straight away.
6. Decide `REGISTRATION_MODE`: `dynamic` lets any client that can reach the server create an inert client record (it gets no access until you consent); `admin` removes that surface and you create clients in the UI.
7. If your mail server lives on a private address, list its exact host name in `ALLOW_PRIVATE_HOSTS`. IP literals are matched literally, so list `10.0.0.5` if you use that form.

## Environment variables

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `BASE_URL` | yes (production) | `http://localhost:3000` | Public URL. OAuth issuer; MCP resource/audience is `${BASE_URL}/mcp`. `https` enables `Secure` cookies, HSTS and trusts one proxy hop. |
| `ENCRYPTION_KEY_FILE` | one of the two | none | Path of a file holding the 32-byte master key (64 hex chars or base64). Preferred. |
| `ENCRYPTION_KEY` | one of the two | none | The same key inline (64 hex chars). Leaks into process listings; avoid. |
| `SESSION_SECRET` | yes (or `SESSION_SECRET_FILE`) | none | Seals (encrypts and signs) the admin session cookie, at least 32 characters. Changing it signs every admin out. |
| `SESSION_SECRET_FILE` | alternative | none | Path of a file holding the session secret (trimmed; same 32-character minimum). Used only when `SESSION_SECRET` is unset. Suited to Docker/Kubernetes secrets. |
| `DATA_DIR` | no | `./data` (`/app/data` in the image) | `bridge.db` (+WAL), `backups/`, `sidecar.sock`. |
| `PORT` | no | `3000` | Listen port inside the process/container (Nitro reads `PORT`; do not also set `NITRO_PORT`, which would win over it and diverge from the health check). |
| `HOST` | no | `0.0.0.0` (set by the image) | Listen address of the Nitro server (`NITRO_HOST` wins if set). |
| `HOST_PORT` | no (compose) | `3000` | Port published on `127.0.0.1` by `docker-compose.yml`. |
| `REGISTRATION_MODE` | no | `dynamic` | `dynamic` (RFC 7591, grants nothing) or `admin` (clients created in the UI only). |
| `DCR_ALLOWED_REDIRECT_URIS` | no | unset (any valid URI) | Comma list of exact redirect URIs that dynamic registration accepts, e.g. `https://claude.ai/api/mcp/auth_callback`. Other URIs are refused with `invalid_redirect_uri`. Without it, anyone can register a client with their own redirect URI and a name like "Claude", and send you the consent link. Entries must be valid redirect URIs (https, or http on localhost, no fragment) or the process exits at startup. Has no effect in `admin` mode. |
| `ALLOW_PRIVATE_HOSTS` | no | empty | Comma list of mailbox host names allowed to resolve to private/loopback addresses (exact match). |
| `ADMIN_BOOTSTRAP_TOKEN` | no | random, printed on first run | Fixed one-time `/setup` token, at least 32 characters (shorter values fail startup). Unset it after setup. |
| `CORS_ORIGIN` | no | reflect | CORS origin for `/mcp` and the OAuth machine endpoints (never with credentials). |
| `LOG_LEVEL` | no | `info` | `debug`, `info`, `warn`, `error`. JSON lines on stdout; secrets redacted centrally. |
| `AUDIT_FAIL_MODE` | no | `closed` | `closed`: a tool call fails with `UNAVAILABLE` if its audit row cannot be written. `open`: log to stderr and continue (unaudited). |
| `AUDIT_RETENTION_DAYS` | no | `90` | Audit rows older than this are pruned at startup and every 24 h; `0` keeps them forever. |
| `SIDECAR_BIN` | no | `sidecar/bin/sidecar` | Sidecar binary path. |
| `SIDECAR_DISABLED` | no | off | `1`/`true`: v0 direct IMAP read path; debugging only. `/readyz` then reports `sidecar: disabled`. |
| `IMAP_TLS_RELAY` | no | on | Node terminates IMAP TLS for the sidecar over `DATA_DIR/tls-relay.sock`, so every IMAP connection uses Node's trust store. `0`/`false`/`off`/`no`: the sidecar dials and validates TLS itself (Go stack, system roots + `SIDECAR_EXTRA_CA_FILE`). |
| `SIDECAR_EXTRA_CA_FILE` | no | none | Extra CA bundle for IMAP TLS in the sidecar. Only consulted when `IMAP_TLS_RELAY` is off; still checked at start, so it must be a valid PEM or the sidecar exits. Pair with `NODE_EXTRA_CA_CERTS`. |
| `SYNC_RECONCILE_SECS` | no | `30` | Interval of the sidecar's UID/flag reconciliation. |
| `IDLE_RENEW_SECS` | no | `1500` | IMAP IDLE is renewed this often (providers drop IDLE at about 29-30 min). |
| `IDLE_POLL_SECS` | no | `60` | Polling interval for servers without IDLE. |
| `SIDECAR_FOLDER_IDLE_SECS` | no | `3600` | How long the sidecar keeps a folder's IDLE watch open after its last use before releasing it. |
| `SIDECAR_AUTOSYNC_SECS` | no | sidecar default | Background sync interval; see `docs/DESIGN_V1.md`. |
| `RECONNECT_INITIAL_MS`, `RECONNECT_MAX_MS`, `RECONNECT_HEALTHY_MS` | no | `1000`, `60000`, `30000` | Reconnect backoff bounds (`min(60s, 1s*2^n)` with full jitter) and the healthy period that resets it. For tests only. |
| `NODE_EXTRA_CA_CERTS` | no | none | Node's own extra CA file (private CA for IMAP TLS). Covers the connection test, writes and, with `IMAP_TLS_RELAY` on (the default), all sidecar reads. Set it together with `SIDECAR_EXTRA_CA_FILE`; with Docker via a `docker-compose.override.yml` (INSTALL.md section 7). |

The compose file forwards the variables it names (see `.env.example`); to set others, add them under `environment:` in a `docker-compose.override.yml`. The sidecar does not inherit the full environment, only the variables the bridge passes on explicitly.

## Web UI and sessions

The admin UI is a single-page app (Nuxt, built into the image) served by the same process as the API, at `/login`, `/dashboard`, `/audit`, `/setup`, `/mailboxes/*`, `/clients/*` and `/oauth/authorize`; `GET /` redirects to `/dashboard`. It talks to a JSON API under `/api`. The admin session is a sealed cookie (`imap2mcp.sid`: encrypted and signed with `SESSION_SECRET`, `HttpOnly`, `SameSite=Lax`, `Secure` when `BASE_URL` is https, 24 h), so there is no server-side session store and a restart does not sign anyone out. Every state-changing `/api` request must be JSON and carry the per-session `X-CSRF-Token` header; the UI does this for you. Logging out signs the admin out everywhere: it bumps a counter in the database that every session cookie carries, so copied cookies stop working immediately and stay dead across restarts. Resetting the owner password (RECOVERY.md) and changing `SESSION_SECRET` also end every session.

## Health endpoints

| Endpoint | Meaning | Response |
|---|---|---|
| `GET /healthz` | Liveness: the process is serving. | `200 {"status":"ok"}` |
| `GET /readyz` | Readiness: DB readable; master key loads, round-trips a test vector and decrypts a stored mailbox secret if one exists (detects a wrong key); sidecar answers a ping (or is disabled); all migrations applied. | `200`/`503 {"status":"ok"\|"fail","checks":{"db","key","sidecar","migrations"}}` |

Unauthenticated, rate limited (120 requests per minute per client IP), `Cache-Control: no-store`, no host names, ids, paths or secrets. The Docker image `HEALTHCHECK` and the compose `healthcheck` use `/healthz` only. Use `/readyz` for your monitor or proxy upstream checks. Per-mailbox state (`ok`, `degraded`, `auth_failed`) is visible only in the authenticated admin UI.

## Shutdown

`SIGTERM`/`SIGINT` stop accepting connections, stop the audit pruner, stop the sidecar and the IMAP pool, close SQLite (WAL checkpoint) and exit 0, with a hard 15 s deadline. Compose sets `stop_grace_period: 20s`. An uncaught exception exits non-zero after the same sequence so the supervisor restarts the process; unhandled promise rejections are logged and do not stop it.

## Startup behavior (fail closed)

The process exits with `FATAL: ...` and a non-zero code for: no key configured, unreadable key file, key not 32 bytes hex/base64, all-zero key, the placeholder key from older example files, missing or short `SESSION_SECRET` (or unreadable `SESSION_SECRET_FILE`), invalid `REGISTRATION_MODE`, `BASE_URL` or `DCR_ALLOWED_REDIRECT_URIS`. A syntactically valid but **wrong** key does not stop startup (the admin UI must stay reachable so you can re-enter passwords); instead `/readyz` returns 503 with `"key":"fail"`, every operation on a mailbox whose secret cannot be decrypted fails, and no IMAP login is attempted with garbage. If tools suddenly fail after a redeploy, check `/readyz` and that the same key file is mounted. A database that cannot be opened, or a failed migration, stops startup with a `FATAL` log line and leaves the file untouched.

## Key handling

- Keep the key separate from database backups. A backup that contains both defeats the encryption.
- Back up the key through a different channel than the data (password manager, secret store). Without it, saved mailbox passwords are unrecoverable; you would re-enter them in the UI (OAuth clients, grants and tokens are unaffected because they do not depend on the key).
- Rotation is not implemented in v0. Each stored secret has the form `v1:<keyId>:<iv>:<ciphertext>:<tag>`; `keyId` is the first 8 hex characters of `sha256(key)` and is there to support rotation later. Current workaround: change the key, then re-enter each mailbox password in the UI.

## Backup and restore

SQLite in WAL mode: do not copy only `bridge.db` while running. Take a consistent online snapshot (works while serving) with the command in `docs/UPGRADING.md` ("Manual backup"), or stop the container and copy `bridge.db` with its `-wal`/`-shm` files. Upgrades take an automatic `VACUUM INTO` copy under `DATA_DIR/backups/` before migrating (newest 5 kept).

Restore by putting a backup file at `DATA_DIR/bridge.db` (remove stale `-wal`/`-shm`) with the matching key mounted and starting the server; verify `/readyz` and run **Test connection** on each mailbox. A restore with a different key starts but `/readyz` reports `key: fail` (RECOVERY.md). Restored databases bring back old token rows; revoke tokens in the UI if the backup is older than a revocation you care about. Full procedures: `docs/RECOVERY.md`, `docs/UPGRADING.md`.

Backups and the `backups/` directory contain the access audit (message identifiers are sensitive) and encrypted mailbox passwords: file mode 0600, keep them off shared storage.

## Revoking access

- Remove a single permission: **Clients -> client -> Grants**. Applies to the next tool call, including already issued tokens.
- Kill one token: **Dashboard -> Active tokens -> Revoke**.
- Cut off a client completely: **Dashboard -> Disable** (also revokes its tokens).
- Remove a mailbox: **Mailbox -> Delete** (a confirmation dialog asks you to type the mailbox label). Grants cascade; mail on the server is untouched.
- Rotating the IMAP password at the provider: edit the mailbox and enter the new password (leave empty to keep the old one). Changing host, port or username clears the Drafts folder selection and **requires entering the password again** (the saved password is never sent to a different target; the API answers 400 otherwise). A new password, host, port or username makes the bridge forget the old credentials at once: pooled connections and the sidecar session are closed and the next request reconnects with the new ones. Deleting a mailbox does the same.

Token lifetimes: access 1 hour, refresh 30 days, authorization code 10 minutes. API tokens created in the UI last 7, 30, 90 or 365 days and cannot be renewed, so plan to replace them before they expire. Changing `BASE_URL` invalidates them too.

## Logs and audit

Stdout only: one JSON object per line (`ts`, `level`, `msg`, fields), level via `LOG_LEVEL`. Secrets (bearer tokens, passwords, authorization codes, the master key and `SESSION_SECRET` values) are redacted centrally; tests assert this. The first-run bootstrap token is printed as plain text on purpose, so treat the first-run log as sensitive until setup is complete. Every MCP request has a `requestId` (also the `X-Request-Id` response header, the tool error payload and the audit row).

Every tool attempt (allowed, denied, failed, cached) is recorded in the audit table; browse and download it under **Audit log** in the admin UI or with `docker compose exec imap-bridge node dist/audit/cli.js --format jsonl|csv [--from --to ...]` (a standalone bundle built into the image by `npm run build`; from a source checkout run `npm run build` first, then `npm run audit:export -- --format csv`). Retention: `AUDIT_RETENTION_DAYS`.

## Upgrades

See `docs/UPGRADING.md`: automatic pre-migration backup, failed migrations abort startup without touching the database, roll-forward by default, restore-from-backup for rollback.

## Troubleshooting (short list; see `docs/TROUBLESHOOTING.md`)

| Symptom | Likely cause |
|---|---|
| Container exits immediately with `FATAL: ...` | Missing/invalid key or `SESSION_SECRET`; the message names the variable. |
| `/setup` returns 404 | An admin already exists. There is deliberately no reset route; the offline reset is in `docs/RECOVERY.md`. |
| Connection test: "Host resolves to a private..." | Add the exact host name to `ALLOW_PRIVATE_HOSTS`. |
| Connection test: "TLS certificate validation failed" | The server certificate is not trusted for that host name. Fix the certificate or, for a private CA, mount the CA PEM and set `NODE_EXTRA_CA_CERTS` and `SIDECAR_EXTRA_CA_FILE` to its path (ready-made `docker-compose.override.yml` in INSTALL.md section 7). Validation cannot be turned off. |
| Authentication failed | Wrong password, or the provider needs an app password / IMAP enabled. |
| All tools fail after a redeploy | Wrong or missing master key file (`/readyz` shows `key: fail`), or `BASE_URL` changed (tokens invalid -> 401 and clients re-authorize). |
| Client gets `FORBIDDEN` on everything | No grants for that client, or the token was consented without that capability. Edit grants; for a capability beyond the token's scopes the client must authorize again. |
| `UNKNOWN_OUTCOME` from `create_draft` / `move_message` | A write may or may not have reached the server. Check the Drafts or target folder before retrying; the server never retries writes itself. |
| `STALE_REFERENCE` | The folder's UIDVALIDITY changed. Search again to get fresh references. |
| 429 on login or token endpoint | In-memory rate limit; wait for `Retry-After` or restart the process. Login also has a global limit of 50 failed attempts per 15 minutes across all addresses: after a burst of wrong passwords, even the right password gets 429 until the window passes. Token and revoke requests are limited per registered client (60 per 15 minutes) and per IP (600 per 15 minutes). |
| Mailbox `auth_failed` | Credentials rejected; automatic attempts stopped. Fix at the provider, then **Retry** or edit the password (RECOVERY.md). |
