import { getMailboxCredentials } from "../imap/mailboxes.js";
import { assertHostAllowed } from "../imap/ssrf.js";
import { TlsRelay } from "./tlsRelay.js";
import { Supervisor, type SupervisorOptions } from "./supervisor.js";
import { RPC_UNKNOWN_MAILBOX, RPC_UPSTREAM, SidecarRpcError } from "./errors.js";
import { log } from "../log.js";
import { credFingerprint, activeFingerprintKey } from "../credFingerprint.js";
import type { SidecarStatus, StatusSource } from "./status.js";

export interface OpenParams {
  mailboxId: string; host: string; ip: string; port: number; servername: string; user: string; pass: string;
}

/** Resolves credentials + SSRF-vetted IP for a mailbox. Default uses the real stores; tests inject a fake. */
export type OpenParamsProvider = (mailboxId: string) => Promise<OpenParams>;

export const defaultOpenParams: OpenParamsProvider = async (mailboxId) => {
  const c = getMailboxCredentials(mailboxId);
  const addrs = await assertHostAllowed(c.host); // same SSRF policy + DNS pinning as the v0 direct path
  return { mailboxId, host: c.host, ip: addrs[0], port: c.port, servername: c.host, user: c.user, pass: c.password };
};

export interface SidecarServiceOptions extends SupervisorOptions {
  openParams?: OpenParamsProvider;
  /** How long to wait for a restarting sidecar before failing a call. */
  readyWaitMs?: number;
  /** Re-send credentials to the sidecar after this long (picks up admin password edits). */
  reopenAfterMs?: number;
  /** Unix socket of the Node TLS relay for the sidecar's upstream connections; omitted = the sidecar dials TLS itself. */
  tlsRelaySocket?: string;
}

/**
 * The Node-side facade used by MCP tools: supervised process + authenticated client +
 * lazy `open` of mailboxes (re-`open` after restart or on -32002, retrying the call once).
 */
export class SidecarService implements StatusSource {
  readonly supervisor: Supervisor;
  private readonly relay: TlsRelay | null;
  private opened = new Map<string, { gen: number; at: number }>();
  private opening = new Map<string, Promise<void>>();
  /** Mailboxes whose last `open` was refused for bad credentials: the sidecar has no session for them but reports auth_failed. */
  private authRejected = new Set<string>();
  /** Mailboxes whose credentials are being replaced (count of concurrent replacements): the relay refuses their dials. */
  private replacing = new Map<string, number>();
  private readonly openParams: OpenParamsProvider;
  private readonly readyWaitMs: number;
  private readonly reopenAfterMs: number;

  constructor(opts: SidecarServiceOptions) {
    this.supervisor = new Supervisor(opts);
    this.relay = opts.tlsRelaySocket
      ? new TlsRelay({
        socketPath: opts.tlsRelaySocket,
        getSecret: () => this.supervisor.currentSecret(),
        target: (id) => {
          // A session opened with the old credentials must not dial the new target: the relay takes its destination from the DB row.
          if (this.replacing.has(id)) throw new Error("mailbox credentials are being replaced");
          const c = getMailboxCredentials(id); // user and password are not used here
          return { host: c.host, port: c.port };
        },
      })
      : null;
    this.openParams = opts.openParams ?? defaultOpenParams;
    this.readyWaitMs = opts.readyWaitMs ?? 5_000;
    this.reopenAfterMs = opts.reopenAfterMs ?? 5 * 60_000;
  }

  /** The relay listens before the sidecar spawns, so the first upstream dial finds it. */
  async start(): Promise<void> {
    await this.relay?.start();
    return this.supervisor.start();
  }
  async stop(): Promise<void> {
    this.opened.clear();
    await this.supervisor.stop();
    await this.relay?.stop();
  }

  private async ready(): Promise<void> {
    if (this.supervisor.state !== "ready") await this.supervisor.whenReady(this.readyWaitMs);
  }

  /** Non-mailbox RPC (ping, stats). */
  async call<T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    await this.ready();
    return this.supervisor.client.call<T>(method, params);
  }

  private ensureOpen(mailboxId: string, force = false): Promise<void> {
    const gen = this.supervisor.generation;
    const o = this.opened.get(mailboxId);
    if (!force && o && o.gen === gen && Date.now() - o.at < this.reopenAfterMs) return Promise.resolve();
    let p = this.opening.get(mailboxId);
    if (!p) {
      p = (async () => {
        const params = await this.openParams(mailboxId);
        log.info("cred fingerprint", { where: "sidecar-open", mailboxId, ...credFingerprint(this.supervisor.fingerprintKey() ?? activeFingerprintKey(), params.user, params.pass) });
        try {
          await this.supervisor.client.call("open", { ...params });
        } catch (e) {
          if (e instanceof SidecarRpcError && e.code === RPC_UPSTREAM && /authentication failed/i.test(e.message)) this.authRejected.add(mailboxId);
          throw e;
        }
        this.authRejected.delete(mailboxId);
        this.opened.set(mailboxId, { gen, at: Date.now() });
      })().finally(() => this.opening.delete(mailboxId));
      this.opening.set(mailboxId, p);
    }
    return p;
  }

  /** Mailbox-scoped RPC. Opens lazily; on -32002 re-opens and retries exactly once. */
  async callMailbox<T = unknown>(mailboxId: string, method: string, params: Record<string, unknown> = {}): Promise<T> {
    await this.ready();
    // The sidecar answered "authentication failed" for this mailbox earlier. The Node layer short-circuits
    // calls while its own auth_failed latch is set (tools answer AUTH_FAILED without reaching us), so a call
    // arriving here means the operator pressed Retry or edited the credentials: lift the sidecar's latch and
    // re-open with the stored credentials. At most one login attempt per such call, never a loop.
    if (this.authRejected.has(mailboxId)) await this.retryMailbox(mailboxId);
    await this.ensureOpen(mailboxId);
    const run = () => this.supervisor.client.call<T>(method, { ...params, mailboxId });
    try {
      return await run();
    } catch (e) {
      if (e instanceof SidecarRpcError && e.code === RPC_UPSTREAM && /authentication failed/i.test(e.message)) this.authRejected.add(mailboxId);
      if (e instanceof SidecarRpcError && e.code === RPC_UNKNOWN_MAILBOX) {
        this.opened.delete(mailboxId);
        await this.ensureOpen(mailboxId, true);
        return await run();
      }
      throw e;
    }
  }

  /** Mark cached data stale after a Node-side write. Best effort: an unknown/unreachable sidecar has nothing stale. */
  async invalidate(mailboxId: string, folder?: string): Promise<void> {
    try {
      await this.ready();
      await this.supervisor.client.call("invalidate", folder === undefined ? { mailboxId } : { mailboxId, folder }, 5_000);
    } catch (e) {
      void e;
      // Failure to invalidate must not fail an already-executed write; the sidecar reconciles within SYNC_RECONCILE_SECS.
    }
  }

  /** Mailboxes opened in the current sidecar process, plus those whose open was rejected for bad credentials. */
  trackedMailboxIds(): string[] {
    const gen = this.supervisor.generation;
    const ids = new Set<string>(this.authRejected);
    for (const [id, o] of this.opened) if (o.gen === gen) ids.add(id);
    return [...ids];
  }

  /** The sidecar's view of one mailbox's connection (`status` RPC). Does not open the mailbox. */
  async status(mailboxId: string): Promise<SidecarStatus> {
    await this.ready();
    return this.supervisor.client.call<SidecarStatus>("status", { mailboxId }, 5_000);
  }

  /**
   * Clear the sidecar's auth-failure latch for a mailbox (after an admin edited the credentials or pressed
   * "Retry") and make the next call re-`open` it with the current stored credentials. Throws if the sidecar is unreachable.
   */
  async retryMailbox(mailboxId: string): Promise<void> {
    await this.ready();
    await this.supervisor.client.call("retry", { mailboxId }, 5_000);
    this.authRejected.delete(mailboxId);
    this.opened.delete(mailboxId);
  }

  /**
   * Forget a mailbox in the sidecar (deleted / credentials changed): its in-memory password, watchers and cache, and
   * any pending retry. The next call re-opens it lazily with the stored credentials. Never throws; a sidecar that is
   * down holds nothing to forget.
   */
  async closeMailbox(mailboxId: string): Promise<void> {
    // An `open` already in flight carries the old credentials: let it land so the close below removes it.
    await this.opening.get(mailboxId)?.catch(() => {});
    this.opened.delete(mailboxId);
    this.authRejected.delete(mailboxId);
    try { await this.call("close", { mailboxId }); }
    catch (e) { log.warn("sidecar close failed", { mailboxId, err: e }); }
  }

  /**
   * Replace a mailbox's credentials/target: `apply` changes the stored row. The sidecar is closed before (no watcher
   * or retry can redial with the old password) and after (drops a session a concurrent call opened with the old row in
   * between), and the TLS relay refuses the mailbox's dials for the whole time, so the old password cannot be sent to
   * the new target even if a dial is still in flight.
   */
  async reconfigureMailbox(mailboxId: string, apply: () => void): Promise<void> {
    this.replacing.set(mailboxId, (this.replacing.get(mailboxId) ?? 0) + 1);
    try {
      await this.closeMailbox(mailboxId);
      apply();
      await this.closeMailbox(mailboxId);
    } finally {
      const n = (this.replacing.get(mailboxId) ?? 1) - 1;
      if (n > 0) this.replacing.set(mailboxId, n); else this.replacing.delete(mailboxId);
    }
  }
}
