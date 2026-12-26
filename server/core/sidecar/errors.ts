/** JSON-RPC error codes of the sidecar contract (docs/DESIGN_V1.md, "Sidecar RPC"). */
export const RPC_AUTH = -32001;
export const RPC_UNKNOWN_MAILBOX = -32002;
export const RPC_STALE_REFERENCE = -32010;
export const RPC_UPSTREAM = -32020;
export const RPC_TIMEOUT = -32030;
export const RPC_RESPONSE_TOO_LARGE = -32040;

/**
 * Structured class of an upstream failure, sent as the JSON-RPC error's `data.kind` (sidecar engine.Kind*).
 * The sidecar decides it from the IMAP response code and its own sentinel errors; the message text is the mail
 * server's and can echo client-supplied names, so it is never classified.
 */
export const SIDECAR_ERROR_KINDS = [
  "AUTH_FAILED", "LOGIN_REFUSED", "NOT_FOUND", "QUOTA_EXCEEDED", "FOLDER_UNAVAILABLE", "PROTOCOL_ERROR",
] as const;
export type SidecarErrorKind = (typeof SIDECAR_ERROR_KINDS)[number];

export function parseSidecarErrorKind(v: unknown): SidecarErrorKind | undefined {
  return (SIDECAR_ERROR_KINDS as readonly unknown[]).includes(v) ? (v as SidecarErrorKind) : undefined;
}

/** The sidecar answered with a JSON-RPC error. `message` is already redacted by the sidecar; never add secrets. */
export class SidecarRpcError extends Error {
  constructor(readonly code: number, message: string, readonly kind?: SidecarErrorKind) {
    super(message);
    this.name = "SidecarRpcError";
  }
}

/** The sidecar reported the mail server rejected this mailbox's credentials (the sidecar's own latch). */
export function isSidecarAuthFailure(e: unknown): boolean {
  return e instanceof SidecarRpcError && e.code === RPC_UPSTREAM && e.kind === "AUTH_FAILED";
}

/** The sidecar could not be reached / is not running / dropped the connection. */
export class SidecarUnavailableError extends Error {
  constructor(message = "Sidecar is unavailable") {
    super(message);
    this.name = "SidecarUnavailableError";
  }
}

/** No response within the client-side deadline. */
export class SidecarTimeoutError extends Error {
  constructor(readonly method: string) {
    super(`Sidecar call ${method} timed out`);
    this.name = "SidecarTimeoutError";
  }
}
