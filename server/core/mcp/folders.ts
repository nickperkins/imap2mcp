import { getBackend, type FolderInfo } from "./backend.js";

/**
 * Client-supplied folder names are resolved to an exact entry of the server's folder list BEFORE policy is evaluated:
 * rules are written against real folder paths, and IMAP treats INBOX case-insensitively (RFC 3501 §5.1), so "inbox"
 * must be judged (and sent to the server) as "INBOX". A name that is not in the list resolves to nothing; callers
 * answer it exactly like a denied folder and never pass it to the mail server.
 */

const NOT_SELECTABLE = new Set(["\\noselect", "\\nonexistent"]);

export function selectable(f: FolderInfo): boolean {
  return !f.flags.some((x) => NOT_SELECTABLE.has(x.toLowerCase()));
}

/** How long a mailbox's folder list is trusted. Folder changes made elsewhere show up after this at the latest. */
export const FOLDER_CACHE_TTL_MS = 30_000;
/** An unknown name refreshes a cached list at most this often, so probing with made-up names costs one LIST per interval. */
export const FOLDER_REFRESH_MIN_MS = 5_000;

interface Entry { at: number; folders: FolderInfo[] }
const cache = new Map<string, Entry>();
const inflight = new Map<string, Promise<Entry>>();

function fetchList(mailbox: string): Promise<Entry> {
  let p = inflight.get(mailbox);
  if (!p) {
    p = getBackend().listFolders(mailbox)
      .then((all) => {
        const e = { at: Date.now(), folders: all.filter(selectable) };
        cache.set(mailbox, e);
        return e;
      })
      .finally(() => inflight.delete(mailbox));
    inflight.set(mailbox, p);
  }
  return p;
}

async function currentList(mailbox: string): Promise<Entry> {
  const e = cache.get(mailbox);
  return e && Date.now() - e.at < FOLDER_CACHE_TTL_MS ? e : fetchList(mailbox);
}

/** Pure lookup in a folder list: exact path first, else INBOX (any case) or INBOX<delimiter>… mapped onto the server's INBOX path. */
export function matchFolder(folders: readonly FolderInfo[], name: string): FolderInfo | undefined {
  const exact = folders.find((f) => f.path === name);
  if (exact || name.length < 5 || name.slice(0, 5).toLowerCase() !== "inbox") return exact;
  const inbox = folders.find((f) => f.path.toUpperCase() === "INBOX");
  if (!inbox) return undefined;
  const rest = name.slice(5);
  if (rest === "") return inbox;
  if (!inbox.delimiter || !rest.startsWith(inbox.delimiter)) return undefined;
  const target = inbox.path + rest;
  return folders.find((f) => f.path === target);
}

/** The selectable folder `name` refers to, or undefined when the server has no such folder. */
export async function resolveFolder(mailbox: string, name: string): Promise<FolderInfo | undefined> {
  if (typeof name !== "string" || name === "") return undefined;
  let e = await currentList(mailbox);
  let hit = matchFolder(e.folders, name);
  if (!hit && Date.now() - e.at >= FOLDER_REFRESH_MIN_MS) { // maybe created since the list was cached
    e = await fetchList(mailbox);
    hit = matchFolder(e.folders, name);
  }
  return hit;
}

/**
 * A configured (not client-supplied) folder such as the Drafts folder, which may not exist yet: the listed entry when
 * there is one, else the name as configured with the hierarchy delimiter the server's other folders use.
 */
export async function resolveConfiguredFolder(mailbox: string, name: string): Promise<FolderInfo> {
  const e = await currentList(mailbox);
  return matchFolder(e.folders, name) ?? { path: name, delimiter: e.folders.find((f) => f.delimiter)?.delimiter ?? null, flags: [] };
}

/** Delimiter lookup by path for a fetched folder list (for filterAllowedFolders). */
export function delimiterLookup(folders: readonly FolderInfo[]): (path: string) => string | null {
  const m = new Map(folders.map((f) => [f.path, f.delimiter]));
  return (path) => m.get(path) ?? null;
}
