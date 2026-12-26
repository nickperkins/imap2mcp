/**
 * Turns an HTML mail body into readable plain text for an agent: no markup, styles or scripts; block elements,
 * table rows and list items on their own lines; table cells separated by " | "; links as "text <url>".
 * Best effort on purpose: mail HTML is often broken, so this is a tolerant scanner, not a parser.
 */

const DROP = new Set(["head", "style", "script", "title", "noscript", "template", "svg", "xml"]);
const BLOCK = new Set([
  "address", "article", "aside", "blockquote", "center", "dd", "div", "dl", "dt", "fieldset", "figcaption", "figure",
  "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "main", "nav", "ol", "p", "pre", "section",
  "table", "tbody", "thead", "tfoot", "ul", "body", "html",
]);

const NAMED: Record<string, string> = {
  amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", ensp: " ", emsp: " ", thinsp: " ", zwnj: "", zwj: "",
  shy: "", euro: "€", pound: "£", yen: "¥", cent: "¢", copy: "©", reg: "®", trade: "™", deg: "°", plusmn: "±",
  times: "×", divide: "÷", middot: "·", bull: "•", hellip: "…", ndash: "–", mdash: "—", lsquo: "‘", rsquo: "’",
  sbquo: "‚", ldquo: "“", rdquo: "”", bdquo: "„", laquo: "«", raquo: "»", sect: "§", para: "¶", micro: "µ",
  auml: "ä", ouml: "ö", uuml: "ü", Auml: "Ä", Ouml: "Ö", Uuml: "Ü", szlig: "ß", eacute: "é", egrave: "è",
  agrave: "à", aacute: "á", ccedil: "ç", ntilde: "ñ", oslash: "ø", aring: "å", iexcl: "¡", iquest: "¿",
  frac12: "½", frac14: "¼", frac34: "¾", sup2: "²", sup3: "³", larr: "←", rarr: "→", uarr: "↑", darr: "↓",
};

export function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z][a-z0-9]*);?/gi, (m, e: string) => {
    if (e[0] === "#") {
      const n = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      if (n === 160) return " ";
      return Number.isFinite(n) && n > 0 && n <= 0x10ffff && (n < 0xd800 || n > 0xdfff) ? String.fromCodePoint(n) : m;
    }
    return NAMED[e] ?? NAMED[e.toLowerCase()] ?? m;
  });
}

function attr(attrs: string, name: string): string | undefined {
  const m = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i").exec(attrs);
  return m ? decodeEntities(m[1] ?? m[2] ?? m[3] ?? "").trim() : undefined;
}

/**
 * Output buffer that only ever touches its tail. Mail HTML is attacker-controlled and up to 1 MiB, so nothing here may
 * rescan the accumulated text per tag: trailing-space state is tracked on push, and stripping pops chunks.
 */
class Out {
  private parts: string[] = [];
  length = 0;
  /** Trailing run of " " and the last character before it ("" when nothing but spaces so far). */
  spaces = 0;
  lastNs = "";

  push(s: string): void {
    if (!s) return;
    this.parts.push(s);
    this.length += s.length;
    let i = s.length;
    while (i > 0 && s.charCodeAt(i - 1) === 32) i--;
    if (i === 0) this.spaces += s.length;
    else { this.spaces = s.length - i; this.lastNs = s[i - 1]!; }
  }

  /** Removes trailing characters contained in `chars`. */
  stripEnd(chars: string): void {
    while (this.parts.length) {
      const p = this.parts[this.parts.length - 1]!;
      let i = p.length;
      while (i > 0 && chars.includes(p[i - 1]!)) i--;
      this.length -= p.length - i;
      if (i === 0) { this.parts.pop(); continue; }
      if (i < p.length) this.parts[this.parts.length - 1] = p.slice(0, i);
      break;
    }
    const p = this.parts[this.parts.length - 1];
    this.spaces = 0;
    this.lastNs = p ? p[p.length - 1]! : "";
  }

  /** Number of trailing "\n", counting at most `limit`. */
  trailingNewlines(limit: number): number {
    let n = 0;
    for (let k = this.parts.length - 1; k >= 0 && n < limit; k--) {
      const p = this.parts[k]!;
      let i = p.length;
      while (i > 0 && n < limit && p.charCodeAt(i - 1) === 10) { i--; n++; }
      if (i > 0) break;
    }
    return n;
  }

  /** Text from offset `start` to the end. */
  tail(start: number): string {
    let need = this.length - start;
    if (need <= 0) return "";
    const got: string[] = [];
    for (let k = this.parts.length - 1; k >= 0 && need > 0; k--) {
      const p = this.parts[k]!;
      got.push(need >= p.length ? p : p.slice(p.length - need));
      need -= p.length;
    }
    return got.reverse().join("");
  }

  toString(): string {
    return this.parts.join("");
  }
}

/** Trims one output line: trailing blanks, then leading " | " cells and trailing " |" cells left by empty table cells. */
function cleanLine(l: string): string {
  let s = 0;
  let e = l.length;
  while (e > 0 && (l.charCodeAt(e - 1) === 32 || l.charCodeAt(e - 1) === 9)) e--;
  while (e - s >= 3 && l.startsWith(" | ", s)) s += 3;
  while (e - s >= 2 && l.charCodeAt(e - 1) === 124 && l.charCodeAt(e - 2) === 32) e -= 2;
  return s === 0 && e === l.length ? l : l.slice(s, e);
}

const isAlpha = (c: number) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
const isNameChar = (c: number) => isAlpha(c) || (c >= 48 && c <= 58) || c === 45; // digits, ":" and "-"

/** First element of the sorted `arr` that is >= x, or -1. */
function firstAtLeast(arr: number[], x: number): number {
  let lo = 0;
  let hi = arr.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (arr[mid]! < x) lo = mid + 1; else hi = mid;
  }
  return lo < arr.length ? arr[lo]! : -1;
}

interface Token {
  end: number;
  /** Undefined for comments, doctype, CDATA and processing instructions. */
  name?: string;
  close?: boolean;
  attrs?: string;
}

/**
 * Linear-time tokenizer. A start tag runs to the first ">" outside quotes; an unmatched quote or a missing ">" means
 * the "<" is plain text. Positions of ">", '"' and "'" are indexed once so every lookup is a binary search, and the
 * outcome of walking from a given position is memoised, so unclosed-quote inputs cannot be rescanned per "<".
 */
class Tokenizer {
  private gts: number[] | undefined;
  private dqs: number[] = [];
  private sqs: number[] = [];
  private memo = new Map<number, number>();

  private readonly html: string;

  constructor(html: string) {
    this.html = html;
  }

  private index(): number[] {
    if (this.gts) return this.gts;
    const gts: number[] = [];
    const h = this.html;
    for (let i = 0; i < h.length; i++) {
      const c = h.charCodeAt(i);
      if (c === 62) gts.push(i);
      else if (c === 34) this.dqs.push(i);
      else if (c === 39) this.sqs.push(i);
    }
    return (this.gts = gts);
  }

  /** Index of the ">" ending a start tag whose attributes begin at j, or -1. */
  private tagEnd(j: number): number {
    const gts = this.index();
    const path: number[] = [];
    let res: number;
    for (;;) {
      const known = this.memo.get(j);
      if (known !== undefined) { res = known; break; }
      path.push(j);
      const g = firstAtLeast(gts, j);
      if (g < 0) { res = -1; break; }
      const d = firstAtLeast(this.dqs, j);
      const s = firstAtLeast(this.sqs, j);
      const q = d < 0 ? s : s < 0 ? d : Math.min(d, s);
      if (q < 0 || g < q) { res = g; break; }
      const c = firstAtLeast(q === d ? this.dqs : this.sqs, q + 1);
      if (c < 0) { res = -1; break; }
      j = c + 1;
    }
    for (const p of path) this.memo.set(p, res);
    return res;
  }

  /** Token starting at the "<" at index i, or null when that "<" is plain text. */
  next(i: number): Token | null {
    const h = this.html;
    const c = h.charCodeAt(i + 1);
    if (c === 33) { // <!
      if (h.startsWith("<!--", i)) {
        const e = h.indexOf("-->", i + 4);
        return { end: e < 0 ? h.length : e + 3 };
      }
      if (h.startsWith("<![CDATA[", i)) {
        const e = h.indexOf("]]>", i + 9);
        return { end: e < 0 ? h.length : e + 3 };
      }
      const g = firstAtLeast(this.index(), i + 2);
      return g < 0 ? null : { end: g + 1 };
    }
    if (c === 63) { // <?
      const g = firstAtLeast(this.index(), i + 2);
      return g < 0 ? null : { end: g + 1 };
    }
    const close = c === 47;
    const p = close ? i + 2 : i + 1;
    if (!isAlpha(h.charCodeAt(p))) return null;
    let q = p + 1;
    while (isNameChar(h.charCodeAt(q))) q++;
    const g = this.tagEnd(q);
    if (g < 0) return null;
    return { end: g + 1, close, name: h.slice(p, q), attrs: h.slice(q, g) };
  }
}

export function htmlToText(html: string): string {
  const out = new Out();
  let pre = 0;
  const links: { href: string; start: number }[] = [];
  // Link-label comparison copies text; bound the total so nested anchors cannot make it quadratic.
  let labelBudget = 4 * html.length + 65536;
  const nl = (n = 1) => {
    out.stripEnd(" \t");
    const have = out.trailingNewlines(n);
    if (out.length && have < n) out.push("\n".repeat(n - have));
  };
  const text = (t: string) => {
    let s = decodeEntities(t);
    if (!pre) {
      s = s.replace(/[\s\u00a0]+/g, " ");
      if (s.startsWith(" ") && (out.length === 0 || out.spaces > 0 || /[\s|]/.test(out.lastNs))) s = s.slice(1);
    }
    out.push(s);
  };

  const tk = new Tokenizer(html);
  let last = 0;
  let i = 0;
  while ((i = html.indexOf("<", i)) !== -1) {
    const m = tk.next(i);
    if (!m) { i++; continue; }
    if (i > last) text(html.slice(last, i));
    last = i = m.end;
    if (m.name === undefined) continue; // comment, doctype, CDATA, processing instruction
    const close = m.close === true;
    const tag = m.name.toLowerCase();
    const attrs = m.attrs ?? "";

    if (!close && DROP.has(tag) && !/\/\s*$/.test(attrs)) {
      const end = new RegExp(`</${tag}\\s*>`, "ig");
      end.lastIndex = last;
      const e = end.exec(html);
      last = e ? end.lastIndex : html.length;
      i = last;
      continue;
    }
    if (tag === "br") { if (pre) out.push("\n"); else { out.stripEnd(" "); out.push("\n"); } continue; }
    if (tag === "hr") { nl(); out.push("---"); nl(); continue; }
    if (tag === "img") { continue; }
    if (tag === "pre") { nl(2); pre += close ? -1 : 1; if (pre < 0) pre = 0; continue; }
    if (tag === "li") { nl(); if (!close) out.push("- "); continue; }
    if (tag === "tr") { nl(); continue; }
    if (tag === "td" || tag === "th") {
      // Appends " | " unless the text, ignoring trailing spaces, is empty or ends in a newline or pipe.
      if (!close && out.lastNs !== "" && out.lastNs !== "\n" && out.lastNs !== "|") { out.stripEnd(" "); out.push(" | "); }
      continue;
    }
    if (tag === "a") {
      if (!close) {
        const href = attr(attrs, "href");
        if (href && /^https?:\/\//i.test(href)) links.push({ href, start: out.length });
        else links.push({ href: "", start: out.length });
      } else {
        const l = links.pop();
        if (l?.href) {
          const raw = out.length - l.start;
          const checked = raw <= labelBudget;
          const label = checked ? out.tail(l.start).trim() : "";
          if (checked) labelBudget -= raw;
          if (!checked || (label !== l.href && label.replace(/^https?:\/\//i, "") !== l.href.replace(/^https?:\/\//i, "").replace(/\/$/, ""))) {
            out.stripEnd(" ");
            out.push((label || !checked ? " " : "") + `<${l.href}>`);
          }
        }
      }
      continue;
    }
    if (/^h[1-6]$/.test(tag) || tag === "p" || tag === "blockquote" || tag === "table") { nl(2); continue; }
    if (BLOCK.has(tag)) { nl(); continue; }
  }
  if (last < html.length) text(html.slice(last));

  return out
    .toString()
    .split("\n")
    .map(cleanLine)
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}
