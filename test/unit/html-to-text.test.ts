import { describe, it, expect } from "vitest";
import { htmlToText, decodeEntities } from "../../server/core/mcp/htmlToText.js";

describe("htmlToText", () => {
  it("drops head, style, script and comments", () => {
    const html = `<!DOCTYPE html><html><head><title>T</title><style>p{color:red}</style></head>
      <body><!-- tracking --><script>alert(1)</script><p>Hallo</p></body></html>`;
    expect(htmlToText(html)).toBe("Hallo");
  });

  it("puts block elements and <br> on their own lines and collapses whitespace", () => {
    expect(htmlToText("<div>Eins\n   zwei</div><p>drei<br>vier</p><h1>Fünf</h1>")).toBe("Eins zwei\n\ndrei\nvier\n\nFünf");
  });

  it("renders table rows as lines and cells separated by pipes", () => {
    const html = `<table><tr><th>Posten</th><th>Betrag</th></tr>
      <tr><td>Strom</td><td></td><td>123,45&nbsp;&euro;</td></tr></table>`;
    expect(htmlToText(html)).toBe("Posten | Betrag\nStrom | 123,45 €");
  });

  it("keeps http links as <url> after the label, skips duplicates and non-http links", () => {
    expect(htmlToText('<a href="https://x.example/r?a=1&amp;b=2">Rechnung</a>')).toBe("Rechnung <https://x.example/r?a=1&b=2>");
    expect(htmlToText('<a href="https://x.example">https://x.example</a>')).toBe("https://x.example");
    expect(htmlToText('<a href="mailto:a@b.example">schreiben</a>')).toBe("schreiben");
  });

  it("lists items and keeps <pre> whitespace", () => {
    expect(htmlToText("<ul><li>a</li><li>b</li></ul><pre>x  y\n  z</pre>")).toBe("- a\n- b\n\nx  y\n  z");
  });

  it("decodes named and numeric entities", () => {
    expect(decodeEntities("&auml;&#246;&#xFC; &lt;&gt; &amp;amp; &unknown;")).toBe("äöü <> &amp; &unknown;");
  });

  it("tolerates broken markup", () => {
    expect(htmlToText("<p>offen <b>fett<p>weiter <style>nie zu")).toBe("offen fett\n\nweiter");
  });

  it("handles comments, CDATA, <!…>, <?…> and quoted attributes containing >", () => {
    expect(htmlToText("a<!-- x > y -->b<![CDATA[ c > d ]]>e<!DOCTYPE html>f<?xml v?>g")).toBe("abefg");
    expect(htmlToText('<p title="a > b" data-x=\'<i>\'>Text</p>')).toBe("Text");
    expect(htmlToText("x<!-- offen <p>y")).toBe("x");
  });

  it("treats a '<' without a complete tag as text", () => {
    expect(htmlToText("1 < 2 und <a href='x>y")).toBe("1 < 2 und <a href='x>y");
    expect(htmlToText("<p>a <b c")).toBe("a <b c");
  });

  it("collapses nested anchors and keeps differing link labels", () => {
    expect(htmlToText('<a href="https://a.example"><a href="https://b.example">x</a></a>')).toBe("x <https://b.example> <https://a.example>");
  });
});

describe("htmlToText on adversarial input", () => {
  const timed = (html: string) => {
    const t0 = performance.now();
    const out = htmlToText(html);
    return { out, ms: performance.now() - t0 };
  };
  const BOUND_MS = 2000;

  it("does not go quadratic on unclosed tags", () => {
    const { ms } = timed("<a".repeat(512 * 1024));
    expect(ms).toBeLessThan(BOUND_MS);
  });

  it("does not go quadratic on long pipe runs", () => {
    const { out, ms } = timed(" |".repeat(500000) + "x");
    expect(ms).toBeLessThan(BOUND_MS);
    expect(out.endsWith("x")).toBe(true);
  });

  it("does not go quadratic on many block tags and text", () => {
    const { ms } = timed("<p>x".repeat(200000) + "<div>".repeat(100000) + "<td>y".repeat(100000));
    expect(ms).toBeLessThan(BOUND_MS);
  });

  it("does not go quadratic on unterminated comments, CDATA and declarations", () => {
    expect(timed("<!--".repeat(250000)).ms).toBeLessThan(BOUND_MS);
    expect(timed("<![CDATA[".repeat(100000)).ms).toBeLessThan(BOUND_MS);
    expect(timed("<!x".repeat(300000)).ms).toBeLessThan(BOUND_MS);
    expect(timed("<?x".repeat(300000)).ms).toBeLessThan(BOUND_MS);
  });

  it("does not go quadratic on unclosed quoted attributes", () => {
    expect(timed("<a x=\"".repeat(150000)).ms).toBeLessThan(BOUND_MS);
    expect(timed("<a x='\"".repeat(150000) + ">").ms).toBeLessThan(BOUND_MS);
    expect(timed("<a \"".repeat(200000) + "'>").ms).toBeLessThan(BOUND_MS);
    expect(timed("<a x=\"1\" y='2".repeat(60000) + ">").ms).toBeLessThan(BOUND_MS);
  });

  it("does not go quadratic on whitespace runs and nested anchors", () => {
    expect(timed("<pre>a" + " ".repeat(900000) + "b</pre>").ms).toBeLessThan(BOUND_MS);
    expect(timed("<pre>" + " ".repeat(300000) + "<td>".repeat(50000)).ms).toBeLessThan(BOUND_MS);
    expect(timed('<a href="https://x.example">'.repeat(15000) + "text ".repeat(20000) + "</a>".repeat(15000)).ms).toBeLessThan(BOUND_MS);
  });
});
