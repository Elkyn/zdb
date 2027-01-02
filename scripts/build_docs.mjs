#!/usr/bin/env node
/**
 * ZDB Docs Static Generator & Integrity Verifier (Zero Dependencies, Pure Node.js ESM).
 *
 * Usage:
 *   node scripts/build_docs.mjs          # Generate themed HTML pages under docs/specs/
 *   node scripts/build_docs.mjs --check  # Verify specs are up-to-date, links/anchors resolve,
 *                                        # and zero stale/broken API strings exist in docs/README
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");
const DOCS_DIR = path.join(REPO_ROOT, "docs");
const SPECS_DIR = path.join(DOCS_DIR, "specs");

const SPECS = [
  {
    src: "SPEC_CODECS.md",
    out: "codecs.html",
    title: "Binary & Storage Codecs — ZDB Specs",
    shortTitle: "Binary & Storage Codecs",
    badge: "Spec",
    lang: "en",
    description:
      "Canonical ZDB binary wire framing, order-preserving storage key encoding, and FFI ABI codecs.",
  },
  {
    src: "SPEC_SEMANTIC_CONTRACT.md",
    out: "semantic-contract.html",
    title: "Semantic Contract — ZDB Specs",
    shortTitle: "Semantic Contract",
    badge: "Spec",
    lang: "en",
    description:
      "Canonical ZDB Value type system, strict total ordering, absent vs null semantics, boundaries, mutations, and OCC.",
  },
  {
    src: "DEPLOY_TOPOLOGIES.md",
    out: "deploy-topologies.html",
    title: "Deploy Topologies — ZDB Specs",
    shortTitle: "Deploy Topologies",
    badge: "Ops",
    lang: "en",
    description:
      "All five ZDB deployment topologies: Embedded, Single-Node, HA Single-Raft + Gateways, Multi-Raft, and Backup/Restore.",
  },
  {
    src: "BENCHMARKS.md",
    out: "benchmarks.html",
    title: "Benchmarks & Methodology — ZDB Specs",
    shortTitle: "Benchmarks & Methodology",
    badge: "Bench",
    lang: "en",
    description:
      "ZDB equivalent-durability benchmark methodology, 12 embedded workloads, 15 observability metrics, and live-server E2E suite.",
  },
  {
    src: "AUTH_PROVIDERS.md",
    out: "auth-providers.html",
    title: "OIDC Auth Providers — ZDB Specs",
    shortTitle: "OIDC Auth Providers",
    badge: "Auth",
    lang: "en",
    description:
      "Production OIDC JWKS and RLS claim mapping guides for Clerk, Auth0, Supabase Auth, Firebase Auth, and BetterAuth.",
  },
];

const MD_LINK_MAP = new Map(SPECS.map((s) => [s.src.toLowerCase(), s.out]));

const FORBIDDEN_PATTERNS = [
  { regex: /\.getResult\(/g, reason: "Removed/invalid SDK method .getResult() (use .list() or .get())" },
  { regex: /\.includeRef\(/g, reason: "Invalid SDK method .includeRef() (use .include())" },
  { regex: /\.startAfter\(/g, reason: "Invalid SDK method .startAfter() (use .cursor(nextPageCursor))" },
  { regex: /\bZDB_LISTEN\b/g, reason: "Invalid env var ZDB_LISTEN (use --listen / PORT)" },
  { regex: /\bclient\.path\(/g, reason: "Invalid SDK method client.path() (use client.at() / client.doc() / client.collection())" },
  { regex: /\brequest\.auth\.sub\b/g, reason: "Invalid Firestore-style RLS syntax request.auth.sub (use auth.uid)" },
  { regex: /\bexisting\.authorId\b/g, reason: "Invalid RLS root existing.* (use record.*)" },
  { regex: /\.contains\(['"]admin['"]\)/g, reason: "Invalid RLS method call .contains('admin') (use isMember($orgId, ['admin']) or 'admin' in ...)" },
  { regex: /\bctx\.localPayload\b/g, reason: "Invalid conflict context property ctx.localPayload (use ctx.localValue)" },
  { regex: /action:\s*["']retryWith["']/g, reason: "Invalid conflict resolution action 'retryWith' (call ctx.retryWith(...) or action: 'retry')" },
  { regex: /\bZDB_ARCHIVE_PATH_STYLE\b/g, reason: "Unsupported/stale env var ZDB_ARCHIVE_PATH_STYLE" },
  { regex: /\bZDB_METRICS_PATH\b/g, reason: "Unsupported/phantom env var ZDB_METRICS_PATH (/metrics path is fixed)" },
  { regex: /\bZDB_HEALTH_PATH\b/g, reason: "Unsupported/phantom env var ZDB_HEALTH_PATH (/healthz path is fixed)" },
  { regex: /\bZDB_MESSAGE_BUCKETS\b/g, reason: "Deprecated/unused env var ZDB_MESSAGE_BUCKETS" },
  { regex: /--message-buckets\b/g, reason: "Deprecated/unused CLI flag --message-buckets" },
  { regex: /Gateway serves \/ws\b/g, reason: "Stale Gateway route wording (Gateway serves both /ws and /v1/ws)" },
];

const FORBIDDEN_CHECK_FILES = [
  path.join(DOCS_DIR, "index.html"),
  path.join(DOCS_DIR, "docs.html"),
  path.join(REPO_ROOT, "README.md"),
  path.join(SPECS_DIR, "codecs.html"),
  path.join(SPECS_DIR, "semantic-contract.html"),
  path.join(SPECS_DIR, "deploy-topologies.html"),
  path.join(SPECS_DIR, "benchmarks.html"),
  path.join(SPECS_DIR, "auth-providers.html"),
];

// ---------------------------------------------------------------------------
// HTML & Markdown Utilities
// ---------------------------------------------------------------------------

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function decodeBasicHtmlEntities(str) {
  return String(str)
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&");
}

function htmlToDecodedTextPreservingLines(html) {
  const keepNewlines = (s) => s.replace(/[^\n]/g, "");
  let text = String(html)
    .replace(/<!--[\s\S]*?-->/g, keepNewlines)
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, keepNewlines)
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, keepNewlines);
  text = text.replace(/<[^>]+>/g, keepNewlines);
  return decodeBasicHtmlEntities(text);
}

function stripInlineMarkdown(text) {
  return String(text)
    .replace(/`([^`]+)`/g, "$1")
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
    .replace(/\*\*((?:[^*\n]|\*(?!\*))+?)\*\*/g, "$1")
    .replace(/__([^_]+)__/g, "$1")
    .replace(/\*([^*]+)\*/g, "$1")
    .replace(/(^|[^\w])_([^_]+)_(?=[^\w]|$)/g, "$1$2")
    .replace(/~~([^~]+)~~/g, "$1")
    .trim();
}

function makeSlugger() {
  const seen = new Map();
  return (headingText) => {
    const plain = stripInlineMarkdown(headingText)
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "");
    const base = plain || "section";
    const count = seen.get(base) ?? 0;
    seen.set(base, count + 1);
    return count === 0 ? base : `${base}-${count + 1}`;
  };
}

function rewriteMarkdownUrl(rawUrl) {
  const trimmed = rawUrl.trim();
  if (/^(https?:|mailto:|tel:|data:|#)/i.test(trimmed)) {
    return trimmed;
  }
  const hashIdx = trimmed.indexOf("#");
  const urlPath = hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed;
  const fragment = hashIdx >= 0 ? trimmed.slice(hashIdx) : "";
  const cleanedPath = urlPath.replace(/^(\.\.\/)?(docs\/)?(\.\/)?/, "");
  const baseName = path.basename(cleanedPath).toLowerCase();
  const mapped = MD_LINK_MAP.get(baseName);
  if (mapped) {
    return `${mapped}${fragment}`;
  }
  if (baseName === "docs.html" || baseName === "index.html") {
    return `../${baseName}${fragment}`;
  }
  if (baseName === "readme.md") {
    return `../index.html${fragment}`;
  }
  return trimmed;
}

function renderInline(raw) {
  const codePlaceholders = [];
  let text = String(raw).replace(/`([^`]+)`/g, (_m, code) => {
    const idx = codePlaceholders.length;
    codePlaceholders.push(`<code>${escapeHtml(code)}</code>`);
    return `\u0000CODE${idx}\u0000`;
  });

  // Escape raw HTML outside of code spans
  text = escapeHtml(text);

  // Links: [label](url)
  text = text.replace(/\[([^\]]+)\]\(([^)\s]+(?:\s+&quot;[^&]*&quot;)?)\)/g, (_m, label, target) => {
    const rawHref = target.split(/\s+/)[0].replace(/&amp;/g, "&");
    const rewritten = rewriteMarkdownUrl(rawHref);
    const isExternal = /^https?:\/\//i.test(rewritten);
    const extra = isExternal ? ' target="_blank" rel="noopener"' : "";
    return `<a href="${escapeHtml(rewritten)}"${extra}>${label}</a>`;
  });

  // Bold (**text** and __text__)
  text = text.replace(/\*\*((?:[^*\n]|\*(?!\*))+?)\*\*/g, "<strong>$1</strong>");
  text = text.replace(/(^|[^\w])__([^_\n]+?)__(?=[^\w]|$)/g, "$1<strong>$2</strong>");

  // Strikethrough (~~text~~)
  text = text.replace(/~~([^~\n]+?)~~/g, "<del>$1</del>");

  // Italic (*text* and word-bounded _text_)
  text = text.replace(/\*([^*\n]+?)\*/g, "<em>$1</em>");
  text = text.replace(/(^|[^\w])_([^_\n]+?)_(?=[^\w]|$)/g, "$1<em>$2</em>");

  // Restore inline code spans
  text = text.replace(/\u0000CODE(\d+)\u0000/g, (_m, idx) => codePlaceholders[Number(idx)]);

  return text;
}

function splitTableRow(line) {
  let trimmed = line.trim();
  if (trimmed.startsWith("|")) trimmed = trimmed.slice(1);
  if (trimmed.endsWith("|") && !trimmed.endsWith("\\|")) {
    trimmed = trimmed.slice(0, -1);
  }
  const cells = [];
  let cur = "";
  let inCode = false;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === "\\" && i + 1 < trimmed.length && trimmed[i + 1] === "|") {
      cur += "|";
      i += 1;
      continue;
    }
    if (ch === "`") {
      inCode = !inCode;
      cur += ch;
      continue;
    }
    if (ch === "|" && !inCode) {
      cells.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

function isTableSeparator(line) {
  const trimmed = line.trim();
  if (!trimmed.includes("-")) return false;
  const cells = splitTableRow(trimmed);
  if (cells.length === 0) return false;
  return cells.every((c) => /^:?-{3,}:?$/.test(c));
}

function parseTableAlignments(line) {
  return splitTableRow(line).map((c) => {
    const left = c.startsWith(":");
    const right = c.endsWith(":");
    if (left && right) return "center";
    if (right) return "right";
    if (left) return "left";
    return null;
  });
}

function isHeadingLine(line) {
  return /^#{1,4}\s+/.test(line);
}

function isFenceLine(line) {
  return /^`{3,}/.test(line.trim());
}

function isHrLine(line) {
  return /^\s*(?:-\s*-\s*-+|_\s*_\s*_|\*\s*\*\s*\*+)[ \t-*_]*$/.test(line) && !/^\s*[-*+]\s+\S/.test(line);
}

function isBlockquoteLine(line) {
  return /^\s*>/.test(line);
}

function matchListItem(line) {
  const m = /^(\s*)([-*+]|\d+\.)\s+(.*)$/.exec(line);
  if (!m) return null;
  const indent = m[1].replace(/\t/g, "  ").length;
  const tag = /^\d+\.$/.test(m[2]) ? "ol" : "ul";
  return { indent, tag, content: m[3] };
}

function parseMarkdownBlocks(lines, ctx) {
  const out = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Skip blank lines
    if (line.trim() === "") {
      i++;
      continue;
    }

    // Fenced code block
    const fenceMatch = /^(`{3,})([^\s`]*)\s*$/.exec(line.trim());
    if (fenceMatch) {
      const fenceTicks = fenceMatch[1];
      const lang = fenceMatch[2] || "text";
      const codeLines = [];
      i++;
      while (i < lines.length) {
        if (lines[i].trim().startsWith(fenceTicks) && /^`+\s*$/.test(lines[i].trim())) {
          i++;
          break;
        }
        codeLines.push(lines[i]);
        i++;
      }
      const codeText = codeLines.join("\n");
      out.push(
        `<div class="code-wrap">\n` +
          `  <div class="code-head"><span>${escapeHtml(lang)}</span><button class="copy-btn" type="button">Copy</button></div>\n` +
          `  <pre><code>${escapeHtml(codeText)}</code></pre>\n` +
          `</div>`,
      );
      continue;
    }

    // Headings (h1..h4)
    const headingMatch = /^(#{1,4})\s+(.+?)\s*#*\s*$/.exec(line);
    if (headingMatch) {
      const level = headingMatch[1].length;
      const rawText = headingMatch[2].trim();
      const slug = ctx.slugger(rawText);
      const plainText = stripInlineMarkdown(rawText);
      const inlineHtml = renderInline(rawText);
      if (ctx.topLevel) {
        ctx.headings.push({ level, id: slug, text: plainText });
      }
      if (level === 2 && ctx.topLevel) {
        if (ctx.sectionOpen) {
          out.push("</section>");
        }
        out.push(`<section id="${slug}">\n<h2>${inlineHtml}</h2>`);
        ctx.sectionOpen = true;
      } else {
        out.push(`<h${level} id="${slug}">${inlineHtml}</h${level}>`);
      }
      i++;
      continue;
    }

    // Horizontal rule
    if (isHrLine(line)) {
      out.push('<hr style="border:none;border-top:1px solid var(--border);margin:28px 0" />');
      i++;
      continue;
    }

    // GFM Table
    if (line.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const headers = splitTableRow(line);
      const aligns = parseTableAlignments(lines[i + 1]);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].trim() !== "" && lines[i].includes("|")) {
        rows.push(splitTableRow(lines[i]));
        i++;
      }
      const alignAttr = (idx) => (aligns[idx] ? ` style="text-align:${aligns[idx]}"` : "");
      const thead =
        "<thead><tr>" +
        headers.map((h, idx) => `<th${alignAttr(idx)}>${renderInline(h)}</th>`).join("") +
        "</tr></thead>";
      const tbody =
        "<tbody>\n" +
        rows
          .map(
            (r) =>
              "<tr>" +
              headers
                .map((_, idx) => `<td${alignAttr(idx)}>${renderInline(r[idx] ?? "")}</td>`)
                .join("") +
              "</tr>",
          )
          .join("\n") +
        "\n</tbody>";
      out.push(`<div class="table-wrap">\n<table>\n${thead}\n${tbody}\n</table>\n</div>`);
      continue;
    }

    // Blockquote & GitHub Alerts ([!NOTE], [!IMPORTANT], [!WARNING], [!TIP], [!CAUTION])
    if (isBlockquoteLine(line)) {
      const bqLines = [];
      while (i < lines.length && isBlockquoteLine(lines[i])) {
        bqLines.push(lines[i].replace(/^\s*>\s?/, ""));
        i++;
      }
      const firstLine = (bqLines[0] || "").trim();
      const alertMatch = /^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]$/i.exec(firstLine);
      if (alertMatch) {
        const kind = alertMatch[1].toUpperCase();
        const variantClass =
          kind === "NOTE" || kind === "TIP"
            ? "callout cyan"
            : kind === "IMPORTANT"
              ? "callout emerald"
              : "callout";
        const label = kind.charAt(0) + kind.slice(1).toLowerCase();
        const innerHtml = parseMarkdownBlocks(bqLines.slice(1), {
          slugger: ctx.slugger,
          headings: ctx.headings,
          topLevel: false,
          sectionOpen: false,
        });
        out.push(
          `<div class="${variantClass}" role="note">\n` +
            `  <p style="margin:0 0 6px"><strong>${label}</strong></p>\n` +
            `  ${innerHtml}\n` +
            `</div>`,
        );
      } else {
        const innerHtml = parseMarkdownBlocks(bqLines, {
          slugger: ctx.slugger,
          headings: ctx.headings,
          topLevel: false,
          sectionOpen: false,
        });
        out.push(`<blockquote class="callout">\n${innerHtml}\n</blockquote>`);
      }
      continue;
    }

    // Lists (ordered & unordered, with nesting)
    if (matchListItem(line)) {
      const stack = [];
      const chunks = [];

      const closeOne = () => {
        const top = stack.pop();
        if (top.liOpen) chunks.push("</li>");
        chunks.push(`</${top.tag}>`);
      };

      while (i < lines.length) {
        const cur = lines[i];
        if (cur.trim() === "") {
          // Check if next non-blank line continues a list
          let j = i + 1;
          while (j < lines.length && lines[j].trim() === "") j++;
          if (j < lines.length && matchListItem(lines[j])) {
            i = j;
            continue;
          }
          break;
        }
        const item = matchListItem(cur);
        if (item) {
          if (stack.length === 0) {
            chunks.push(`<${item.tag}>`);
            stack.push({ tag: item.tag, indent: item.indent, liOpen: false });
          } else {
            let top = stack[stack.length - 1];
            if (item.indent > top.indent) {
              chunks.push(`<${item.tag}>`);
              stack.push({ tag: item.tag, indent: item.indent, liOpen: false });
            } else {
              while (stack.length > 1 && item.indent < stack[stack.length - 1].indent) {
                closeOne();
              }
              top = stack[stack.length - 1];
              if (top.tag !== item.tag && item.indent === top.indent) {
                closeOne();
                chunks.push(`<${item.tag}>`);
                stack.push({ tag: item.tag, indent: item.indent, liOpen: false });
              } else if (top.liOpen) {
                chunks.push("</li>");
                top.liOpen = false;
              }
            }
          }
          const active = stack[stack.length - 1];
          chunks.push(`<li>${renderInline(item.content)}`);
          active.liOpen = true;
          i++;
          continue;
        }

        // Indented continuation line for current list item
        if (/^\s+\S/.test(cur) && !isFenceLine(cur) && !isHeadingLine(cur) && !isBlockquoteLine(cur)) {
          chunks.push(`<br />${renderInline(cur.trim())}`);
          i++;
          continue;
        }

        break;
      }

      while (stack.length > 0) {
        closeOne();
      }
      out.push(chunks.join("\n"));
      continue;
    }

    // Paragraph
    const paraLines = [];
    while (
      i < lines.length &&
      lines[i].trim() !== "" &&
      !isFenceLine(lines[i]) &&
      !isHeadingLine(lines[i]) &&
      !isHrLine(lines[i]) &&
      !isBlockquoteLine(lines[i]) &&
      !matchListItem(lines[i]) &&
      !(lines[i].includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1]))
    ) {
      paraLines.push(lines[i]);
      i++;
    }
    const paraHtml = paraLines
      .map((l, idx) => {
        const hardBreak = /  $/.test(l);
        const rendered = renderInline(l.trim());
        if (idx < paraLines.length - 1) {
          return hardBreak ? `${rendered}<br />` : `${rendered} `;
        }
        return rendered;
      })
      .join("");
    out.push(`<p>${paraHtml}</p>`);
  }

  return out.join("\n\n");
}

function renderMarkdown(mdSource) {
  const lines = mdSource.replace(/\r\n/g, "\n").split("\n");
  const ctx = {
    slugger: makeSlugger(),
    headings: [],
    topLevel: true,
    sectionOpen: false,
  };
  let html = parseMarkdownBlocks(lines, ctx);
  if (ctx.sectionOpen) {
    html += "\n</section>";
  }
  return { html, headings: ctx.headings };
}

function buildSpecHtml(spec, mdSource) {
  const { html, headings } = renderMarkdown(mdSource);
  const tocItems = headings.filter((h) => h.level === 2 || h.level === 3);

  const sidebarItems = SPECS.map((s) => {
    const active = s.out === spec.out ? ' class="active" aria-current="page"' : "";
    return `          <li><a href="${s.out}"${active}>${escapeHtml(s.shortTitle)}</a></li>`;
  }).join("\n");

  const tocHtml = tocItems
    .map((h, idx) => {
      const active = idx === 0 && h.level === 2 ? ' class="active"' : "";
      const style = h.level === 3 ? ' style="padding-left:20px;font-size:0.78rem"' : "";
      return `      <a href="#${h.id}"${active}${style}>${escapeHtml(h.text)}</a>`;
    })
    .join("\n");

  return `<!DOCTYPE html>
<html lang="${spec.lang}" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(spec.title)}</title>
  <meta name="description" content="${escapeHtml(spec.description)}" />
  <script>
    (() => {
      try {
        const t = localStorage.getItem("zdb-theme");
        if (t === "light" || t === "dark") {
          document.documentElement.setAttribute("data-theme", t);
        } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
          document.documentElement.setAttribute("data-theme", "light");
        }
      } catch {}
    })();
  </script>
  <link rel="icon" type="image/png" sizes="16x16" href="../assets/favicon-16.png" />
  <link rel="icon" type="image/png" sizes="32x32" href="../assets/favicon-32.png" />
  <link rel="stylesheet" href="../assets/style.css" />
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to content</a>
  <header class="site-header">
    <div class="header-inner">
      <div style="display:flex;align-items:center;gap:10px">
        <button id="mobile-menu-toggle" class="icon-btn mobile-menu-btn" type="button" aria-label="Toggle specs navigation" aria-expanded="false" aria-controls="docs-sidebar">☰ Menu</button>
        <a class="brand" href="../index.html">
          <img class="brand-mark" src="../assets/hemefox.png" width="36" height="36" alt="" />
          <span>Hemefox</span>
          <span class="brand-badge">${escapeHtml(spec.badge)}</span>
        </a>
      </div>
      <nav class="nav-links" aria-label="Primary">
        <a href="../index.html">Home</a>
        <a href="../docs.html">Documentation</a>
        <a href="../docs.html#specs" class="active">Specs</a>
      </nav>
      <div class="nav-actions">
        <button id="theme-toggle" class="icon-btn" type="button">☀ Light</button>
      </div>
    </div>
  </header>

  <div class="docs-layout">
    <aside id="docs-sidebar" class="docs-sidebar" aria-label="Specifications Navigation">
      <div class="sidebar-group">
        <div class="sidebar-title">Navigation</div>
        <ul class="sidebar-nav">
          <li><a href="../docs.html">← Back to Documentation</a></li>
          <li><a href="../index.html">Overview Home</a></li>
        </ul>
      </div>

      <div class="sidebar-group">
        <div class="sidebar-title">Technical Specs</div>
        <ul class="sidebar-nav">
${sidebarItems}
        </ul>
      </div>
    </aside>

    <main id="main-content" class="docs-main">
      <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:18px;font-size:0.88rem">
        <a href="../docs.html">← Back to Documentation</a>
        <span class="brand-badge">${escapeHtml(spec.badge)}</span>
      </div>

${html}
    </main>

    <aside class="docs-toc" aria-label="On this page">
      <div class="docs-toc-title">On this page</div>
${tocHtml}
    </aside>
  </div>

  <footer class="site-footer">
    <div class="footer-inner">
      <div><strong>ZDB</strong> — Pure Zig Local-First Real-Time Database</div>
      <div class="footer-links">
        <a href="../index.html">Home</a>
        <a href="../docs.html">Documentation</a>
        <a href="codecs.html">Codecs</a>
        <a href="semantic-contract.html">Semantics</a>
        <a href="deploy-topologies.html">Deploy</a>
        <a href="benchmarks.html">Benchmarks</a>
      </div>
    </div>
  </footer>

  <script src="../assets/app.js"></script>
</body>
</html>
`;
}

// ---------------------------------------------------------------------------
// Build & Check Modes
// ---------------------------------------------------------------------------

function generateSpecs({ write }) {
  const results = [];
  if (write) {
    fs.mkdirSync(SPECS_DIR, { recursive: true });
  }
  for (const spec of SPECS) {
    const srcPath = path.join(DOCS_DIR, spec.src);
    const outPath = path.join(SPECS_DIR, spec.out);
    if (!fs.existsSync(srcPath)) {
      throw new Error(`Missing source Markdown file: ${path.relative(REPO_ROOT, srcPath)}`);
    }
    const md = fs.readFileSync(srcPath, "utf8");
    const expected = buildSpecHtml(spec, md);
    const current = fs.existsSync(outPath) ? fs.readFileSync(outPath, "utf8") : null;
    const upToDate = current === expected;
    if (write && !upToDate) {
      fs.writeFileSync(outPath, expected, "utf8");
    }
    results.push({ spec, srcPath, outPath, upToDate, written: write && !upToDate });
  }
  return results;
}

function collectHtmlFiles() {
  const files = [];
  for (const entry of fs.readdirSync(DOCS_DIR, { withFileTypes: true })) {
    if (entry.isFile() && entry.name.endsWith(".html")) {
      files.push(path.join(DOCS_DIR, entry.name));
    }
  }
  if (fs.existsSync(SPECS_DIR)) {
    for (const entry of fs.readdirSync(SPECS_DIR, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.endsWith(".html")) {
        files.push(path.join(SPECS_DIR, entry.name));
      }
    }
  }
  return files.sort();
}

function stripHtmlNoiseForScan(html) {
  // Remove HTML comments
  let cleaned = html.replace(/<!--[\s\S]*?-->/g, "");
  // Keep <script ...> opening tag attributes (like src="...") while removing inline script body
  cleaned = cleaned.replace(/(<script\b[^>]*>)[\s\S]*?(<\/script>)/gi, "$1$2");
  // Remove inline <style> bodies
  cleaned = cleaned.replace(/(<style\b[^>]*>)[\s\S]*?(<\/style>)/gi, "$1$2");
  return cleaned;
}

function extractIdsFromHtml(html) {
  const cleaned = stripHtmlNoiseForScan(html);
  const ids = new Set();
  const tagRe = /<[a-zA-Z][a-zA-Z0-9-]*\b([^>]*)>/g;
  let m;
  while ((m = tagRe.exec(cleaned)) !== null) {
    const attrs = m[1];
    const idRe = /\bid\s*=\s*(?:"([^"]+)"|'([^']+)')/gi;
    let im;
    while ((im = idRe.exec(attrs)) !== null) {
      ids.add(im[1] ?? im[2]);
    }
  }
  return ids;
}

function extractLinksFromHtml(html) {
  const cleaned = stripHtmlNoiseForScan(html);
  const refs = [];
  const tagRe = /<([a-zA-Z][a-zA-Z0-9-]*)\b([^>]*)>/g;
  let m;
  while ((m = tagRe.exec(cleaned)) !== null) {
    const tag = m[1].toLowerCase();
    const attrs = m[2];
    const attrRe = /\b(href|src)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
    let am;
    while ((am = attrRe.exec(attrs)) !== null) {
      refs.push({
        tag,
        attr: am[1].toLowerCase(),
        url: am[2] ?? am[3] ?? "",
      });
    }
  }
  return refs;
}

function runChecks() {
  const errors = [];

  // 1. Verify generated docs/specs/*.html are up-to-date
  const specResults = generateSpecs({ write: false });
  for (const r of specResults) {
    if (!r.upToDate) {
      const rel = path.relative(REPO_ROOT, r.outPath);
      errors.push(`STALE SPEC: ${rel} is missing or out-of-date with docs/${r.spec.src} — run 'node scripts/build_docs.mjs'`);
    }
  }

  // 2. Scan all docs/*.html and docs/specs/*.html for broken local href/src and #anchors
  const htmlFiles = collectHtmlFiles();
  const idCache = new Map();
  const getIds = (filePath) => {
    const resolved = path.resolve(filePath);
    if (!idCache.has(resolved)) {
      idCache.set(resolved, extractIdsFromHtml(fs.readFileSync(resolved, "utf8")));
    }
    return idCache.get(resolved);
  };

  for (const filePath of htmlFiles) {
    const html = fs.readFileSync(filePath, "utf8");
    // Prime cache
    idCache.set(path.resolve(filePath), extractIdsFromHtml(html));
  }

  for (const filePath of htmlFiles) {
    const relSource = path.relative(REPO_ROOT, filePath);
    const html = fs.readFileSync(filePath, "utf8");
    const refs = extractLinksFromHtml(html);

    for (const ref of refs) {
      const raw = ref.url.trim();
      if (!raw || /^(https?:|mailto:|tel:|data:|javascript:)/i.test(raw)) {
        continue;
      }

      const hashIdx = raw.indexOf("#");
      const rawPathPart = (hashIdx >= 0 ? raw.slice(0, hashIdx) : raw).split("?")[0];
      const rawFragment = hashIdx >= 0 ? raw.slice(hashIdx + 1) : "";

      let targetFile;
      if (rawPathPart === "") {
        targetFile = filePath;
      } else if (rawPathPart.startsWith("/")) {
        targetFile = path.join(DOCS_DIR, rawPathPart.slice(1));
      } else {
        targetFile = path.resolve(path.dirname(filePath), rawPathPart);
      }

      if (fs.existsSync(targetFile) && fs.statSync(targetFile).isDirectory()) {
        targetFile = path.join(targetFile, "index.html");
      }

      if (!fs.existsSync(targetFile)) {
        errors.push(`BROKEN LINK: ${relSource} has ${ref.attr}="${raw}" -> target does not exist (${path.relative(REPO_ROOT, targetFile)})`);
        continue;
      }

      if (rawFragment && targetFile.endsWith(".html")) {
        let decodedFragment = rawFragment;
        try {
          decodedFragment = decodeURIComponent(rawFragment);
        } catch {
          // keep rawFragment if malformed percent-encoding
        }
        const targetIds = getIds(targetFile);
        if (!targetIds.has(decodedFragment)) {
          errors.push(
            `BROKEN ANCHOR: ${relSource} has ${ref.attr}="${raw}" -> id="${decodedFragment}" not found in ${path.relative(REPO_ROOT, targetFile)}`,
          );
        }
      }
    }
  }

  // 3. Forbidden stale/broken API regression guard (strip HTML tags + decode entities first)
  for (const filePath of FORBIDDEN_CHECK_FILES) {
    if (!fs.existsSync(filePath)) continue;
    const rel = path.relative(REPO_ROOT, filePath);
    const raw = fs.readFileSync(filePath, "utf8");
    const scannable = filePath.endsWith(".html") ? htmlToDecodedTextPreservingLines(raw) : raw;
    const lines = scannable.split(/\r?\n/);
    for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
      const line = lines[lineIdx];
      for (const rule of FORBIDDEN_PATTERNS) {
        rule.regex.lastIndex = 0;
        const m = rule.regex.exec(line);
        if (m) {
          errors.push(
            `FORBIDDEN API STRING: ${rel}:${lineIdx + 1} matched "${m[0]}" — ${rule.reason}`,
          );
        }
      }
    }
  }

  // 4. Verify embedded zdb.json in docs/docs.html deep-matches docs/snippets/rls_example.json
  verifyDocsZdbJsonMatchesSnippet(errors);

  // 5. Verify zero duplicate YAML keys in deploy/docker-compose.yml
  verifyNoDuplicateYamlKeys(path.join(REPO_ROOT, "deploy", "docker-compose.yml"), errors);

  // 6. Verify operational reference parity in docs/docs.html, docs/SPEC_SEMANTIC_CONTRACT.md, docs/DEPLOY_TOPOLOGIES.md, and deploy/k8s-core-statefulset.yaml
  verifyDocsHtmlOperationalParity(errors);
  verifySemanticContractParity(errors);
  verifyDeployTopologiesParity(errors);
  verifyK8sStatefulSetSecurityParity(errors);

  return { errors, checkedHtmlCount: htmlFiles.length, checkedSpecCount: specResults.length };
}

function verifyDocsHtmlOperationalParity(errors) {
  const docsHtmlPath = path.join(DOCS_DIR, "docs.html");
  if (!fs.existsSync(docsHtmlPath)) {
    errors.push("MISSING FILE: docs/docs.html not found for operational parity check");
    return;
  }

  const decodedText = htmlToDecodedTextPreservingLines(fs.readFileSync(docsHtmlPath, "utf8"));
  const normalizedText = decodedText.replace(/\s+/g, " ").toLowerCase();
  const requiredTokens = [
    {
      token: "--archive-signing-key-file",
      reason: "Restore/server archive signing key-file CLI flag missing from docs/docs.html",
    },
    {
      token: "--signing-key-file",
      reason: "Restore --signing-key-file alias missing from docs/docs.html",
    },
    {
      token: "ZDB_ARCHIVE_SIGNING_KEY_FILE",
      reason: "ZDB_ARCHIVE_SIGNING_KEY_FILE env var missing from docs/docs.html",
    },
    {
      token: "--allowed-origins",
      reason: "Browser Origin allowlist CLI flag --allowed-origins missing from docs/docs.html",
    },
    {
      token: "ZDB_ALLOWED_ORIGINS",
      reason: "Browser Origin allowlist env var ZDB_ALLOWED_ORIGINS missing from docs/docs.html",
    },
    {
      token: "Object Lock",
      reason: "Archive rollback/freshness Object Lock clarification missing from docs/docs.html",
    },
    {
      token: "post-upgrade",
      reason: "Post-upgrade principal-scoped receipt isolation wording missing from docs/docs.html",
    },
    {
      token: "principal_key",
      reason: "Principal-scoped receipt key tuple missing from docs/docs.html",
    },
    {
      token: "request_hash == null",
      reason: "Pre-upgrade legacy receipt fallback condition (request_hash == null) missing from docs/docs.html",
    },
    {
      token: "IDEMPOTENCY_CONFLICT",
      reason: "SHA-256 request fingerprint IDEMPOTENCY_CONFLICT semantics missing from docs/docs.html",
    },
    {
      token: "before RECEIPT_EXPIRED",
      reason: "Write-RLS-before-RECEIPT_EXPIRED ordering missing from docs/docs.html",
    },
    {
      token: "include_refs",
      reason: "include_refs resource budget documentation missing from docs/docs.html",
    },
    {
      token: "256 distinct canonical targets",
      reason: "include_refs 256-target cap missing from docs/docs.html",
    },
    {
      token: "4 MiB cumulative decoded bytes",
      reason: "include_refs 4 MiB decoded byte cap missing from docs/docs.html",
    },
    {
      token: "4096 bytes",
      reason: "Fulltext 4096-byte query text cap missing from docs/docs.html",
    },
    {
      token: "64",
      reason: "Fulltext 64 unique query tokens cap missing from docs/docs.html",
    },
    {
      token: "4 MiB per view",
      reason: "Class B 4 MiB per-view memory budget missing from docs/docs.html",
    },
    {
      token: "16 MiB per tenant/principal",
      reason: "Class B 16 MiB per-tenant/principal memory budget missing from docs/docs.html",
    },
    {
      token: "128 MiB global",
      reason: "Class B 128 MiB global memory budget missing from docs/docs.html",
    },
    {
      token: "security_revoked",
      reason: "Class B immediate FORCE_RESYNC security_revoked behavior missing from docs/docs.html",
    },
    {
      token: "both /ws and /v1/ws",
      reason: "Gateway /ws and /v1/ws routing parity missing from docs/docs.html",
    },
    {
      token: "single-node, Core, and Gateway",
      reason: "Unified single-node/Core/Gateway /readyz redaction missing from docs/docs.html",
    },
    {
      token: '{"ready":true}',
      reason: 'Minimal {"ready":true} unauthenticated /readyz payload missing from docs/docs.html',
    },
    {
      token: '{"ready":false}',
      reason: 'Minimal {"ready":false} unauthenticated /readyz payload missing from docs/docs.html',
    },
  ];

  for (const req of requiredTokens) {
    if (!normalizedText.includes(req.token.toLowerCase())) {
      errors.push(`HTML PARITY MISSING: docs/docs.html must document "${req.token}" — ${req.reason}`);
    }
  }
}

function verifySemanticContractParity(errors) {
  const specPath = path.join(DOCS_DIR, "SPEC_SEMANTIC_CONTRACT.md");
  if (!fs.existsSync(specPath)) {
    errors.push("MISSING FILE: docs/SPEC_SEMANTIC_CONTRACT.md not found for spec parity check");
    return;
  }

  const normalizedText = fs
    .readFileSync(specPath, "utf8")
    .replace(/[`*]/g, "")
    .replace(/\s+/g, " ")
    .toLowerCase();

  const requiredTokens = [
    {
      token: "(partition_id, principal_key, client_id, mutation_id)",
      reason: "Principal-scoped receipt key tuple missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "request_hash == null",
      reason: "Safe legacy receipt fallback (request_hash == null) missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "IDEMPOTENCY_CONFLICT",
      reason: "SHA-256 request fingerprint IDEMPOTENCY_CONFLICT rule missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "RECEIPT_EXPIRED",
      reason: "RECEIPT_EXPIRED rule missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "Authorization-Before-Expiry Ordering",
      reason: "Write-RLS-before-RECEIPT_EXPIRED ordering missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "include_refs",
      reason: "include_refs budget subsection missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "256 distinct canonical targets",
      reason: "include_refs 256-target cap missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "4 MiB cumulative decoded bytes",
      reason: "include_refs 4 MiB decoded byte cap missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "4096-byte",
      reason: "Fulltext 4096-byte query text cap missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "256-byte",
      reason: "Fulltext 256-byte field name cap missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "64 unique query tokens",
      reason: "Fulltext 64 unique query tokens cap missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "rls_filtered",
      reason: "Residual-RLS rls_filtered isolation missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "authorized_scanned",
      reason: "Residual-RLS authorized_scanned isolation missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "4 MiB per view",
      reason: "Class B 4 MiB per-view memory budget missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "16 MiB per tenant/principal",
      reason: "Class B 16 MiB per-tenant/principal memory budget missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "128 MiB global",
      reason: "Class B 128 MiB global memory budget missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
    {
      token: "security_revoked",
      reason: "Class B security_revoked FORCE_RESYNC rule missing from docs/SPEC_SEMANTIC_CONTRACT.md",
    },
  ];

  for (const req of requiredTokens) {
    if (!normalizedText.includes(req.token.toLowerCase())) {
      errors.push(`SPEC PARITY MISSING: docs/SPEC_SEMANTIC_CONTRACT.md must document "${req.token}" — ${req.reason}`);
    }
  }
}

function verifyDeployTopologiesParity(errors) {
  const deployPath = path.join(DOCS_DIR, "DEPLOY_TOPOLOGIES.md");
  if (!fs.existsSync(deployPath)) {
    errors.push("MISSING FILE: docs/DEPLOY_TOPOLOGIES.md not found for /readyz parity check");
    return;
  }

  const normalizedText = fs
    .readFileSync(deployPath, "utf8")
    .replace(/[`*]/g, "")
    .replace(/\s+/g, " ")
    .toLowerCase();

  const requiredTokens = [
    {
      token: "single-node, Core, and Gateway",
      reason: "Unified single-node/Core/Gateway /readyz redaction missing from docs/DEPLOY_TOPOLOGIES.md",
    },
    {
      token: '{"ready":true}',
      reason: 'Minimal {"ready":true} unauthenticated /readyz payload missing from docs/DEPLOY_TOPOLOGIES.md',
    },
    {
      token: '{"ready":false}',
      reason: 'Minimal {"ready":false} unauthenticated /readyz payload missing from docs/DEPLOY_TOPOLOGIES.md',
    },
  ];

  for (const req of requiredTokens) {
    if (!normalizedText.includes(req.token.toLowerCase())) {
      errors.push(`DEPLOY PARITY MISSING: docs/DEPLOY_TOPOLOGIES.md must document "${req.token}" — ${req.reason}`);
    }
  }
}

function verifyK8sStatefulSetSecurityParity(errors) {
  const k8sPath = path.join(REPO_ROOT, "deploy", "k8s-core-statefulset.yaml");
  if (!fs.existsSync(k8sPath)) {
    errors.push("MISSING FILE: deploy/k8s-core-statefulset.yaml not found for security parity check");
    return;
  }

  const content = fs.readFileSync(k8sPath, "utf8");
  const containersIdx = content.indexOf("containers:");
  if (containersIdx < 0) {
    errors.push("K8S PARITY INVALID: deploy/k8s-core-statefulset.yaml missing containers: block");
    return;
  }
  const podSection = content.slice(0, containersIdx);
  const containerSection = content.slice(containersIdx);

  const podChecks = [
    { token: "runAsNonRoot: true", reason: "Pod securityContext must enforce runAsNonRoot: true" },
    { token: "RuntimeDefault", reason: "Pod securityContext must enforce seccompProfile RuntimeDefault" },
  ];
  for (const req of podChecks) {
    if (!podSection.includes(req.token)) {
      errors.push(`K8S PARITY MISSING (pod): deploy/k8s-core-statefulset.yaml must contain "${req.token}" — ${req.reason}`);
    }
  }

  const containerChecks = [
    { token: "allowPrivilegeEscalation: false", reason: "Container securityContext must disable privilege escalation" },
    { token: "readOnlyRootFilesystem: true", reason: "Container securityContext must enforce read-only root filesystem" },
    { token: "runAsNonRoot: true", reason: "Container securityContext must enforce runAsNonRoot: true" },
    { token: "drop:", reason: "Container securityContext must drop Linux capabilities" },
    { token: "- ALL", reason: "Container securityContext must drop ALL capabilities" },
    { token: "RuntimeDefault", reason: "Container securityContext must enforce seccompProfile RuntimeDefault" },
    { token: "mountPath: /tmp", reason: "Container must mount writable /tmp emptyDir alongside readOnlyRootFilesystem: true" },
    { token: "emptyDir: {}", reason: "Pod must declare writable /tmp emptyDir volume" },
  ];
  for (const req of containerChecks) {
    if (!containerSection.includes(req.token)) {
      errors.push(`K8S PARITY MISSING (container): deploy/k8s-core-statefulset.yaml must contain "${req.token}" — ${req.reason}`);
    }
  }
}

function verifyDocsZdbJsonMatchesSnippet(errors) {
  const docsHtmlPath = path.join(DOCS_DIR, "docs.html");
  const snippetPath = path.join(DOCS_DIR, "snippets", "rls_example.json");
  if (!fs.existsSync(docsHtmlPath)) {
    errors.push("MISSING FILE: docs/docs.html not found for zdb.json drift check");
    return;
  }
  if (!fs.existsSync(snippetPath)) {
    errors.push("MISSING FILE: docs/snippets/rls_example.json not found for zdb.json drift check");
    return;
  }

  const docsHtml = fs.readFileSync(docsHtmlPath, "utf8");
  const blockRe =
    /<div class="code-wrap">\s*<div class="code-head"><span>[^<]*\bzdb\.json\b[^<]*<\/span>[\s\S]*?<\/div>\s*<pre><code[^>]*>([\s\S]*?)<\/code><\/pre>/i;
  const match = blockRe.exec(docsHtml);
  if (!match) {
    errors.push("ZDB.JSON DRIFT: Could not locate the zdb.json <pre><code> block in docs/docs.html");
    return;
  }

  const rawJsonText = decodeBasicHtmlEntities(match[1].replace(/<[^>]+>/g, "")).trim();
  let docsJson;
  try {
    docsJson = JSON.parse(rawJsonText);
  } catch (err) {
    errors.push(`ZDB.JSON DRIFT: Embedded zdb.json in docs/docs.html is invalid JSON: ${err.message}`);
    return;
  }

  let snippetJson;
  try {
    snippetJson = JSON.parse(fs.readFileSync(snippetPath, "utf8"));
  } catch (err) {
    errors.push(`ZDB.JSON DRIFT: docs/snippets/rls_example.json is invalid JSON: ${err.message}`);
    return;
  }

  if (!isDeepStrictEqual(docsJson, snippetJson)) {
    errors.push(
      "ZDB.JSON DRIFT: Embedded zdb.json block in docs/docs.html diverges from docs/snippets/rls_example.json",
    );
  }
}

function verifyNoDuplicateYamlKeys(yamlPath, errors) {
  if (!fs.existsSync(yamlPath)) return;
  const rel = path.relative(REPO_ROOT, yamlPath);
  const lines = fs.readFileSync(yamlPath, "utf8").split(/\r?\n/);

  // Indentation-aware mapping stack: [{ indent, path, keys: Map<string, number>, lastKey }]
  const stack = [];
  // Track list-style `KEY=VAL` entries under `environment:` blocks too
  let envListFrame = null;

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const raw = lines[i];
    // Skip blank lines and full-line comments
    if (/^\s*(?:#.*)?$/.test(raw)) continue;

    const indentMatch = /^(\s*)/.exec(raw);
    const indent = indentMatch ? indentMatch[1].replace(/\t/g, "  ").length : 0;
    const trimmed = raw.slice(indentMatch ? indentMatch[0].length : 0);

    // Close active environment list tracker when indentation dedents
    if (envListFrame && indent <= envListFrame.parentIndent) {
      envListFrame = null;
    }

    // Sequence item line (`- ...`)
    if (/^-\s+/.test(trimmed) || trimmed === "-") {
      while (stack.length > 0 && stack[stack.length - 1].indent >= indent) {
        stack.pop();
      }
      if (envListFrame && indent > envListFrame.parentIndent) {
        const envItem = /^-\s+["']?([A-Za-z_][A-Za-z0-9_]*)=/.exec(trimmed);
        if (envItem) {
          const envKey = envItem[1];
          const firstLine = envListFrame.keys.get(envKey);
          if (firstLine !== undefined) {
            errors.push(
              `DUPLICATE YAML KEY: ${rel}:${lineNo} duplicates "${envListFrame.path}.${envKey}" (first defined at line ${firstLine})`,
            );
          } else {
            envListFrame.keys.set(envKey, lineNo);
          }
        }
      }
      continue;
    }

    // Mapping key line (`key:` or `key: value`)
    const keyMatch = /^([A-Za-z0-9_.-]+|"[^"]+"|'[^']+')\s*:(?:\s|$)/.exec(trimmed);
    if (!keyMatch) continue;

    const key = keyMatch[1].replace(/^['"]|['"]$/g, "");
    while (stack.length > 0 && stack[stack.length - 1].indent > indent) {
      stack.pop();
    }

    if (stack.length === 0 || stack[stack.length - 1].indent < indent) {
      const parent = stack.length > 0 ? stack[stack.length - 1] : null;
      const parentPath = parent
        ? parent.path
          ? `${parent.path}.${parent.lastKey}`
          : parent.lastKey
        : "";
      stack.push({ indent, path: parentPath, keys: new Map(), lastKey: "" });
    }

    const frame = stack[stack.length - 1];
    const fullKey = frame.path ? `${frame.path}.${key}` : key;
    const firstLine = frame.keys.get(key);
    if (firstLine !== undefined) {
      errors.push(
        `DUPLICATE YAML KEY: ${rel}:${lineNo} duplicates key "${fullKey}" (first defined at line ${firstLine})`,
      );
    } else {
      frame.keys.set(key, lineNo);
    }
    frame.lastKey = key;

    if (key === "environment") {
      envListFrame = { parentIndent: indent, path: fullKey, keys: new Map() };
    }
  }
}

function main() {
  const args = new Set(process.argv.slice(2));
  const checkOnly = args.has("--check");

  if (checkOnly) {
    const { errors, checkedHtmlCount, checkedSpecCount } = runChecks();
    if (errors.length > 0) {
      console.error(`Docs verification FAILED (${errors.length} issue${errors.length === 1 ? "" : "s"}):`);
      for (const err of errors) {
        console.error(`  ✗ ${err}`);
      }
      process.exit(1);
    }
    console.log(
      `Docs verification PASSED: ${checkedSpecCount} spec pages up-to-date, ${checkedHtmlCount} HTML files verified (links + anchors + decoded stale-API scan + HTML operational parity), zdb.json matches rls_example.json, k8s-core-statefulset.yaml security parity verified, 0 duplicate docker-compose YAML keys.`,
    );
    return;
  }

  const results = generateSpecs({ write: true });
  for (const r of results) {
    const status = r.written ? "GENERATED" : "UNCHANGED";
    console.log(`  [${status}] ${path.relative(REPO_ROOT, r.outPath)} <- docs/${r.spec.src}`);
  }
}

main();
