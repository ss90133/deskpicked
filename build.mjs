import fs from "node:fs";
import path from "node:path";
import { marked } from "marked";

const root = path.dirname(new URL(import.meta.url).pathname);
const cfg = JSON.parse(fs.readFileSync(path.join(root, "site.json"), "utf8"));
const contentDir = path.join(root, "content");
const outDir = path.join(root, "public");
fs.mkdirSync(outDir, { recursive: true });

function readFrontMatter(raw) {
  const m = raw.match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/);
  if (!m) throw new Error("Missing front matter");
  const fm = {};
  for (const line of m[1].split("\n")) {
    const i = line.indexOf(":");
    if (i > 0) fm[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return { fm, body: m[2] };
}

// Append affiliate tag to all Amazon links
function tagAmazonLinks(html) {
  return html.replace(/href="(https?:\/\/[^"]*amazon\.[^"]*)"/g, (_s, url) => {
    const sep = url.includes("?") ? "&" : "?";
    return `href="${url}${sep}tag=${cfg.affiliateTag}"`;
  });
}

const DISCLOSURE = `<p class="disclosure">As an Amazon Associate, DeskPicked earns from qualifying purchases at no extra cost to you.</p>`;

function pageShell(title, desc, bodyHtml, depth = 1) {
  const p = depth === 1 ? "../" : "./";
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>${title} | ${cfg.name}</title>
<meta name="description" content="${desc || cfg.tagline}">
<link rel="stylesheet" href="${p}styles.css">
</head>
<body>
<header><a class="brand" href="${p}index.html">${cfg.name}</a><span class="tagline">${cfg.tagline}</span></header>
<main>${bodyHtml}</main>
<footer>&copy; 2026 ${cfg.name} &middot; <a href="${p}index.html">Home</a> &middot; ${DISCLOSURE}</footer>
</body>
</html>`;
}

// Load articles
const articles = [];
for (const f of fs.readdirSync(contentDir).filter(f => f.endsWith(".md"))) {
  const { fm, body } = readFrontMatter(fs.readFileSync(path.join(contentDir, f), "utf8"));
  articles.push({
    slug: f.replace(/\.md$/, ""),
    title: fm.title || f,
    date: fm.date || "2026-01-01",
    desc: fm.description || "",
    html: tagAmazonLinks(marked.parse(body)),
  });
}
articles.sort((a, b) => b.date.localeCompare(a.date));

// Article pages
for (const a of articles) {
  const dir = path.join(outDir, a.slug);
  fs.mkdirSync(dir, { recursive: true });
  const bodyHtml = `<article>
<h1>${a.title}</h1>
<p class="meta">${a.date} &middot; ${cfg.author}</p>
${a.html}
${DISCLOSURE}
</article>`;
  fs.writeFileSync(path.join(dir, "index.html"), pageShell(a.title, a.desc, bodyHtml, 1));
}

// Index page
const list = articles.map(a =>
  `<li><a href="${a.slug}/">${a.title}</a><span class="meta"> ${a.date}</span><p>${a.desc}</p></li>`
).join("\n");
fs.writeFileSync(path.join(outDir, "index.html"),
  pageShell(cfg.name, cfg.tagline, `<h1>${cfg.name}</h1><p>${cfg.tagline}</p><ul class="posts">\n${list}\n</ul>`, 0));

// Styles
fs.copyFileSync(path.join(root, "styles.css"), path.join(outDir, "styles.css"));
console.log(`Built ${articles.length} articles into public/`);
