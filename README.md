# DeskPicked (English affiliate content site)

Pilot for automated English content + Amazon Associates affiliate income.

## Structure
- `content/*.md` — articles (front matter: title, date, description)
- `site.json` — site config; **set your real Amazon Associates tag in `affiliateTag`** (currently placeholder `deskpicked-20`)
- `IDEAS.md` — topic backlog; checked before writing to avoid duplicates
- `build.mjs` — static generator (`node build.mjs` → `public/`)
- `public/` — built site (gitignored; GitHub Actions or rsync can deploy)

## Daily workflow (automated)
1. Pick a new long-tail home-office topic from IDEAS.md (or invent one, no duplicates).
2. Write `content/<slug>.md` (~600 words, buying-guide style, Amazon search links with no tag — build adds `affiliateTag`).
3. `node build.mjs` && git commit.

## TODO (human)
- [ ] Sign up: https://affiliate-program.amazon.com → get your tag
- [ ] Replace placeholder tag in `site.json`
- [x] Create GitHub repo, push, enable GitHub Pages (done: gh-pages branch)
