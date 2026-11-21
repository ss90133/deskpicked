#!/usr/bin/env bash
# Build site and publish public/ to the gh-pages branch (Pages source).
set -euo pipefail
cd "$(dirname "$0")"
node build.mjs
TMP="$(mktemp -d)/gh"
mkdir -p "$TMP"
cp -r public/. "$TMP/"
git -C "$TMP" init -q -b gh-pages
git -C "$TMP" remote add origin "$(git remote get-url origin)"
git -C "$TMP" add -A
git -C "$TMP" -c user.name="${GIT_AUTHOR_NAME:-zny}" -c user.email="${GIT_AUTHOR_EMAIL:-zny@local}" \
  commit -qm "Deploy $(date +%F)" || { echo "no site changes to deploy"; rm -rf "$(dirname "$TMP")"; exit 0; }
git -C "$TMP" push -q -f origin gh-pages
rm -rf "$(dirname "$TMP")"
echo "Deployed: https://ss90133.github.io/deskpicked/"
