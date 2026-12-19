#!/bin/sh
# Builds the website and docs into site/public: the command reference, the
# site, the docs' search index, then a check that every link on the site
# resolves. Every step runs in rootless podman with the versions in
# versions.env. Hugo warnings fail the build.
#
# usage: site/build.sh
#
# BASE_URL sets the URL the site is served from, if not the one in hugo.toml.
set -eu
cd "$(dirname "$0")"
. ./lib.sh

echo "== command reference"
make_reference

echo "== hugo"
in_hugo --entrypoint hugo "$HUGO_IMAGE" build \
  --cleanDestinationDir --panicOnWarning --printPathWarnings \
  ${BASE_URL:+--baseURL "$BASE_URL"}

# Hugo copied serve.sh's index, if there is one; this build makes its own.
rm -rf public/pagefind

echo "== search index"
pagefind --site public

echo "== links"
in_go go run ./site/linkcheck site/public .
