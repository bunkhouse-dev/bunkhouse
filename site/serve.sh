#!/bin/sh
# Serves the website and docs with hugo server, for development: it rebuilds
# and reloads as files change, the repo's docs included. It listens on
# 127.0.0.1 only. Stop it with Ctrl-C.
#
# usage: site/serve.sh [PORT]                  (the default port is 8790)
#
# Behind an HTTPS proxy, give the URL people open, and links and live reload
# use it in place of http://127.0.0.1:PORT:
#
#   BASE_URL=https://docs.example.com/ site/serve.sh
#
# APPEND_PORT=true adds PORT to BASE_URL. LIVERELOAD_PORT is the port the
# browser reaches for live reload: by default BASE_URL's.
#
# Search uses an index made once at start; run site/serve.sh again to update it.
set -eu
cd "$(dirname "$0")"
. ./lib.sh

port=${1:-8790}
if [ -n "${BASE_URL:-}" ]; then
  base=$BASE_URL
  append=${APPEND_PORT:-false}
  case $base in
    https://*:[0-9]*) reload=${base#https://*:} ;;
    http://*:[0-9]*) reload=${base#http://*:} ;;
    https://*) reload=443 ;;
    *) reload=80 ;;
  esac
  reload=${LIVERELOAD_PORT:-${reload%%/*}}
else
  base=http://127.0.0.1/
  append=${APPEND_PORT:-true}
  reload=${LIVERELOAD_PORT:-$port}
fi

echo "== command reference"
make_reference

echo "== search index"
rm -rf _pagefind .serve-build
in_hugo --entrypoint hugo "$HUGO_IMAGE" build --quiet --destination .serve-build
pagefind --site .serve-build --output-path _pagefind
rm -rf .serve-build

echo "== hugo server on 127.0.0.1:$port"
tty=
if [ -t 0 ]; then tty=-it; fi
# shellcheck disable=SC2086 # $tty is one option or none
exec nice -n 10 podman run --rm --init $tty --cpus=4 --user root \
  -v "$repo":/src -w /src/site -v bunkhouse-hugocache:/cache \
  -p "127.0.0.1:$port:$port" \
  --entrypoint hugo "$HUGO_IMAGE" server \
  --bind 0.0.0.0 --port "$port" --baseURL "$base" --appendPort="$append" \
  --liveReloadPort "$reload" --disableFastRender
