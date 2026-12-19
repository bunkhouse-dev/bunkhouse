package main

import (
	"slices"
	"testing"
	"testing/fstest"
)

func TestCheck(t *testing.T) {
	page := func(body string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(body)} }
	site := fstest.MapFS{
		"index.html": page(`<a href="/docs/">docs</a> <a href="docs/guide/#secrets">secrets</a> <a href="https://example.com/">web</a>
			<link rel="stylesheet" href="/css/site.css"><a href="mailto:someone@example.com">mail</a>`),
		"css/site.css":    page(`body{}`),
		"docs/index.html": page(`<h1 id="top">Docs</h1><a href="#top">top</a> <a href="guide/">guide</a> <a href="../">home</a>`),
		"docs/guide/index.html": page(`<h2 id="secrets">Secrets</h2><a href="#secrets">here</a>
			<a href="https://github.com/bunkhouse-dev/bunkhouse/blob/main/packaging/README.md#roles">on GitHub</a>
			<a href="/docs/guide/?q=1&amp;x=2#secrets">with a query</a>`),
		"broken/index.html": page(`<a href="/nowhere/">a</a> <a href="#missing">b</a> <a href="/docs/guide/#missing">c</a>
			<script src="/js/gone.js"></script> <a href="/css/site.css#x">d</a> <a href="/css/">e</a>
			<a href="https://github.com/bunkhouse-dev/bunkhouse/blob/main/docs/gone.md">f</a>`),
		"css/index.txt": page(``),
	}
	repo := fstest.MapFS{"packaging/README.md": page("# Roles")}

	broken, pages, err := check(site, repo)
	if err != nil {
		t.Fatal(err)
	}
	if pages != 4 {
		t.Errorf("read %d pages, want 4", pages)
	}
	want := []string{
		"broken/index.html: #missing: no element with id missing",
		"broken/index.html: /css/: a directory with no index.html",
		"broken/index.html: /css/site.css#x: a #fragment on a file that is not a page",
		"broken/index.html: /docs/guide/#missing: no element with id missing",
		"broken/index.html: /js/gone.js: no such page or file",
		"broken/index.html: /nowhere/: no such page or file",
		"broken/index.html: https://github.com/bunkhouse-dev/bunkhouse/blob/main/docs/gone.md: no such file in the repository",
	}
	if !slices.Equal(broken, want) {
		t.Errorf("broken links:\n got %q\nwant %q", broken, want)
	}
}

func TestCheckNeedsPages(t *testing.T) {
	if _, _, err := check(fstest.MapFS{}, fstest.MapFS{}); err == nil {
		t.Error("an empty site passed")
	}
}
