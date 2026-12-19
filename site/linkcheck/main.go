// Command linkcheck checks the links of the built website: every link and
// every src in its HTML that stays on the site must reach a file of the site,
// and a link with a #fragment must reach an element with that id. A link to a
// file of this repository on GitHub, as the docs make for a repo file they do
// not publish, must name a file that is in the repository.
//
// Usage:
//
//	go run ./site/linkcheck SITE REPO
//
// SITE is the built site, such as site/public, and REPO the repository's root.
// It prints each broken link and exits 1 if there is any. Links to anywhere
// else on the web are not checked.
//
// The HTML is Hugo's output from the site's own templates, so attributes are
// always quoted with double quotes, and plain pattern matching reads it.
package main

import (
	"fmt"
	"html"
	"io/fs"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
)

// repoBlob is where the docs link to a file of the repository on GitHub.
const repoBlob = "https://github.com/bunkhouse-dev/bunkhouse/blob/main/"

var (
	idAttr   = regexp.MustCompile(`\sid="([^"]*)"`)
	linkAttr = regexp.MustCompile(`\s(?:href|src)="([^"]*)"`)
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: linkcheck SITE REPO")
		os.Exit(2)
	}
	broken, pages, err := check(os.DirFS(os.Args[1]), os.DirFS(os.Args[2]))
	if err != nil {
		fmt.Fprintln(os.Stderr, "linkcheck:", err)
		os.Exit(1)
	}
	for _, b := range broken {
		fmt.Println(b)
	}
	if len(broken) > 0 {
		fmt.Fprintf(os.Stderr, "linkcheck: %d broken links in %d pages\n", len(broken), pages)
		os.Exit(1)
	}
	fmt.Printf("linkcheck: every link resolves, in %d pages\n", pages)
}

// check reads every .html file of site and returns its broken links, a line
// each, sorted, and the number of pages it read.
func check(site, repo fs.FS) ([]string, int, error) {
	ids := make(map[string]map[string]bool) // page file → its ids
	links := make(map[string][]string)      // page file → its links
	err := fs.WalkDir(site, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".html") {
			return err
		}
		b, err := fs.ReadFile(site, p)
		if err != nil {
			return err
		}
		ids[p] = make(map[string]bool)
		for _, m := range idAttr.FindAllSubmatch(b, -1) {
			ids[p][html.UnescapeString(string(m[1]))] = true
		}
		for _, m := range linkAttr.FindAllSubmatch(b, -1) {
			links[p] = append(links[p], html.UnescapeString(string(m[1])))
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	if len(ids) == 0 {
		return nil, 0, fmt.Errorf("no pages: is the site built?")
	}

	var broken []string
	for page, ls := range links {
		for _, l := range ls {
			if problem := checkLink(site, repo, ids, page, l); problem != "" {
				broken = append(broken, fmt.Sprintf("%s: %s: %s", page, l, problem))
			}
		}
	}
	slices.Sort(broken)
	return broken, len(ids), nil
}

// checkLink returns what is wrong with link l on page, or "" if nothing is.
func checkLink(site, repo fs.FS, ids map[string]map[string]bool, page, l string) string {
	if rest, ok := strings.CutPrefix(l, repoBlob); ok {
		file, _, _ := strings.Cut(rest, "#")
		if _, err := fs.Stat(repo, file); err != nil {
			return "no such file in the repository"
		}
		return ""
	}
	u, err := url.Parse(l)
	if err != nil {
		return "not a URL"
	}
	if u.Scheme != "" || u.Host != "" {
		return "" // elsewhere on the web
	}

	target := page
	if u.Path != "" {
		p := u.Path
		if !strings.HasPrefix(p, "/") {
			p = path.Join("/", path.Dir(page), p)
		}
		target = strings.TrimPrefix(path.Clean(p), "/")
		if target == "" {
			target = "."
		}
		info, err := fs.Stat(site, target)
		switch {
		case err != nil:
			return "no such page or file"
		case info.IsDir():
			target = path.Join(target, "index.html")
			if _, err := fs.Stat(site, target); err != nil {
				return "a directory with no index.html"
			}
		}
	}
	if u.Fragment != "" {
		pageIDs, ok := ids[target]
		if !ok {
			return "a #fragment on a file that is not a page"
		}
		if !pageIDs[u.Fragment] {
			return "no element with id " + u.Fragment
		}
	}
	return ""
}
