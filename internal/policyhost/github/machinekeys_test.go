package github

import "testing"

// parseLocation reads only what Location writes.
func TestParseLocation(t *testing.T) {
	h := &Host{c: Config{Owner: "tim", PublishRepo: "bunkhouse-bundles", PublishBranch: "main"}}
	if owner, repo, branch, ok := parseLocation(h.Location()); !ok || owner != "tim" || repo != "bunkhouse-bundles" || branch != "main" {
		t.Errorf("%s: %q %q %q %v", h.Location(), owner, repo, branch, ok)
	}
	for _, bad := range []string{
		"", "github:tim/bunkhouse-bundles", "github-ssh:tim/bunkhouse-bundles/bundle.json",
		"github-ssh:tim/bunkhouse-bundles/other.json@main", "github-ssh:tim/bunkhouse-bundles@main",
		"github-ssh:tim/x/y/bundle.json@main", "github-ssh:tim/bunkhouse-bundles/bundle.json@a..b",
		"/srv/bundle.json",
	} {
		if _, _, _, ok := parseLocation(bad); ok {
			t.Errorf("%q is read", bad)
		}
	}
}
