package daemon_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/daemon"
	"bunkhouse.io/internal/agent/source"
	"bunkhouse.io/internal/agent/source/filesource"
	"bunkhouse.io/internal/agent/source/gitsshsource"
	"golang.org/x/crypto/ssh"
)

const testAnchor = "bha1:org-7f3k2m9xq4:3:0000000000000000000000000000000000000000000000000000000000000000:18:1111111111111111111111111111111111111111111111111111111111111111"

func config(fields ...string) string {
	all := []string{`"anchor":"` + testAnchor + `"`, `"host_key":"` + hostKey + `"`, `"source":{"type":"https","url":"https://bundles.example.com/bundle.json"}`}
	return "{" + strings.Join(append(all, fields...), ",") + "}"
}

func TestParseConfig(t *testing.T) {
	c, err := daemon.ParseConfig([]byte(config()))
	if err != nil {
		t.Fatal(err)
	}
	if c.StateDir != daemon.DefaultStateDir || time.Duration(c.Tick) != daemon.DefaultTick || time.Duration(c.Jitter) != daemon.DefaultJitter {
		t.Errorf("defaults %+v", c)
	}
	c, err = daemon.ParseConfig([]byte(config(`"tick":"30s"`, `"jitter":"5s"`, `"ttl":{"login":3600,"privileged":600}`, `"state_dir":"/srv/agent"`)))
	if err != nil || time.Duration(c.Tick) != 30*time.Second || c.TTL.Login != 3600 || c.StateDir != "/srv/agent" {
		t.Errorf("%+v %v", c, err)
	}
	if b, err := json.Marshal(c.Tick); err != nil || string(b) != `"30s"` {
		t.Errorf("%s %v", b, err)
	}
	for _, src := range []string{
		`{"type":"file","path":"/var/lib/bundle.json"}`,
		`{"type":"github-ssh","repo":"acme/bundles","key_file":"/etc/bunkhouse/identity.json"}`,
		`{"type":"github-ssh","repo":"acme/bundles/sub/bundle.json@main","key_file":"/etc/bunkhouse/identity.json"}`,
	} {
		if _, err := daemon.ParseConfig([]byte(strings.Replace(config(), `"source":{"type":"https","url":"https://bundles.example.com/bundle.json"}`, `"source":`+src, 1))); err != nil {
			t.Errorf("%s: %v", src, err)
		}
	}

	bad := []string{
		``, `{}`, config() + `{}`, config(`"extra":1`),
		strings.Replace(config(), testAnchor, "bha1:x", 1),
		strings.Replace(config(), hostKey, "ssh-ed25519 AAAA", 1),
		strings.Replace(config(), hostKey, "ed25519:AAAA", 1),
		config(`"state_dir":"relative"`),
		config(`"tick":"soon"`), config(`"tick":5`), config(`"jitter":"-1s"`),
		config(`"ttl":{"login":-1}`),
	}
	for _, src := range []string{
		`{"type":"file","path":"relative"}`, `{"type":"file","path":"/b","url":"https://x"}`,
		`{"type":"https","url":"http://example.com/b"}`, `{"type":"https","url":"https://x/b","path":"/b"}`,
		`{"type":"github","url":"https://x/b"}`, `{"type":"github","url":"https://x/b","token_file":"/t"}`,
		`{"type":"https","url":"https://x/b","token_file":"/t"}`,
		`{"type":"ftp"}`,
		`{"type":"github-ssh","repo":"acme/bundles"}`, `{"type":"github-ssh","repo":"acme/bundles","key_file":"identity.json"}`,
		`{"type":"github-ssh","repo":"acme","key_file":"/i"}`, `{"type":"github-ssh","repo":"acme/b","key_file":"/i","url":"https://x"}`,
		`{"type":"github-ssh","repo":"acme/b","key_file":"/i","token_file":"/t"}`, `{"type":"github-ssh","repo":"acme/b","key_file":"/i","path":"/b"}`,
		`{"type":"file","path":"/b","repo":"acme/b"}`, `{"type":"https","url":"https://x/b","key_file":"/i"}`,
	} {
		bad = append(bad, strings.Replace(config(), `{"type":"https","url":"https://bundles.example.com/bundle.json"}`, src, 1))
	}
	for _, b := range bad {
		if _, err := daemon.ParseConfig([]byte(b)); err == nil {
			t.Errorf("accepted %s", b)
		}
	}
}

// github_host_keys adds keys to the pinned ones, for a "github-ssh"
// source only, and each must be a key type and a key, nothing else.
func TestGitHubHostKeys(t *testing.T) {
	const newKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	github := func(fields ...string) string {
		return strings.Replace(config(fields...), `{"type":"https","url":"https://bundles.example.com/bundle.json"}`,
			`{"type":"github-ssh","repo":"acme/bundles","key_file":"/etc/bunkhouse/identity.json"}`, 1)
	}
	c, err := daemon.ParseConfig([]byte(github(`"github_host_keys":["` + newKey + `"]`)))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := daemon.HostKeys(c)
	if err != nil || len(keys) != len(gitsshsource.GitHubHostKeys())+1 ||
		strings.TrimSpace(string(ssh.MarshalAuthorizedKey(keys[len(keys)-1]))) != newKey {
		t.Fatalf("host keys %d %v", len(keys), err)
	}
	if _, err := c.NewSource(0); err != nil {
		t.Fatal(err)
	}
	// None added: the source keeps the pinned keys.
	c, err = daemon.ParseConfig([]byte(github()))
	if err != nil {
		t.Fatal(err)
	}
	if keys, err := daemon.HostKeys(c); err != nil || keys != nil {
		t.Errorf("no keys added: %d %v", len(keys), err)
	}

	for _, bad := range []string{
		config(`"github_host_keys":["` + newKey + `"]`),
		github(`"github_host_keys":["` + newKey + ` github.com"]`),
		github(`"github_host_keys":["github.com ` + newKey + `"]`),
		github(`"github_host_keys":["ssh-ed25519  AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]`),
		github(`"github_host_keys":["ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]`),
		github(`"github_host_keys":["ssh-ed25519 AAAA"]`),
		github(`"github_host_keys":"` + newKey + `"`),
	} {
		if _, err := daemon.ParseConfig([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	owner := uint32(os.Getuid())
	write := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.json", config(), 0o644)
	if _, err := daemon.LoadConfig(good, owner); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(good, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		path  string
		owner uint32
	}{
		"group may write": {write("group.json", config(), 0o664), owner},
		"other owner":     {good, owner + 1},
		"a link":          {filepath.Join(dir, "link"), owner},
		"a directory":     {dir, owner},
		"missing":         {filepath.Join(dir, "missing"), owner},
		"too large":       {write("large.json", config()+strings.Repeat(" ", 70000), 0o600), owner},
		"bad content":     {write("bad.json", "{", 0o600), owner},
	} {
		if _, err := daemon.LoadConfig(c.path, c.owner); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

func TestNewSource(t *testing.T) {
	c, err := daemon.ParseConfig([]byte(strings.Replace(config(), `{"type":"https","url":"https://bundles.example.com/bundle.json"}`, `{"type":"file","path":"/b"}`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.NewSource(0)
	if err != nil {
		t.Fatal(err)
	}
	if fs, ok := s.(filesource.Source); !ok || fs.Path != "/b" {
		t.Errorf("source %#v", s)
	}
}

func TestNewSourceGitHubSSH(t *testing.T) {
	// The source reads the fetch key from the identity file at each
	// fetch: a missing file is an error of the fetch, not of the
	// configuration.
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "identity.json")
	c, err := daemon.ParseConfig([]byte(strings.Replace(config(), `{"type":"https","url":"https://bundles.example.com/bundle.json"}`,
		`{"type":"github-ssh","repo":"acme/bundles@main","key_file":"`+keyFile+`"}`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.NewSource(uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.(*gitsshsource.Source); !ok {
		t.Fatalf("source %#v", s)
	}
	if _, err := s.Fetch(context.Background(), source.Version{}); err == nil || !strings.Contains(err.Error(), "identity.json") {
		t.Errorf("fetch with no identity file: %v", err)
	}
	// An identity with no fetch key says so before any connection.
	old := `{"host_key_seed":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","age_identity":"AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ8H00W3","created_at":"2026-12-17T09:30:00Z"}`
	if err := os.WriteFile(keyFile, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Fetch(context.Background(), source.Version{}); err == nil || !strings.Contains(err.Error(), "no fetch key") {
		t.Errorf("fetch with no fetch key: %v", err)
	}
}
