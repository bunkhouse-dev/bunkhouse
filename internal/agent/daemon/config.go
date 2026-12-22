// Package daemon is the host agent's main loop: it reads the configuration,
// and on every start and every tick it fetches the bundle, verifies it,
// commits it when it passes, and reconciles the host with its checkpoint
// (C2, "How a host verifies a bundle", steps 11 to 13; C3, "Reconcile").
package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"bunkhouse.io/internal/agent/identity"
	"bunkhouse.io/internal/agent/source"
	"bunkhouse.io/internal/agent/source/filesource"
	"bunkhouse.io/internal/agent/source/gitsshsource"
	"bunkhouse.io/internal/agent/source/httpsource"
	"bunkhouse.io/internal/githubkeys"
	"bunkhouse.io/internal/signing"
	"golang.org/x/crypto/ssh"
)

// The defaults of the configuration.
const (
	DefaultConfigPath = "/etc/bunkhouse/agent.json"
	DefaultStateDir   = "/var/lib/bunkhouse/agent"
	DefaultTick       = 5 * time.Minute
	DefaultJitter     = time.Minute

	maxConfig = 64 << 10
)

// Config is the agent's configuration: one JSON object in a file that only
// root may write.
//
//	{
//	  "anchor": "bha1:org-7f3k2m9xq4:3:<64 hex>:18:<64 hex>",
//	  "host_key": "ed25519:<base64>",
//	  "source": {"type": "https", "url": "https://bundles.example.com/bundle.json"},
//	  "state_dir": "/var/lib/bunkhouse/agent",
//	  "tick": "5m",
//	  "jitter": "1m",
//	  "ttl": {"login": 0, "privileged": 0}
//	}
//
// The source is one of {"type": "file", "path": ...}, {"type": "https",
// "url": ...} and {"type": "github-ssh", "repo":
// "OWNER/REPO[/PATH][@BRANCH]", "key_file": ...}, where key_file is the identity file that holds the fetch key.
// github_host_keys, with a "github-ssh" source only, adds host keys to the
// pinned ones, such as ["ssh-ed25519 AAAA..."]. Only
// anchor, host_key and source are required. A ttl value of 0 sets nothing; a
// value shorter than the head's is used in its place (C3, Deadlines).
//
// Enrollment writes this file. C5, "The configuration", fixes its form.
type Config struct {
	Anchor   string       `json:"anchor"`
	HostKey  string       `json:"host_key"`
	Source   SourceConfig `json:"source"`
	StateDir string       `json:"state_dir,omitempty"`
	Tick     Duration     `json:"tick,omitempty"`
	Jitter   Duration     `json:"jitter,omitempty"`
	TTL      struct {
		Login      int64 `json:"login,omitempty"`
		Privileged int64 `json:"privileged,omitempty"`
	} `json:"ttl,omitzero"`
	// GitHubHostKeys are host keys that a "github-ssh" source accepts as
	// well as the ones this release pins (githubkeys.ParseExtra), for when
	// GitHub has rotated a key.
	GitHubHostKeys []string `json:"github_host_keys,omitempty"`
}

// SourceConfig says where the bundle is fetched from.
type SourceConfig struct {
	Type    string `json:"type"`
	Path    string `json:"path,omitempty"`
	URL     string `json:"url,omitempty"`
	Repo    string `json:"repo,omitempty"`
	KeyFile string `json:"key_file,omitempty"`
}

// Duration is a time.Duration written as Go writes one, such as "5m".
type Duration time.Duration

// UnmarshalJSON reads a duration string.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	if v < 0 {
		return fmt.Errorf("a negative duration %s", s)
	}
	*d = Duration(v)
	return nil
}

// MarshalJSON writes a duration string.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// LoadConfig reads the configuration from path. The file must be a regular
// file owned by owner (0 in production) and writable by no one else, because
// it says whom the host trusts. Every value is checked here, so a daemon
// that starts has a configuration it can use.
func LoadConfig(path string, owner uint32) (Config, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Config{}, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !info.Mode().IsRegular():
		return Config{}, fmt.Errorf("%s is not a regular file", path)
	case !ok || st.Uid != owner:
		return Config{}, fmt.Errorf("%s is not owned by UID %d", path, owner)
	case info.Mode().Perm()&0o022 != 0:
		return Config{}, fmt.Errorf("%s may be written by others than its owner", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil {
		return Config{}, err
	}
	if len(b) > maxConfig {
		return Config{}, fmt.Errorf("%s is larger than %d bytes", path, maxConfig)
	}
	return ParseConfig(b)
}

// ParseConfig reads and checks a configuration.
func ParseConfig(b []byte) (Config, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("configuration: %w", err)
	}
	if dec.More() {
		return Config{}, errors.New("configuration: more than one JSON value")
	}
	if c.StateDir == "" {
		c.StateDir = DefaultStateDir
	}
	if c.Tick == 0 {
		c.Tick = Duration(DefaultTick)
	}
	if c.Jitter == 0 {
		c.Jitter = Duration(DefaultJitter)
	}
	if _, err := signing.ParseAnchor(c.Anchor); err != nil {
		return Config{}, fmt.Errorf("configuration: anchor: %w", err)
	}
	key, ok := strings.CutPrefix(c.HostKey, "ed25519:")
	if !ok {
		return Config{}, errors.New(`configuration: host_key: not "ed25519:" and a key`)
	}
	if _, err := signing.ParseEd25519Key(key); err != nil {
		return Config{}, fmt.Errorf("configuration: host_key: %w", err)
	}
	if !strings.HasPrefix(c.StateDir, "/") {
		return Config{}, errors.New("configuration: state_dir is not an absolute path")
	}
	if c.TTL.Login < 0 || c.TTL.Privileged < 0 {
		return Config{}, errors.New("configuration: a negative ttl")
	}
	if len(c.GitHubHostKeys) > 0 && c.Source.Type != "github-ssh" {
		return Config{}, fmt.Errorf("configuration: github_host_keys: only a \"github-ssh\" source has them, and this one is %q", c.Source.Type)
	}
	if _, err := githubkeys.ParseExtra(c.GitHubHostKeys); err != nil {
		return Config{}, fmt.Errorf("configuration: github_host_keys: %w", err)
	}
	if _, err := c.Source.open(0, nil, nil); err != nil {
		return Config{}, fmt.Errorf("configuration: source: %w", err)
	}
	return c, nil
}

// NewSource returns the configured source. owner is the UID an identity
// file must be owned by, 0 in production.
func (c Config) NewSource(owner uint32) (source.Source, error) {
	keys, err := c.hostKeys()
	if err != nil {
		return nil, err
	}
	return c.Source.open(owner, nil, keys)
}

// hostKeys returns the host keys a "github-ssh" source accepts: the pinned
// ones and github_host_keys, or nil, which means the pinned ones, when
// there are none to add.
func (c Config) hostKeys() ([]ssh.PublicKey, error) {
	extra, err := githubkeys.ParseExtra(c.GitHubHostKeys)
	if err != nil || len(extra) == 0 {
		return nil, err
	}
	return append(gitsshsource.GitHubHostKeys(), extra...), nil
}

// open returns the source. A "github-ssh" source accepts hostKeys, or the
// pinned keys when it is nil.
func (s SourceConfig) open(owner uint32, opts *httpsource.Options, hostKeys []ssh.PublicKey) (source.Source, error) {
	var o httpsource.Options
	if opts != nil {
		o = *opts
	}
	if s.Type != "github-ssh" && (s.Repo != "" || s.KeyFile != "") {
		return nil, fmt.Errorf("a %q source has no repo and no key_file", s.Type)
	}
	switch s.Type {
	case "file":
		if !strings.HasPrefix(s.Path, "/") || s.URL != "" {
			return nil, errors.New(`a "file" source has an absolute path and nothing else`)
		}
		return filesource.Source{Path: s.Path}, nil
	case "https":
		if s.Path != "" {
			return nil, errors.New(`an "https" source has a url and nothing else`)
		}
		return httpsource.New(s.URL, o)
	case "github-ssh":
		if s.Path != "" || s.URL != "" || !strings.HasPrefix(s.KeyFile, "/") {
			return nil, errors.New(`a "github-ssh" source has a repo and an absolute key_file, and nothing else`)
		}
		repo, err := gitsshsource.ParseRepo(s.Repo)
		if err != nil {
			return nil, err
		}
		// The identity file is read at every fetch.
		key := func() (ssh.Signer, error) {
			id, err := identity.Load(s.KeyFile, owner)
			if err != nil {
				return nil, err
			}
			return id.FetchSigner()
		}
		return gitsshsource.New(repo, key, gitsshsource.Options{HostKeys: hostKeys})
	}
	return nil, fmt.Errorf("unknown type %q", s.Type)
}
