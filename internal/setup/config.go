package setup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"bunkhouse.io/internal/localfile"
)

// settings are what init keeps in the admin's configuration directory, so
// that init --check and --repair find the policy repository again, and the
// day-to-day commands find where it lives. They are in
// <config>/bunkhouse/setup/<org_id>.json, readable by the admin only, and
// hold names, no secret.
type settings struct {
	OrgID  string `json:"org_id"`
	Host   string `json:"host"` // github, git or dir
	Team   string `json:"team,omitempty"`
	Domain string `json:"domain,omitempty"`

	// Directory is the identity provider the sync job reads, google or
	// microsoft; empty for people added by hand.
	Directory string `json:"directory,omitempty"`

	// Dir is the working copy, as an absolute path; Branch the accepted
	// policy.
	Dir    string `json:"dir"`
	Branch string `json:"branch"`

	// SignKey is the key the admin signs with, as sshkeygen takes it.
	SignKey string `json:"sign_key,omitempty"`

	// SignKeyLine is that key's public half, for a key only the agent
	// holds.
	SignKeyLine string `json:"sign_key_line,omitempty"`

	GitHub *githubSettings `json:"github,omitempty"`

	// Publish is the publishing location and what machines fetch: what
	// bunkhoused enroll -bundle takes.
	PublishLocation string `json:"publish_location,omitempty"`
	FetchURL        string `json:"fetch_url,omitempty"`

	// Unfinished is set while init has steps left that it did not reach:
	// it stopped part way, or the first record waits for co-signers.
	// Running init again then finishes them, as --repair does, which
	// clears it once nothing is left.
	Unfinished bool `json:"unfinished,omitempty"`
}

type githubSettings struct {
	API              string   `json:"api"`
	Owner            string   `json:"owner"`
	Repo             string   `json:"repo"`
	PublishRepo      string   `json:"publish_repo"`
	Approvals        int      `json:"approvals"`
	Mergers          []string `json:"mergers"`
	CodeOwners       []string `json:"code_owners"`
	BunkhouseVersion string   `json:"bunkhouse_version"`

	// PublishBranch is the publishing repository's branch the build job
	// pushes to.
	PublishBranch string `json:"publish_branch,omitempty"`

	// DevSource is the Bunkhouse source, OWNER/REPO, that the build job
	// installs a development build from, with a deploy key there; empty
	// for a release.
	DevSource string `json:"dev_source,omitempty"`

	// NoRuleset and NoEnvironment are the protections GitHub refused for
	// the private policy repository, which the person went on without:
	// the default branch's ruleset, and the environment that keeps the
	// build job's secrets from every other branch.
	NoRuleset     bool `json:"no_ruleset,omitempty"`
	NoEnvironment bool `json:"no_environment,omitempty"`
}

// orgIDForm is C1's org_id.
var orgIDForm = regexp.MustCompile(`^org-[a-z0-9]{10}$`)

// setupDir is where settings are kept.
func setupDir(d deps) (string, error) {
	dir, err := d.configDir()
	if err != nil {
		return "", fmt.Errorf("the user's configuration directory: %w", err)
	}
	return filepath.Join(dir, "bunkhouse", "setup"), nil
}

// settingsPath is where the settings of org are kept, for messages.
func settingsPath(d deps, org string) string {
	dir, err := setupDir(d)
	if err != nil {
		return org + ".json in the setup directory"
	}
	return filepath.Join(dir, org+".json")
}

// saveSettings writes s, readable by the admin only.
func saveSettings(d deps, s *settings) error {
	if !orgIDForm.MatchString(s.OrgID) {
		return fmt.Errorf("%q is not an org_id", s.OrgID)
	}
	dir, err := setupDir(d)
	if err != nil {
		return err
	}
	if err := localfile.PrivateDir(dir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writePrivate(filepath.Join(dir, s.OrgID+".json"), append(data, '\n'))
}

// writePrivate writes a file whole, readable and writable by its owner
// only.
func writePrivate(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".bunkhouse-")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(0o600)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// loadSettings reads the settings of org, or of the only organisation
// there are settings for when org is "".
func loadSettings(d deps, org string) (*settings, error) {
	dir, err := setupDir(d)
	if err != nil {
		return nil, err
	}
	if org == "" {
		files, _ := filepath.Glob(filepath.Join(dir, "org-*.json"))
		switch len(files) {
		case 0:
			return nil, errors.New("init has set nothing up on this machine: there are no settings in " + dir)
		case 1:
			org = strings.TrimSuffix(filepath.Base(files[0]), ".json")
		default:
			var orgs []string
			for _, f := range files {
				orgs = append(orgs, strings.TrimSuffix(filepath.Base(f), ".json"))
			}
			return nil, fmt.Errorf("init set up %s on this machine: say which with --org", strings.Join(orgs, ", "))
		}
	}
	if !orgIDForm.MatchString(org) {
		return nil, fmt.Errorf("%q is not an org_id", org)
	}
	data, err := os.ReadFile(filepath.Join(dir, org+".json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("init has not set up %s on this machine", org)
	}
	if err != nil {
		return nil, err
	}
	var s settings
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("%s: %v", filepath.Join(dir, org+".json"), err)
	}
	return &s, nil
}

// orgOf reads the org_id that admins.yaml in dir names.
func orgOf(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "admins.yaml"))
	if err != nil {
		return "", err
	}
	m := regexp.MustCompile(`(?m)^org_id: (org-[a-z0-9]{10})\s*(#.*)?$`).FindSubmatch(data)
	if m == nil {
		return "", errors.New("admins.yaml names no org_id")
	}
	return string(m[1]), nil
}
