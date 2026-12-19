// Package accountview is what a host tells one normal or admin account about
// itself: the secrets it may read there, the dotfiles that the bundle holds
// for its home, and the notices for its next login. The agent writes one
// view per account at each reconcile, as root, into Dir; the session hook
// (bunkhoused session-open), `bunkhouse secret list` and `bunkhouse dotfiles
// status` on a host read it. A view decides nothing: the agent has already
// done what it describes, and an account that cannot read its view still
// logs in.
//
// It uses the standard library only, because both programs link it.
package accountview

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
)

// Dir holds the views: <account>.json, and <account>.env with the
// environment variables of the secrets it reads (C1, env_var). Both are
// owned by root, readable by the account's own group and by nobody else.
const Dir = "/run/bunkhouse/accounts"

// TeamDir holds the content of the team baseline (dotfiles.files) at each
// file's path, owned by root and readable by every account. OwnDir holds
// <account>/ with the account's own files (dotfiles.accounts), readable by
// that account only.
const (
	TeamDir = "/var/lib/bunkhouse/dotfiles/team"
	OwnDir  = "/var/lib/bunkhouse/dotfiles/accounts"
)

// Format is the format a View is written in.
const Format = 1

// MaxView is the largest view file read.
const MaxView = 1 << 20

// View is one account's view.
type View struct {
	Format  int    `json:"format"`
	Account string `json:"account"`

	// PolicySerial is the policy_serial of the checkpoint's snapshot the
	// view was written from.
	PolicySerial int64 `json:"policy_serial"`

	// Secrets are the secrets delivered on the host whose reader group has
	// the account, and those it does not read with the reason, sorted by
	// name.
	Secrets []ViewSecret `json:"secrets,omitempty"`

	// Team and Own are the dotfiles for a normal account's home: the team
	// baseline and the account's own files, each sorted by path. A path in
	// Own is installed in place of the same path in Team (C3, "Own files
	// after the team baseline").
	Team []ViewFile `json:"team,omitempty"`
	Own  []ViewFile `json:"own,omitempty"`

	// Personal is the account's personal dotfiles repository, if it has one.
	Personal *ViewRepo `json:"personal,omitempty"`

	// Admin are an admin account's signed files and whether each is
	// installed.
	Admin []ViewFile `json:"admin,omitempty"`

	// Replaced are the copies kept of edits that the agent replaced in an
	// admin account's home.
	Replaced []ViewReplaced `json:"replaced,omitempty"`

	// Notes are lines for the account's next login, each whole.
	Notes []string `json:"notes,omitempty"`

	// ContainerStorage is set for a normal account whose home is shared
	// over NFS: the directory on the host's own disk where its Podman keeps
	// images and containers. The session hook writes
	// ContainerStorageConf there, a managed file like a dotfile.
	ContainerStorage string `json:"container_storage,omitempty"`

	// HomesMount is set with ContainerStorage: the homes mount that holds
	// the account's home, which the session hook checks before logind
	// starts a session.
	HomesMount *HomesMount `json:"homes_mount,omitempty"`
}

// HomesMount is a host's homes mount: at Path, from Server.
type HomesMount struct {
	Path   string `json:"path"`
	Server string `json:"server"`
}

// ContainerDir holds, on each host with shared homes, a directory for each
// account whose home is shared, where its Podman keeps images and
// containers on the host's own disk. C3, "Shared homes".
const ContainerDir = "/var/lib/bunkhouse-containers"

// ContainerStorageConf is where Podman reads an account's own storage
// settings, relative to its home.
const ContainerStorageConf = ".config/containers/storage.conf"

// ContainerStorageContent is the file at ContainerStorageConf for a
// ContainerStorage of dir.
func ContainerStorageContent(dir string) []byte {
	return []byte("# Written by bunkhouse: this home is shared over NFS, where Podman's\n" +
		"# storage does not work, so Podman keeps images and containers on each\n" +
		"# machine's own disk. A file of your own here is left alone.\n" +
		"[storage]\n" +
		"graphroot = \"" + dir + "/storage\"\n")
}

// ViewSecret is one secret as the account sees it.
type ViewSecret struct {
	Name string `json:"name"`

	// Path is where the secret is on the host: /run/bunkhouse/secrets/<name>.
	Path string `json:"path"`

	// Readable: the account is in the secret's reader group and the file
	// is delivered. WhyNot says why not when it is false.
	Readable bool   `json:"readable"`
	WhyNot   string `json:"why_not,omitempty"`

	EnvVar   string `json:"env_var,omitempty"`
	HomeLink string `json:"home_link,omitempty"`
}

// ViewFile is one dotfile.
type ViewFile struct {
	Path string `json:"path"`
	Mode int64  `json:"mode"` // 420 or 493
	Hash string `json:"hash"` // as a payload writes a hash

	// State, for an admin file: "installed", "missing" (the bundle has no
	// content for it, so none of the account's files were written) or
	// "failed", with Error.
	State string `json:"state,omitempty"`
	Error string `json:"error,omitempty"`
}

// ViewRepo is a personal dotfiles repository: C1's repo and method.
type ViewRepo struct {
	Repo   string `json:"repo"`
	Method string `json:"method"`
}

// ViewReplaced is one copy kept of an edit the agent replaced.
type ViewReplaced struct {
	Path string `json:"path"` // in the home
	Kept string `json:"kept"` // the copy, under /var/lib/bunkhouse/admin-dotfiles-replaced/
}

// Read reads the view of the account called name from Dir.
func Read(name string) (*View, error) {
	return ReadIn(Dir, name, 0)
}

// ReadIn reads <dir>/<name>.json. It opens the file without following a
// symbolic link, and refuses one that is not a regular file owned by owner
// (root, except in tests) or that anyone but its owner may write.
func ReadIn(dir, name string, owner uint32) (*View, error) {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return nil, fmt.Errorf("%q is not an account name", name)
	}
	path := filepath.Join(dir, name+".json")
	f, err := openOwned(path, owner)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxView+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxView {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, MaxView)
	}
	return Parse(b)
}

// Parse reads a view.
func Parse(b []byte) (*View, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var v View
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("the account view: %w", err)
	}
	if dec.More() {
		return nil, errors.New("the account view: data after the view")
	}
	if v.Format != Format {
		return nil, fmt.Errorf("the account view is format %d, not %d", v.Format, Format)
	}
	return &v, nil
}

// Marshal returns the bytes of a view, with Format set.
func Marshal(v View) ([]byte, error) {
	v.Format = Format
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
