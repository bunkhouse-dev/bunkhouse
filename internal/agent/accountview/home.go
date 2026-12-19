package accountview

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// The session hook keeps its records in the account's own home, below
// StateDir, written as the account. `bunkhouse dotfiles status` reads them.
const (
	// StateDir is relative to the home.
	StateDir = ".local/state/bunkhouse"

	// HomeRecordName is the HomeRecord, in StateDir.
	HomeRecordName = "dotfiles.json"

	// PersonalName and PersonalLog are the record and the output of the
	// last run of the personal repository, in StateDir.
	PersonalName = "personal-dotfiles.json"
	PersonalLog  = "personal-dotfiles.log"

	// BackupDir holds, below StateDir, <time>/<path> for each file the
	// hook replaced that it had not written itself, such as a file from
	// /etc/skel.
	BackupDir = "backup"
)

// HomeFormat is the format a HomeRecord is written in.
const HomeFormat = 1

// HomeRecord is what the session hook knows of the account's home.
type HomeRecord struct {
	Format int `json:"format"`

	// Files holds, by path in the home, each managed dotfile the hook
	// wrote there or found already the same as the policy's version. A
	// file is written again only while it still has Hash.
	Files map[string]HomeFile `json:"files,omitempty"`

	// Links holds, by path in the home, each secret link the hook made,
	// with its target.
	Links map[string]string `json:"links,omitempty"`

	// Pending holds the notices for the next interactive login, each one
	// line, and Seen the hashes of the view's notes already shown.
	Pending []string `json:"pending,omitempty"`
	Seen    []string `json:"seen,omitempty"`
}

// HomeFile is one managed dotfile in the home.
type HomeFile struct {
	// Hash is the hash of the bytes the hook last wrote at the path, as a
	// payload writes a hash.
	Hash string `json:"hash"`

	// Source is SourceTeam or SourceOwn: where the policy's version comes
	// from.
	Source string `json:"source"`

	// Changed is set when the file in the home no longer has Hash: the
	// account changed it, and the hook leaves it alone.
	Changed bool `json:"changed,omitempty"`

	// Notified is the hash of the policy's version that the last notice
	// about a changed file named, so that each new version is noticed
	// once.
	Notified string `json:"notified,omitempty"`

	// Problem says why the hook could not install the file, such as a
	// link or a directory at its path.
	Problem string `json:"problem,omitempty"`
}

// The sources of a managed dotfile.
const (
	SourceTeam = "team"
	SourceOwn  = "own"

	// SourceShared is a file the host writes for a shared home:
	// ContainerStorageConf.
	SourceShared = "shared"
)

// PersonalRun is the record of the last run of the account's personal
// repository.
type PersonalRun struct {
	Repo   string `json:"repo"`
	Method string `json:"method"`

	// Started and Finished are Unix seconds; Finished is 0 while it runs
	// or when it was cut off.
	Started  int64 `json:"started"`
	Finished int64 `json:"finished,omitempty"`

	// Error says why it failed, or is "" when it succeeded.
	Error string `json:"error,omitempty"`
}

// ParseHome reads a HomeRecord.
func ParseHome(b []byte) (*HomeRecord, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	var r HomeRecord
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("the dotfiles record: %w", err)
	}
	if r.Format != HomeFormat {
		return nil, fmt.Errorf("the dotfiles record is format %d, not %d", r.Format, HomeFormat)
	}
	return &r, nil
}

// MarshalHome returns the bytes of a HomeRecord, with Format set.
func MarshalHome(r HomeRecord) ([]byte, error) {
	r.Format = HomeFormat
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
