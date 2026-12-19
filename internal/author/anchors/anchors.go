// Package anchors keeps what the signing tools know about trust on the
// admin's machine: the configured anchor and the tools' memory. C2, "Where
// trust starts".
//
// Where each thing lives, under the user's configuration directory
// (os.UserConfigDir, so $XDG_CONFIG_HOME or ~/.config on Linux), in
// bunkhouse/:
//
//	anchor                 the configured anchor: one anchor and a newline
//	memory/<org_id>        the memory: the anchor of the newest accepted
//	                       policy the tools have verified, per org_id
//	locks/<org_id>         the lock a command holds from reading the memory
//	                       of org_id to writing it
//	snapshots/<org_id>/<h> copies of snapshot payloads the tools have
//	                       verified at the base, named by the 64 hex digits
//	                       of their hash
//
// C2: "Tools ... take the anchor from a command-line option, the
// BUNKHOUSE_ANCHOR environment variable, or the user's own configuration
// file. They never take it from the policy directory". The option comes
// first, then the variable, then the file.
//
// C2: "After each successful verification of the base ... a tool stores, in
// the user's configuration directory and per org_id, the anchor of what it
// verified there: the head, and the snapshot's number and hash."
//
// The copies of snapshots are not part of the memory. They are where the
// tools find "the snapshots in between", which C2 says a tool takes "from
// earlier accepted states of the policy directory ... Each is checked by its
// hash, so any copy will do." Only snapshots that the tools verified as part
// of an accepted state are kept.
package anchors

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"bunkhouse.io/internal/localfile"
	"bunkhouse.io/internal/signing"
)

// EnvAnchor is the environment variable that configures an anchor.
const EnvAnchor = "BUNKHOUSE_ANCHOR"

// Store is the directory that holds the configured anchor and the memory.
type Store struct {
	Dir string
}

// DefaultStore returns the store in the user's configuration directory.
func DefaultStore() (Store, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return Store{}, fmt.Errorf("the user's configuration directory: %w", err)
	}
	return Store{Dir: filepath.Join(dir, "bunkhouse")}, nil
}

// ConfigFile is the path of the configured anchor.
func (s Store) ConfigFile() string { return filepath.Join(s.Dir, "anchor") }

// MemoryFile is the path of the memory for orgID.
func (s Store) MemoryFile(orgID string) string { return filepath.Join(s.Dir, "memory", orgID) }

// Configured is an anchor and where it was configured.
type Configured struct {
	Anchor signing.Anchor
	// From says where: "--anchor", "BUNKHOUSE_ANCHOR" or the path of the
	// configuration file.
	From string
}

// ErrNoAnchor: no anchor is configured anywhere. C2: "none of them runs
// without one".
var ErrNoAnchor = errors.New("no anchor is configured: give --anchor, set BUNKHOUSE_ANCHOR, or write one to the configuration file")

// Configured returns the configured anchor: option when it is not empty,
// then env, the value of BUNKHOUSE_ANCHOR, then the configuration file. A
// value that is not an anchor is an error, never skipped for the next.
func (s Store) Configured(option, env string) (Configured, error) {
	from, text := "--anchor", option
	switch {
	case option != "":
	case env != "":
		from, text = EnvAnchor, env
	default:
		data, err := os.ReadFile(s.ConfigFile())
		if errors.Is(err, fs.ErrNotExist) {
			return Configured{}, ErrNoAnchor
		}
		if err != nil {
			return Configured{}, err
		}
		from = s.ConfigFile()
		if text, err = oneLine(data); err != nil {
			return Configured{}, fmt.Errorf("%s: %w", from, err)
		}
	}
	a, err := signing.ParseAnchor(text)
	if err != nil {
		return Configured{}, fmt.Errorf("the anchor from %s: %w", from, err)
	}
	return Configured{Anchor: a, From: from}, nil
}

// AnyConfigured reports where an anchor is configured, or "" when nowhere.
// Anything in the option, the variable or the file counts, whether or not
// it parses. C2, Genesis: init "refuses to run when an anchor is configured
// anywhere (the option, the environment or the configuration file)".
func (s Store) AnyConfigured(option, env string) (string, error) {
	switch {
	case option != "":
		return "--anchor", nil
	case env != "":
		return EnvAnchor, nil
	}
	_, err := os.Lstat(s.ConfigFile())
	switch {
	case err == nil:
		return s.ConfigFile(), nil
	case errors.Is(err, fs.ErrNotExist):
		return "", nil
	}
	return "", err
}

// Configure writes a to the configuration file. It refuses to replace an
// anchor that is there.
func (s Store) Configure(a signing.Anchor) error {
	if _, err := os.Lstat(s.ConfigFile()); err == nil {
		return fmt.Errorf("%s already holds an anchor", s.ConfigFile())
	}
	return writeFile(s.ConfigFile(), []byte(a.String()+"\n"))
}

// Remembered returns the memory for orgID, or nil when there is none.
func (s Store) Remembered(orgID string) (*signing.Anchor, error) {
	data, err := os.ReadFile(s.MemoryFile(orgID))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	text, err := oneLine(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.MemoryFile(orgID), err)
	}
	a, err := signing.ParseAnchor(text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.MemoryFile(orgID), err)
	}
	if a.OrgID != orgID {
		return nil, fmt.Errorf("%s holds an anchor of %s", s.MemoryFile(orgID), a.OrgID)
	}
	return &a, nil
}

// Lock takes an exclusive lock on the memory of orgID, waiting for it, and
// returns the function that releases it. A command that reads the memory
// and then writes it holds the lock from the read to the write, so that two
// commands at once cannot move the memory backwards: the second reads what
// the first wrote. C2: "The memory moves forward only from the base."
func (s Store) Lock(orgID string) (unlock func(), err error) {
	path := filepath.Join(s.Dir, "locks", orgID)
	if err := localfile.PrivateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := localfile.Lock(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("locking %s: %w", path, err)
	}
	return func() { f.Close() }, nil
}

// Remember stores a as the memory for its org_id, in place of what was
// there. The caller decides that a may replace it: after a verification of
// the base, or by hand (signing.ReplaceMemory).
func (s Store) Remember(a signing.Anchor) error {
	return writeFile(s.MemoryFile(a.OrgID), []byte(a.String()+"\n"))
}

// Keep stores a copy of a snapshot payload that was verified as part of an
// accepted state of orgID.
func (s Store) Keep(orgID string, payload []byte) error {
	h := signing.HashOf(payload)
	path := s.snapshotFile(orgID, h)
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	return writeFile(path, payload)
}

// Find returns the copy of the snapshot of orgID whose hash is h. A copy
// whose bytes do not have that hash is not returned.
func (s Store) Find(orgID string, h signing.Hash) ([]byte, bool) {
	data, err := os.ReadFile(s.snapshotFile(orgID, h))
	if err != nil || signing.HashOf(data) != h {
		return nil, false
	}
	return data, true
}

func (s Store) snapshotFile(orgID string, h signing.Hash) string {
	return filepath.Join(s.Dir, "snapshots", orgID, hex.EncodeToString(h[:]))
}

// oneLine returns the text of a file that holds one line and a newline.
func oneLine(data []byte) (string, error) {
	text, ok := strings.CutSuffix(string(data), "\n")
	if !ok || strings.Contains(text, "\n") {
		return "", errors.New("the file holds one anchor and a newline, and nothing else")
	}
	return text, nil
}

// writeFile writes a file that only its owner reads, whole or not at all:
// to a new file beside it, then renamed into place.
func writeFile(path string, data []byte) error {
	if err := localfile.PrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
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
