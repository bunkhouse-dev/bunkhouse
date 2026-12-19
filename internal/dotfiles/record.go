package dotfiles

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"bunkhouse.io/internal/agent/accountview"
)

// RecordFile is the session hook's record in a home, relative to the
// home (accountview.HomeRecord): for each managed path, the hash of what
// the hook last wrote there. The hook writes a managed file only where it
// is absent or still holds that, so a file the person changed is left
// alone.
const RecordFile = accountview.StateDir + "/" + accountview.HomeRecordName

// BackupDir is where pull keeps the files it replaces in a home, relative
// to the home: <BackupDir>/<time>/<path>, beside the hook's own backups.
const BackupDir = accountview.StateDir + "/" + accountview.BackupDir

// ReadRecord reads the hook's record in home. A home without one has an
// empty record.
func ReadRecord(home string) (*accountview.HomeRecord, error) {
	data, err := os.ReadFile(filepath.Join(home, RecordFile))
	if errors.Is(err, fs.ErrNotExist) {
		return &accountview.HomeRecord{Format: accountview.HomeFormat}, nil
	}
	if err != nil {
		return nil, err
	}
	rec, err := accountview.ParseHome(data)
	if err != nil {
		return nil, fmt.Errorf("~/%s: %v", RecordFile, err)
	}
	return rec, nil
}

// Hashes are the hashes the record holds, by path.
func Hashes(rec *accountview.HomeRecord) map[string]string {
	out := map[string]string{}
	if rec != nil {
		for p, f := range rec.Files {
			out[p] = f.Hash
		}
	}
	return out
}

// Recorded updates the hook's record in home: each path of set now holds
// what the hook would have written, unchanged, so that the hook counts the
// file as its own and the next version of the policy's reaches it. The
// rest of the record is kept.
func Recorded(home string, set map[string]accountview.HomeFile) error {
	rec, err := ReadRecord(home)
	if err != nil {
		return err
	}
	if rec.Files == nil {
		rec.Files = map[string]accountview.HomeFile{}
	}
	for p, f := range set {
		rec.Files[p] = accountview.HomeFile{Hash: f.Hash, Source: f.Source}
	}
	data, err := accountview.MarshalHome(*rec)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	defer root.Close()
	return writeRoot(root, filepath.FromSlash(RecordFile), data, 0o600)
}

// Restore puts data at path in home with mode, after keeping the file
// that is there under backup, a slash path in home, at the same path. It
// returns where it kept the file, or "" when there was none. It never
// follows a link out of the home, and refuses to replace a link or a
// directory.
func Restore(home, path string, data []byte, mode int64, backup string) (string, error) {
	root, err := os.OpenRoot(home)
	if err != nil {
		return "", err
	}
	defer root.Close()
	name := filepath.FromSlash(path)
	kept := ""
	info, err := root.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return "", err
	case info.Mode()&fs.ModeSymlink != 0:
		return "", fmt.Errorf("%s is a symbolic link in your home: remove it first, so that pull does not write through it", path)
	case !info.Mode().IsRegular():
		return "", fmt.Errorf("%s is not a regular file in your home: move it away first", path)
	default:
		old, err := root.ReadFile(name)
		if err != nil {
			return "", err
		}
		kept = backup + "/" + path
		if err := writeRoot(root, filepath.FromSlash(kept), old, info.Mode().Perm()); err != nil {
			return "", fmt.Errorf("keeping your %s before replacing it: %w", path, err)
		}
	}
	return kept, writeRoot(root, name, data, os.FileMode(mode))
}

// BackupName is the directory under BackupDir for a pull at now.
func BackupName(now time.Time) string {
	return BackupDir + "/" + now.UTC().Format("2006-01-02T15-04-05Z")
}

// writeRoot writes a file whole under root: to a new file beside it, then
// renamed into place, so that a link in its place is replaced and not
// followed. New directories are private to the person.
func writeRoot(root *os.Root, name string, data []byte, mode os.FileMode) error {
	if err := root.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(name), ".bunkhouse-"+hex.EncodeToString(random[:]))
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = root.Rename(tmp, name)
	}
	if err != nil {
		root.Remove(tmp)
	}
	return err
}

// ShortHash is a hash cut for a person to read: sha256:7c1e2b3a4d5f...
func ShortHash(h string) string {
	if i := strings.IndexByte(h, ':'); i >= 0 && len(h) > i+13 {
		return h[:i+13] + "..."
	}
	return h
}
