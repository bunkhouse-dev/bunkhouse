package secrets

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"bunkhouse.io/internal/localfile"
	"bunkhouse.io/internal/sopsfile/agex25519"
)

// KeyFile is where this laptop keeps its age identity for the organisation:
// <config>/bunkhouse/age/<org_id>.key, where config is the user's
// configuration directory. It is the private key, readable by the person
// alone (localfile: mode 0600, or on Windows an access control list).
func KeyFile(configDir, orgID string) string {
	return filepath.Join(configDir, "bunkhouse", "age", orgID+".key")
}

// ErrNoKey is a laptop with no key for the organisation.
var ErrNoKey = errors.New("this laptop has no key for reading secrets: bunkhouse secret key makes one")

// LoadKey reads the identity in path: age's own form, an AGE-SECRET-KEY-1
// line, with lines starting with # ignored. A key that others can read is
// refused, so that it is noticed and fixed.
func LoadKey(path string) (*agex25519.Identity, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w (it would be %s)", ErrNoKey, path)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := localfile.CheckPrivate(f); err != nil {
		return nil, fmt.Errorf("%w (it is your private key)", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, err
	}
	defer clear(data)
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, err := agex25519.ParseIdentity(line)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", path, err)
		}
		return id, nil
	}
	return nil, fmt.Errorf("%s holds no age identity", path)
}

// MakeKey returns the identity in path, and makes it first when there is
// none: a new classic X25519 identity, in a file that the person alone may
// read, in a directory that they alone may (localfile). made reports that
// it was made now.
func MakeKey(path string, now time.Time) (id *agex25519.Identity, made bool, err error) {
	if _, err := os.Stat(path); err == nil {
		id, err := LoadKey(path)
		return id, false, err
	}
	if err := localfile.PrivateDir(filepath.Dir(path)); err != nil {
		return nil, false, err
	}
	id, err = agex25519.Generate()
	if err != nil {
		return nil, false, err
	}
	f, err := localfile.CreatePrivate(path)
	if err != nil {
		return nil, false, err
	}
	text := fmt.Sprintf("# created: %s\n# public key: %s\n%s\n", now.UTC().Format(time.RFC3339), id.Recipient(), id.String())
	_, err = f.WriteString(text)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
		return nil, false, err
	}
	return id, true, nil
}
