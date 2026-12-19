package edit

import (
	"fmt"
	"strings"
	"time"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/signing"
)

// AdminsFile is the file of the admins and the bundle keys.
const AdminsFile = "admins.yaml"

// NewBundleKey is a bundle key to list in admins.yaml.
type NewBundleKey struct {
	// Name is the key's name under bundle_keys.
	Name string

	// Public is the base64 of its Ed25519 public key.
	Public string

	// NotAfter is when it expires.
	NotAfter time.Time
}

// AddBundleKey appends k under bundle_keys in admins.yaml. C1, "Who writes
// each file": admins.yaml is people's, and "Tools may append a bundle key";
// bundle_keys is the last top-level key, so the entry goes at the end of the
// file and nothing else changes.
//
// It refuses a key that cannot be listed: a name or a public key that
// admins.yaml or any record of admins.chain.json has listed, since "Once a
// record leaves a key out, the key is retired: neither its id nor its
// ed25519 value may appear in any later record" (C2); a not_after that is
// not after now or more than 90 days after it; and a ninth key, since there
// are "1 to 8 bundle keys". Taking a key out is not appending, so a tool does
// not do it: BundleKeyLines says which lines a person deletes.
func AddBundleKey(src source.Source, now time.Time, k NewBundleKey) (*Change, error) {
	s, err := open(src, now)
	if err != nil {
		return nil, err
	}
	if s.p.Admins == nil {
		return nil, fmt.Errorf("there is no %s", AdminsFile)
	}
	if err := names.BundleKey(k.Name); err != nil {
		return nil, fmt.Errorf("the bundle key name %q: %w", k.Name, err)
	}
	pub, err := signing.ParseEd25519Key(k.Public)
	if err != nil {
		return nil, err
	}
	switch {
	case !k.NotAfter.After(now):
		return nil, fmt.Errorf("not_after %s is not after now", k.NotAfter.UTC().Format(time.RFC3339))
	case k.NotAfter.After(now.Add(signing.MaxBundleKeyLife * time.Second)):
		return nil, fmt.Errorf("not_after %s is more than 90 days from now: a bundle key lasts at most 90 days from the moment it is signed", k.NotAfter.UTC().Format(time.RFC3339))
	}
	listed, err := s.bundleKeysEver()
	if err != nil {
		return nil, err
	}
	for _, l := range listed {
		switch {
		case l.ID == k.Name:
			return nil, fmt.Errorf("the bundle key name %s is listed already, or was: a name is never listed again (C2, \"Bundle keys are never reused\")", k.Name)
		case pub.Equal(l.Key):
			return nil, fmt.Errorf("this public key is listed already as %s, or was: a bundle key is never listed again", l.ID)
		}
	}
	if n := len(s.p.Admins.BundleKeys); n >= signing.MaxBundleKeys {
		return nil, fmt.Errorf("%s lists %d bundle keys, the most there may be: delete the lines of one that has expired, then run this again", AdminsFile, n)
	}
	data, _, err := s.read(AdminsFile)
	if err != nil {
		return nil, err
	}
	// The state passed the checks, so bundle_keys is the last top-level
	// key, in block style, and lists at least one key: never {}.
	entry := fmt.Sprintf("  %s:\n    ed25519: %q\n    not_after: %s\n", k.Name, k.Public, k.NotAfter.UTC().Format(time.RFC3339))
	return &Change{
		Files:   map[string][]byte{AdminsFile: appendText(data, entry)},
		Summary: "add the bundle key " + k.Name,
	}, nil
}

// BundleKeyName returns the name for a new bundle key made at now:
// build-YYYY-MM-DD, or with -2, -3 and so on after it when that name is
// listed already or was.
func BundleKeyName(src source.Source, now time.Time) (string, error) {
	s := &state{src: src}
	listed, err := s.bundleKeysEver()
	if err != nil {
		return "", err
	}
	base := "build-" + now.UTC().Format("2006-01-02")
	name := base
	for i := 2; ; i++ {
		taken := false
		for _, l := range listed {
			taken = taken || l.ID == name
		}
		if !taken {
			return name, nil
		}
		name = fmt.Sprintf("%s-%d", base, i)
	}
}

// BundleKeyLines returns the lines of admins.yaml that list the bundle key
// name: the first and the last, counting from 1, and their text. Deleting
// them takes the key out and changes nothing else.
func BundleKeyLines(src source.Source, name string) (first, last int, text string, err error) {
	data, err := src.ReadFile(AdminsFile, load.MaxFileSize)
	if err != nil {
		return 0, 0, "", err
	}
	p, _ := load.Load(src)
	if p.Admins == nil {
		return 0, 0, "", fmt.Errorf("%s does not load", AdminsFile)
	}
	for _, k := range p.Admins.BundleKeys {
		if k.Name == name {
			first = k.Line
		}
	}
	if first == 0 {
		return 0, 0, "", fmt.Errorf("%s lists no bundle key %s", AdminsFile, name)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	// The entry runs to the next key under bundle_keys, which is the last
	// top-level key, or to the end of the file, less blank lines and
	// comments at its end.
	last = first
	for i := first; i < len(lines); i++ {
		l := lines[i]
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			if !strings.HasPrefix(l, "   ") {
				break
			}
			last = i + 1
		}
	}
	return first, last, strings.Join(lines[first-1:last], "\n") + "\n", nil
}

// bundleKeysEver are the bundle keys admins.yaml lists and every record of
// admins.chain.json has listed, by name and public key.
func (s *state) bundleKeysEver() ([]signing.BundleKey, error) {
	var out []signing.BundleKey
	p := s.p
	if p == nil {
		p, _ = load.Load(s.src)
	}
	if p.Admins != nil {
		for _, k := range p.Admins.BundleKeys {
			out = append(out, signing.BundleKey{ID: k.Name, Key: k.Ed25519.V})
		}
	}
	data, ok, err := s.read(signed.ChainFile)
	if err != nil || !ok {
		return out, err
	}
	chain, err := signed.ReadChain(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", signed.ChainFile, err)
	}
	for i, e := range chain {
		r, err := signing.ParseAdminsRecord(e.Payload)
		if err != nil {
			return nil, fmt.Errorf("%s, record %d: %w", signed.ChainFile, i+1, err)
		}
		out = append(out, r.BundleKeys...)
	}
	return out, nil
}
