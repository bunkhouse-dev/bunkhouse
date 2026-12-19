package signing

import (
	"crypto/sha256"
	"fmt"
	"slices"
)

// SecretScope returns the scope of a secret: C2, "A secret names its signed
// scope". It is the SHA-256 of the canonical bytes of an object with exactly
// org_id, name, generation, tags (sorted), readers, group and gid, where group
// and gid are null when readers is root. env_var, home_link, services and
// restart are not part of it.
//
// orgID is the org_id of the admins record, which the snapshot's equals.
//
// It fails only when s breaks a value rule that ParseSnapshot enforces, for
// example a negative generation, or a group secret without a group: a secret
// taken from a parsed snapshot always has a scope.
func SecretScope(orgID string, s SnapshotSecret) (Hash, error) {
	if s.Generation < 1 {
		return Hash{}, fmt.Errorf("secret %s: generation %d is not at least 1", quote(s.Name), s.Generation)
	}
	if len(s.Tags) == 0 {
		return Hash{}, fmt.Errorf("secret %s has no tags", quote(s.Name))
	}
	group, gid := Value(Null{}), Value(Null{})
	switch s.Readers {
	case ReadersRoot:
		if s.Group != "" || s.GID != 0 {
			return Hash{}, fmt.Errorf("secret %s is root only and names a group", quote(s.Name))
		}
	case ReadersGroup:
		if s.Group == "" || s.GID == 0 {
			return Hash{}, fmt.Errorf("secret %s is read by a group and lacks group or gid", quote(s.Name))
		}
		group, gid = String(s.Group), Int(s.GID)
	default:
		return Hash{}, fmt.Errorf("secret %s: readers is %s, not root or group", quote(s.Name), quote(string(s.Readers)))
	}
	tags := slices.Sorted(slices.Values(s.Tags))
	b, err := Canonical(Object{
		{Name: "generation", Value: Int(s.Generation)},
		{Name: "gid", Value: gid},
		{Name: "group", Value: group},
		{Name: "name", Value: String(s.Name)},
		{Name: "org_id", Value: String(orgID)},
		{Name: "readers", Value: String(string(s.Readers))},
		{Name: "tags", Value: stringsValue(tags)},
	})
	if err != nil {
		return Hash{}, fmt.Errorf("secret %s: %v", quote(s.Name), err)
	}
	return sha256.Sum256(b), nil
}
