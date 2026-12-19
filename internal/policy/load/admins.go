package load

import (
	"crypto/ed25519"
	"regexp"

	"bunkhouse.io/internal/policy/yamlprofile"
	"bunkhouse.io/internal/signing"
)

// orgID is the form of org_id. C1, "admins.yaml": "org_id matches
// ^org-[a-z0-9]{10}$".
var orgID = regexp.MustCompile(`^org-[a-z0-9]{10}$`)

// The bounds of ttl, in seconds. C1, "admins.yaml": "ttl.privileged is at
// least 5m and at most ttl.login. ttl.login is at most 30d."
const (
	minPrivilegedTTL = 5 * 60
	maxLoginTTL      = 30 * 24 * 60 * 60
)

// admins reads admins.yaml and carries out the rules of its section that
// need no other file and no history:
//
//   - every key of the example is present but require_security_keys, which
//     "is either true or left out";
//   - org_id has its form, and epoch is at least 1;
//   - "Each of the three quorums is at least 1 and at most the number of
//     admins";
//   - the bounds of ttl;
//   - each admin key is a key line of one of the four allowed types, only
//     the two sk- types under require_security_keys, and "A key may appear
//     only once in the file";
//   - a bundle key has an Ed25519 key and a not_after;
//   - bundle_keys is the last top-level key, in block style.
//
// The admin and bundle key names (check 2) and the counts (check 15) are
// checked with the other files. Two bundle keys with one Ed25519 key are
// refused here: C1 says a removed key is "never listed again, under any
// name", and two names for one key in one file is the same thing at once.
func admins(r *Report, path string, data []byte) *Admins {
	f := &yamlFile{r: r, path: path}
	root := f.parse(data)
	if root == nil {
		return nil
	}
	a := &Admins{Pos: f.node(root)}
	top, _ := f.fields(root, a.Pos, "admins.yaml",
		[]string{"schema", "org_id", "epoch", "quorum", "ttl", "admins", "bundle_keys"},
		[]string{"require_security_keys"})

	if e, ok := top["org_id"]; ok {
		if v, ok := f.str(e.Value); ok {
			a.OrgID = v
			if !orgID.MatchString(v.V) {
				f.block(1, v.Pos, "org_id is %s: it is org- and 10 lowercase letters or digits", Quote(v.V))
			}
		}
	}
	if e, ok := top["epoch"]; ok {
		if v, ok := f.integer(e.Value); ok {
			a.Epoch = v
			if v.V < 1 {
				f.block(1, v.Pos, "epoch is 0: it starts at 1")
			}
		}
	}
	if e, ok := top["require_security_keys"]; ok {
		if v, ok := f.boolean(e.Value); ok {
			a.RequireSecurityKeys = v
			if !v {
				f.block(1, f.node(e.Value), "require_security_keys is false: the setting is either true or left out")
			}
		}
	}
	if e, ok := top["admins"]; ok {
		a.AdminsPos = f.entry(e)
		a.Admins = adminList(f, e.Value, a.RequireSecurityKeys)
	}
	// The quorums are compared with the number of admins only when admins
	// is a mapping, and each name under it counts, so that one mistake is
	// reported once.
	adminsRead := top["admins"].Value != nil && top["admins"].Value.Kind == yamlprofile.Mapping
	adminCount := 0
	if adminsRead {
		adminCount = len(top["admins"].Value.Entries)
	}
	if e, ok := top["quorum"]; ok {
		a.Quorum.Pos = f.entry(e)
		q, _ := f.fields(e.Value, a.Quorum.Pos, "quorum", []string{"admins", "privileged", "approval"}, nil)
		for _, quorum := range []struct {
			key string
			dst *Value[int64]
		}{{"admins", &a.Quorum.Admins}, {"privileged", &a.Quorum.Privileged}, {"approval", &a.Quorum.Approval}} {
			key, dst := quorum.key, quorum.dst
			qe, ok := q[key]
			if !ok {
				continue
			}
			v, ok := f.integer(qe.Value)
			if !ok {
				continue
			}
			*dst = v
			switch {
			case v.V < 1:
				f.block(1, v.Pos, "quorum.%s is 0: each quorum is at least 1", key)
			case adminsRead && v.V > int64(adminCount):
				f.block(1, v.Pos, "quorum.%s is %d and there are %d admins: a quorum is at most the number of admins", key, v.V, adminCount)
			}
		}
	}
	if e, ok := top["ttl"]; ok {
		a.TTL.Pos = f.entry(e)
		t, _ := f.fields(e.Value, a.TTL.Pos, "ttl", []string{"login", "privileged"}, nil)
		login, loginOK := Value[int64]{}, false
		if te, ok := t["login"]; ok {
			if login, loginOK = f.duration(te.Value); loginOK {
				a.TTL.Login = login
				if login.V > maxLoginTTL {
					f.block(1, login.Pos, "ttl.login is more than 30d: it is at most 30d")
				}
			}
		}
		if te, ok := t["privileged"]; ok {
			if v, ok := f.duration(te.Value); ok {
				a.TTL.Privileged = v
				switch {
				case v.V < minPrivilegedTTL:
					f.block(1, v.Pos, "ttl.privileged is less than 5m: it is at least 5m")
				case loginOK && v.V > login.V:
					f.block(1, v.Pos, "ttl.privileged is longer than ttl.login: it is at most ttl.login")
				}
			}
		}
	}
	if e, ok := top["bundle_keys"]; ok {
		a.BundleKeysPos = f.entry(e)
		a.BundleKeys = bundleKeys(f, e.Value)
		f.appendable(root, "bundle_keys")
	}
	return a
}

// adminList reads the admins mapping.
func adminList(f *yamlFile, n *yamlprofile.Node, requireSK bool) []Admin {
	var out []Admin
	seen := map[string]Pos{}
	for _, e := range f.mapping(n, "admins") {
		admin := Admin{Pos: f.entry(e), Name: e.Key}
		fields, ok := f.fields(e.Value, admin.Pos, "the admin "+Quote(e.Key), []string{"keys"}, nil)
		if !ok {
			continue
		}
		if ke, ok := fields["keys"]; ok {
			for _, v := range f.strings(ke.Value, "the keys of "+Quote(e.Key)) {
				key, problem := parseKey(v.V)
				if problem != "" {
					f.block(1, v.Pos, "%s", problem)
					continue
				}
				key.Pos = v.Pos
				if requireSK && !SecurityKey(key.Type) {
					f.block(1, v.Pos, "the key is of type %s, and require_security_keys is true: every admin key is then of type %s or %s", key.Type, KeyTypeEd25519SK, KeyTypeECDSASK)
				}
				if first, dup := seen[key.String()]; dup {
					f.block(1, v.Pos, "this key is also listed at line %d: a key may appear only once in admins.yaml", first.Line)
					continue
				}
				seen[key.String()] = v.Pos
				admin.Keys = append(admin.Keys, key)
			}
		}
		out = append(out, admin)
	}
	return out
}

// bundleKeys reads the bundle_keys mapping.
func bundleKeys(f *yamlFile, n *yamlprofile.Node) []BundleKey {
	var out []BundleKey
	seen := map[string]Pos{}
	for _, e := range f.mapping(n, "bundle_keys") {
		key := BundleKey{Pos: f.entry(e), Name: e.Key}
		fields, ok := f.fields(e.Value, key.Pos, "the bundle key "+Quote(e.Key), []string{"ed25519", "not_after"}, nil)
		if !ok {
			continue
		}
		if ke, ok := fields["ed25519"]; ok {
			if v, ok := f.str(ke.Value); ok {
				pub, err := signing.ParseEd25519Key(v.V)
				switch {
				case err != nil:
					f.block(1, v.Pos, "ed25519 is not an Ed25519 public key: it is the base64 of 32 bytes that are not a point of small order")
				case seen[v.V].Line != 0:
					f.block(1, v.Pos, "this Ed25519 key is also listed at line %d: a bundle key is listed under one name", seen[v.V].Line)
				default:
					seen[v.V] = v.Pos
					key.Ed25519 = Value[ed25519.PublicKey]{Pos: v.Pos, V: pub}
				}
			}
		}
		if ne, ok := fields["not_after"]; ok {
			if v, ok := f.timestamp(ne.Value); ok {
				key.NotAfter = v
			}
		}
		out = append(out, key)
	}
	return out
}
