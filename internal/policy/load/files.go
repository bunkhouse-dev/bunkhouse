package load

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/yamlprofile"
	"bunkhouse.io/internal/signing"
)

// groups reads groups.yaml. C1 gives each group a gid and members, "users or
// other groups", and both are required here: a group with no members writes
// members: []. groups is the last top-level key, since the allocator appends
// to it.
func groups(r *Report, path string, data []byte) []Group {
	f := &yamlFile{r: r, path: path}
	root := f.parse(data)
	if root == nil {
		return nil
	}
	top, _ := f.fields(root, f.node(root), path, []string{"schema", "groups"}, nil)
	e, ok := top["groups"]
	if !ok {
		return nil
	}
	f.appendable(root, "groups")
	var out []Group
	for _, ge := range f.mapping(e.Value, "groups") {
		g := Group{Pos: f.entry(ge), Name: ge.Key}
		fields, ok := f.fields(ge.Value, g.Pos, "the group "+Quote(ge.Key), []string{"gid", "members"}, nil)
		if !ok {
			continue
		}
		if v, ok := fields["gid"]; ok {
			g.GID, _ = f.integer(v.Value)
		}
		if v, ok := fields["members"]; ok {
			g.Members = f.refs(v.Value, "members of "+Quote(ge.Key), "user", "group")
		}
		out = append(out, g)
	}
	return out
}

// shell is the form of a shell. C1, "people/extras.yaml".
var shell = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,63}$`)

// dotfilesMethods are the values of dotfiles.method.
var dotfilesMethods = []string{"chezmoi", "yadm", "stow", "install.sh"}

// extras reads people/extras.yaml. C1: "Keyed by the username of a person or
// service account. Every key is optional." shell has its form; dotfiles,
// "when present, has both repo and method. repo is an https:// URL of at
// most 200 characters. method is one of the four values shown." Whether
// each username is an account is check 5.
func extras(r *Report, path string, data []byte) []Extra {
	f := &yamlFile{r: r, path: path}
	root := f.parse(data)
	if root == nil {
		return nil
	}
	top, _ := f.fields(root, f.node(root), path, []string{"schema", "people"}, nil)
	e, ok := top["people"]
	if !ok {
		return nil
	}
	var out []Extra
	for _, pe := range f.mapping(e.Value, "people") {
		x := Extra{Pos: f.entry(pe), Username: pe.Key}
		fields, ok := f.fields(pe.Value, x.Pos, "the entry "+Quote(pe.Key), nil, []string{"shell", "dotfiles"})
		if !ok {
			continue
		}
		if v, ok := fields["shell"]; ok {
			if s, ok := f.str(v.Value); ok {
				if !shell.MatchString(s.V) {
					f.block(1, s.Pos, "the shell %s is not an absolute path of 2 to 64 characters of A-Z, a-z, 0-9, \".\", \"_\", \"/\" and \"-\"", Quote(s.V))
				}
				x.Shell = s
			}
		}
		if v, ok := fields["dotfiles"]; ok {
			d := &Dotfiles{Pos: f.entry(v)}
			df, ok := f.fields(v.Value, d.Pos, "dotfiles", []string{"repo", "method"}, nil)
			if ok {
				if rv, ok := df["repo"]; ok {
					if s, ok := f.str(rv.Value); ok {
						if !httpsURL(s.V) {
							f.block(1, s.Pos, "the repo %s is not an https:// URL of at most 200 characters", Quote(s.V))
						}
						d.Repo = s.V
					}
				}
				if mv, ok := df["method"]; ok {
					d.Method, _ = f.oneOf(mv.Value, "method", dotfilesMethods...)
				}
				x.Dotfiles = d
			}
		}
		out = append(out, x)
	}
	return out
}

// uriChars are the characters RFC 3986 allows in a URI.
var uriChars = regexp.MustCompile(`^[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+$`)

// hostName is a DNS name or an IPv4 address; an IPv6 literal is in
// brackets, which url.URL.Hostname removes.
var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$|^[0-9A-Fa-f:.]+$`)

// httpsURL reports whether s is an https:// URL of at most 200 characters.
// C1 says no more than that; the stricter reading taken here is a URI of
// RFC 3986's characters whose host is a DNS name or an IP address, so that a
// placeholder such as https://<host>/ is refused.
func httpsURL(s string) bool {
	if len(s) > 200 || !strings.HasPrefix(s, "https://") || !uriChars.MatchString(s) {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && hostName.MatchString(u.Hostname())
}

// tagKeys are every key of a tag file, of either kind. Which kind each is
// allowed on is check 6.
var tagKeys = []string{"kind", "login", "admin_only", "standing_admins", "allowed_local_groups", "sudo", "local_groups", "addons", "shared_folders", "nfs_exports", "nfs_mounts", "user_limits"}

// tag reads machines/<tag>.yaml. Each key has the type C1's table gives it,
// and kind is protected or delegated; "A file without it is protected." The
// rules that tie the keys to the kind, and the references, are checks 5
// and 6.
func tag(r *Report, path, name string, data []byte) (Tag, bool) {
	t := Tag{Pos: Pos{File: path}, Name: name, Kind: "protected", Keys: map[string]Pos{}}
	f := &yamlFile{r: r, path: path}
	root := f.parse(data)
	if root == nil {
		return t, false
	}
	top, _ := f.fields(root, f.node(root), path, []string{"schema"}, tagKeys)
	for key, e := range top {
		if key != "schema" {
			t.Keys[key] = f.entry(e)
		}
	}
	if e, ok := top["kind"]; ok {
		// A kind that is not one of the two is reported, and the tag is
		// kept with no kind, so that the checks that need a kind skip it.
		t.Kind, _ = f.oneOf(e.Value, "kind", "protected", "delegated")
	}
	if e, ok := top["login"]; ok {
		t.Login = f.refs(e.Value, "login", "user", "group")
	}
	if e, ok := top["admin_only"]; ok {
		t.AdminOnly, _ = f.boolean(e.Value)
	}
	if e, ok := top["standing_admins"]; ok {
		t.StandingAdmins = f.refs(e.Value, "standing_admins", "user")
	}
	if e, ok := top["allowed_local_groups"]; ok {
		t.AllowedLocalGroups = f.strings(e.Value, "allowed_local_groups")
	}
	if e, ok := top["sudo"]; ok {
		t.Sudo = f.refs(e.Value, "sudo", "user", "group")
	}
	if e, ok := top["local_groups"]; ok {
		for _, le := range f.mapping(e.Value, "local_groups") {
			t.LocalGroups = append(t.LocalGroups, LocalGroup{
				Pos:     f.entry(le),
				Name:    le.Key,
				Members: f.refs(le.Value, "local_groups."+le.Key, "user", "group"),
			})
		}
	}
	if e, ok := top["addons"]; ok {
		t.Addons = f.strings(e.Value, "addons")
	}
	if e, ok := top["shared_folders"]; ok {
		t.SharedFolders = sharedFolders(f, e.Value)
	}
	if e, ok := top["nfs_exports"]; ok {
		t.NFSExports = nfsExports(f, e.Value)
	}
	if e, ok := top["nfs_mounts"]; ok {
		t.NFSMounts = nfsMounts(f, e.Value)
	}
	if e, ok := top["user_limits"]; ok {
		t.UserLimits = userLimits(f, f.entry(e), e.Value)
	}
	return t, true
}

// userLimits reads a tag's user_limits. C1: "a mapping with at least one of
// memory, cpus and tasks": memory a size, cpus a decimal, read in
// hundredths of a CPU, and tasks an integer. Their bounds are check 6.
func userLimits(f *yamlFile, at Pos, n *yamlprofile.Node) *UserLimits {
	fields, ok := f.fields(n, at, "user_limits", nil, []string{"memory", "cpus", "tasks"})
	if !ok {
		return nil
	}
	u := &UserLimits{Pos: at}
	if len(n.Entries) == 0 {
		f.block(1, at, "user_limits is empty: it has at least one of memory, cpus and tasks, and is left out when the tag sets no limit")
	}
	if e, ok := fields["memory"]; ok {
		if v, err := yamlprofile.Size(e.Value); err != nil {
			f.fail(err)
		} else {
			u.Memory = Value[int64]{Pos: f.node(e.Value), V: v}
		}
	}
	if e, ok := fields["cpus"]; ok {
		if v, err := yamlprofile.Decimal(e.Value); err != nil {
			f.fail(err)
		} else {
			u.CPUs = Value[int64]{Pos: f.node(e.Value), V: v}
		}
	}
	if e, ok := fields["tasks"]; ok {
		u.Tasks, _ = f.integer(e.Value)
	}
	return u
}

// sharedFolders reads a tag's shared_folders. C1: "at most 16 entries. Each
// has path and group, and may have needs_mount and read_only_for." path and
// needs_mount have the form names.SharedFolder and names.NeedsMount check,
// group and read_only_for are group: references, and no two entries share
// a path or have one inside the other. Whether the groups resolve is check
// 5.
func sharedFolders(f *yamlFile, n *yamlprofile.Node) []SharedFolder {
	items, ok := f.sequence(n, "shared_folders")
	if !ok {
		return nil
	}
	if len(items) > names.MaxSharedFolders {
		f.block(1, f.node(n), "shared_folders has %d entries, over the limit of %d", len(items), names.MaxSharedFolders)
	}
	var out []SharedFolder
	for _, item := range items {
		sf := SharedFolder{Pos: f.node(item)}
		fields, ok := f.fields(item, sf.Pos, "an entry of shared_folders", []string{"path", "group"}, []string{"needs_mount", "read_only_for"})
		if !ok {
			continue
		}
		e, hasPath := fields["path"]
		if hasPath {
			if v, ok := f.str(e.Value); ok {
				sf.Path = v
				if err := SharedFolderPath(v.V); err != nil {
					f.block(1, v.Pos, "%v", err)
				}
			}
		}
		if e, ok := fields["group"]; ok {
			if v, ok := f.str(e.Value); ok {
				sf.Group, _ = f.ref(v, "group", "group")
			}
		}
		if e, ok := fields["needs_mount"]; ok {
			if v, ok := f.str(e.Value); ok {
				sf.NeedsMount = v
				if err := NeedsMount(v.V, sf.Path.V); err != nil {
					f.block(1, v.Pos, "%v", err)
				}
			}
		}
		if e, ok := fields["read_only_for"]; ok {
			if v, ok := f.str(e.Value); ok {
				if ref, ok := f.ref(v, "read_only_for", "group"); ok {
					sf.ReadOnlyFor = &ref
					if ref.Name == sf.Group.Name {
						f.block(1, v.Pos, "read_only_for is the folder's own group: it names another group, which may read the folder and not write it")
					}
				}
			}
		}
		for _, other := range out {
			if a, b := other.Path.V, sf.Path.V; a != "" && b != "" && (a == b || strings.HasPrefix(b, a+"/") || strings.HasPrefix(a, b+"/")) {
				f.block(1, sf.Path.Pos, "the shared folder %s is %s, which this tag also shares: no two entries share a path or have one inside the other", Quote(b), Quote(a))
			}
		}
		out = append(out, sf)
	}
	return out
}

// SharedFolderPath checks the path of a shared folder, and words what is
// wrong as bunkhouse check does, so that a tool that writes one refuses it
// in the same words.
func SharedFolderPath(path string) error {
	if err := names.SharedFolder(path); err != nil {
		return fmt.Errorf("the shared folder %s is not a shared folder path: %v", Quote(path), err)
	}
	return nil
}

// NeedsMount checks the needs_mount of the shared folder at path, in the
// words of bunkhouse check, as SharedFolderPath does.
func NeedsMount(mount, path string) error {
	if err := names.NeedsMount(mount, path); err != nil {
		return fmt.Errorf("needs_mount is %s: %v", Quote(mount), err)
	}
	return nil
}

// enrolled reads machines/enrolled.yaml. Each host has host_key,
// age_recipient, tags and enrolled_at, all required; host_key is "ed25519:
// and the base64 of the 32-byte public key"; the recipient is a classic
// X25519 recipient; tags are tag: references. "No two hosts share a name, a
// host_key or an age_recipient." hosts is the last top-level key, since
// bunkhouse enroll appends to it. fetch_key is optional: "an ssh-ed25519
// public key, as a line of authorized_keys", and no two hosts share one.
func enrolled(r *Report, path string, data []byte) []Host {
	f := &yamlFile{r: r, path: path}
	root := f.parse(data)
	if root == nil {
		return nil
	}
	top, _ := f.fields(root, f.node(root), path, []string{"schema", "hosts"}, nil)
	e, ok := top["hosts"]
	if !ok {
		return nil
	}
	f.appendable(root, "hosts")
	var out []Host
	keys, recipients, fetchKeys := map[string]Pos{}, map[string]Pos{}, map[string]Pos{}
	for _, he := range f.mapping(e.Value, "hosts") {
		h := Host{Pos: f.entry(he), Name: he.Key}
		fields, ok := f.fields(he.Value, h.Pos, "the host "+Quote(he.Key), []string{"host_key", "age_recipient", "tags", "enrolled_at"}, []string{"fetch_key"})
		if !ok {
			continue
		}
		if v, ok := fields["host_key"]; ok {
			if s, ok := f.str(v.Value); ok {
				if _, problem := parseHostKey(s.V); problem != "" {
					f.block(1, s.Pos, "%s", problem)
				} else if first, dup := keys[s.V]; dup {
					f.block(1, s.Pos, "this host_key is also the key of the host at line %d: no two hosts share a host_key", first.Line)
				} else {
					keys[s.V] = s.Pos
					h.HostKey = s
				}
			}
		}
		if v, ok := fields["age_recipient"]; ok {
			if s, ok := f.str(v.Value); ok {
				if !ageRecipient.MatchString(s.V) {
					f.block(1, s.Pos, "age_recipient %s is not a classic X25519 recipient: age1 and 58 characters", Quote(s.V))
				} else if first, dup := recipients[s.V]; dup {
					f.block(1, s.Pos, "this age_recipient is also the recipient of the host at line %d: no two hosts share an age_recipient", first.Line)
				} else {
					recipients[s.V] = s.Pos
					h.AgeRecipient = s
				}
			}
		}
		if v, ok := fields["tags"]; ok {
			h.TagsPos = f.node(v.Value)
			h.Tags = f.refs(v.Value, "tags", "tag")
		}
		if v, ok := fields["enrolled_at"]; ok {
			if t, ok := f.timestamp(v.Value); ok {
				h.EnrolledAt = t.V
			}
		}
		if v, ok := fields["fetch_key"]; ok {
			if s, ok := f.str(v.Value); ok {
				if key, problem := ParseFetchKey(s.V); problem != "" {
					f.block(1, s.Pos, "%s", problem)
				} else if first, dup := fetchKeys[key]; dup {
					f.block(1, s.Pos, "this fetch_key is also the key of the host at line %d: no two hosts share a fetch_key", first.Line)
				} else {
					fetchKeys[key] = s.Pos
					h.FetchKey = s
				}
			}
		}
		out = append(out, h)
	}
	return out
}

// Enrolled reads machines/enrolled.yaml alone, for a tool that needs its
// hosts and not the rest of the policy. It returns an error with the first
// blocking finding.
func Enrolled(data []byte) ([]Host, error) {
	var r Report
	hosts := enrolled(&r, "machines/enrolled.yaml", data)
	for _, f := range r.Findings {
		if f.Severity == Blocking {
			return nil, errors.New(f.String())
		}
	}
	return hosts, nil
}

// ParseFetchKey reads a host's fetch_key: "an ssh-ed25519 public key, as a
// line of authorized_keys", with a comment or none. It returns the key
// without its comment, as ssh-ed25519 and the base64, or what is wrong.
func ParseFetchKey(s string) (string, string) {
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(s))
	switch {
	case err != nil || len(options) > 0 || len(rest) > 0 || strings.ContainsAny(s, "\n\r"):
		return "", fmt.Sprintf("fetch_key %s is not a public key as a line of authorized_keys", Quote(s))
	case key.Type() != ssh.KeyAlgoED25519:
		return "", fmt.Sprintf("fetch_key is a %s key: it is an ssh-ed25519 key", key.Type())
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), ""
}

// parseHostKey reads a host key: "ed25519: and the base64 of the 32-byte
// public key", which C2 says is not a point of small order. It returns what
// is wrong, or "".
func parseHostKey(s string) ([]byte, string) {
	encoded, ok := strings.CutPrefix(s, "ed25519:")
	if !ok {
		return nil, "a host_key is ed25519: and the base64 of the 32-byte public key, and this one does not start with ed25519:"
	}
	key, err := signing.ParseEd25519Key(encoded)
	if err != nil {
		return nil, "the host_key is not ed25519: and an Ed25519 public key: the base64 of 32 bytes that are not a point of small order"
	}
	return key, ""
}
