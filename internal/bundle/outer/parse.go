package outer

import (
	"encoding/base64"
	"fmt"
	"strings"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/signing"
)

// The ID ranges of C1, "Names and IDs", as the outer payload uses them. C3,
// R9: "Any managed UID, GID or sub-ID block outside its range rejects the
// bundle." C3, R2: an ID in 25000-39999 comes only from the snapshot, and a
// group from the outer payload has a GID in 40100-59999.
const (
	minUID      = 10000
	maxUID      = 24999
	minGID      = 40100
	maxGID      = 59999
	subIDBase   = 1879048192
	subIDBlock  = 65536
	maxSubIDTop = 2147287040 // the start of the last block, 1879048192 + 65536 × 4,093
)

// rules is how the outer payload is decoded: within the size of bundle.json,
// which holds it, and with strings outside ASCII, which only gecos may use.
// Parse holds every other string to a rule that allows printable ASCII only.
var rules = signing.Rules{MaxBytes: signing.MaxBundleFile, Unicode: true}

// Parse reads an outer payload. The caller has checked the bundle signature
// over these bytes (step 4 of "How a host verifies a bundle" in C2); Parse
// does steps 5 and 10 as far as the payload can be checked on its own (see the
// package comment for what is left).
//
// Any error is an *Error, and its Outcome is Reject.
func Parse(payload []byte) (*Payload, error) {
	obj, err := signing.Decode(payload, rules)
	if err != nil {
		return nil, rejectErr("", err)
	}
	p, e := parsePayload(obj)
	if e != nil {
		return nil, e
	}
	return p, nil
}

// The members of each object of the outer payload, from the table under
// "Outer bundle" in C2. C2, Value rules: "An object has exactly the members
// its table lists."
var (
	payloadMembers = []string{"format", "org_id", "epoch", "serial", "issued_at", "source_id", "admins_head",
		"privileged", "lineage", "approvals", "accounts", "groups", "tags", "secrets", "dotfiles", "admin_dotfiles"}
	lineageMembers      = []string{"snapshot", "last_carried"}
	accountMembers      = []string{"username", "uid", "gecos", "shell", "status", "keys"}
	accountOptional     = []string{"subid_start", "service", "dotfiles"}
	repoMembers         = []string{"repo", "method"}
	groupMembers        = []string{"name", "gid", "members"}
	tagMembers          = []string{"name", "login", "local_groups"}
	tagOptional         = []string{"sudo", "addons", "shared_folders", "nfs_exports", "nfs_mounts", "user_limits"}
	userLimitsOptional  = []string{"memory_max", "cpu_quota", "tasks_max"}
	folderMembers       = []string{"path", "group"}
	folderOptional      = []string{"needs_mount", "read_only_for"}
	localGroupMembers   = []string{"group", "members"}
	secretMembers       = []string{"name", "sops"}
	dotfilesMembers     = []string{"files"}
	dotfilesOptional    = []string{"accounts"}
	ownDotfilesMembers  = []string{"username", "files"}
	dotfileMembers      = []string{"path", "mode", "content"}
	adminDotfileMembers = []string{"hash", "content"}
)

func parsePayload(obj signing.Object) (*Payload, *Error) {
	f, e := fieldsOf(obj, "", payloadMembers, nil)
	if e != nil {
		return nil, e
	}
	var p Payload

	// Header. C2: "format: 1"; "org_id: org id"; "serial: integer, at least
	// 1"; "issued_at: Unix seconds"; "source_id: source id"; "admins_head:
	// hash".
	format, e := f.integer("format")
	if e != nil {
		return nil, e
	}
	if format != Format {
		return nil, reject("format", "%d, and the only format is %d", format, Format)
	}
	if p.OrgID, e = f.text("org_id", checkOrgID); e != nil {
		return nil, e
	}
	// The table says only that epoch equals the head's. The head's epoch is
	// at least 1, so 0 cannot equal it and is refused here already.
	if p.Epoch, e = f.integer("epoch"); e != nil {
		return nil, e
	}
	if p.Epoch < 1 {
		return nil, reject("epoch", "an epoch is at least 1")
	}
	if p.Serial, e = f.integer("serial"); e != nil {
		return nil, e
	}
	if p.Serial < 1 {
		return nil, reject("serial", "a serial is at least 1")
	}
	if p.IssuedAt, e = f.integer("issued_at"); e != nil {
		return nil, e
	}
	if p.SourceID, e = f.text("source_id", checkSourceID); e != nil {
		return nil, e
	}
	head, e := f.text("admins_head", nil)
	if e != nil {
		return nil, e
	}
	if p.AdminsHead, e = hashOf("admins_head", head); e != nil {
		return nil, e
	}

	// privileged: "the snapshot's envelope". Its table is step 8's.
	privileged, _ := obj.Get("privileged")
	envelope, err := signing.ParseEnvelope(privileged, signing.MaxSnapshot)
	if err != nil {
		return nil, rejectErr("privileged", err)
	}
	p.Privileged = envelope

	if p.Lineage, e = parseLineage(f); e != nil {
		return nil, e
	}

	if p.Approvals, e = parseApprovals(f); e != nil {
		return nil, e
	}
	accounts, e := parseAccounts(f)
	if e != nil {
		return nil, e
	}
	p.Accounts = accounts
	names := make(map[string]bool, len(accounts))
	active := make(map[string]bool, len(accounts))
	for _, a := range accounts {
		names[a.Username] = true
		active[a.Username] = a.Status == Active
	}
	if p.Groups, e = parseGroups(f, names); e != nil {
		return nil, e
	}
	groupNames := make(map[string]bool, len(p.Groups))
	for _, g := range p.Groups {
		groupNames[g.Name] = true
	}
	if p.Tags, e = parseTags(f, names, groupNames); e != nil {
		return nil, e
	}
	if p.Secrets, e = parseSecrets(f); e != nil {
		return nil, e
	}
	if p.Dotfiles, p.OwnDotfiles, e = parseDotfiles(f, active); e != nil {
		return nil, e
	}
	if p.AdminDotfiles, e = parseAdminDotfiles(f); e != nil {
		return nil, e
	}
	return &p, nil
}

// parseLineage reads lineage. C2: "at most 1,024 entries, may be empty";
// lineage[].snapshot is "base64 of a snapshot payload, without its
// signatures", within the snapshot limit; lineage[].last_carried is "Unix
// seconds". What each snapshot says, and that the entries link to privileged,
// is step 8's.
func parseLineage(f fields) ([]signing.LineageEntry, *Error) {
	list, e := f.array("lineage")
	if e != nil {
		return nil, e
	}
	if len(list) > signing.MaxLineage {
		return nil, reject("lineage", "%d entries is over the limit of %d", len(list), signing.MaxLineage)
	}
	var out []signing.LineageEntry
	for i, v := range list {
		g, e := fieldsOf(v, index("lineage", i), lineageMembers, nil)
		if e != nil {
			return nil, e
		}
		var entry signing.LineageEntry
		if entry.Snapshot, e = g.base64("snapshot", signing.MaxSnapshot, "a snapshot payload is at most 4 MiB"); e != nil {
			return nil, e
		}
		if entry.LastCarried, e = g.integer("last_carried"); e != nil {
			return nil, e
		}
		out = append(out, entry)
	}
	return out, nil
}

// parseApprovals reads approvals. C2: "at most 256 well-formed tickets,
// sorted by the approval_id in each payload". Step 9: "Every element of
// approvals must be a well-formed ticket, and they must be in strictly
// increasing order of approval_id."
//
// Each element's envelope and limit are checked, and its payload is decoded
// under the value rules to read approval_id. The rest of the ticket table is
// the ticket type's, which the caller runs on each element; a ticket that
// breaks it rejects the bundle as well.
func parseApprovals(f fields) ([]signing.Envelope, *Error) {
	list, e := f.array("approvals")
	if e != nil {
		return nil, e
	}
	if len(list) > MaxApprovals {
		return nil, reject("approvals", "%d tickets is over the limit of %d", len(list), MaxApprovals)
	}
	var out []signing.Envelope
	previous := ""
	for i, v := range list {
		path := index("approvals", i)
		envelope, err := signing.ParseEnvelope(v, signing.MaxTicket)
		if err != nil {
			return nil, rejectErr(path, err)
		}
		id, err := approvalID(envelope.Payload)
		if err != nil {
			return nil, rejectErr(path, err)
		}
		if i > 0 && id <= previous {
			return nil, reject(path, "approval_id %s is not after %s: the tickets are sorted by approval_id, and no two share one", id, previous)
		}
		previous = id
		out = append(out, envelope)
	}
	return out, nil
}

// approvalID reads the approval_id of a ticket's payload.
func approvalID(payload []byte) (string, error) {
	obj, err := signing.Decode(payload, signing.Rules{MaxBytes: signing.MaxTicket})
	if err != nil {
		return "", fmt.Errorf("ticket payload: %w", err)
	}
	v, _ := obj.Get("approval_id")
	s, ok := v.(signing.String)
	if !ok {
		return "", fmt.Errorf("ticket payload: approval_id: want a string, and this is %s", kindOf(v))
	}
	if err := checkApprovalID(string(s)); err != nil {
		return "", fmt.Errorf("ticket payload: approval_id: %w", err)
	}
	return string(s), nil
}

func parseAccounts(f fields) ([]Account, *Error) {
	list, e := f.array("accounts")
	if e != nil {
		return nil, e
	}
	var out []Account
	uids := make(map[int64]string, len(list))
	blocks := make(map[int64]string)
	for i, v := range list {
		path := index("accounts", i)
		a, e := parseAccount(v, path)
		if e != nil {
			return nil, e
		}
		// C2: "accounts: sorted by username. No two share a uid or a
		// subid_start."
		if i > 0 && a.Username <= out[i-1].Username {
			return nil, reject(path, "%s is not after %s: accounts are sorted by username, and no two share one", quote(a.Username), quote(out[i-1].Username))
		}
		if other, ok := uids[a.UID]; ok {
			return nil, reject(path, "uid %d is also the uid of %s", a.UID, quote(other))
		}
		uids[a.UID] = a.Username
		if a.SubIDStart != 0 {
			if other, ok := blocks[a.SubIDStart]; ok {
				return nil, reject(path, "subid_start %d is also that of %s", a.SubIDStart, quote(other))
			}
			blocks[a.SubIDStart] = a.Username
		}
		out = append(out, a)
	}
	return out, nil
}

func parseAccount(v signing.Value, path string) (Account, *Error) {
	f, e := fieldsOf(v, path, accountMembers, accountOptional)
	if e != nil {
		return Account{}, e
	}
	var a Account
	if a.Username, e = f.text("username", checkUsername); e != nil {
		return Account{}, e
	}
	// C2: "uid: integer in 10000-24999". R2 and R9: an ID outside it, such
	// as one in 25000-39999, rejects the bundle.
	if a.UID, e = f.integer("uid"); e != nil {
		return Account{}, e
	}
	if a.UID < minUID || a.UID > maxUID {
		return Account{}, reject(f.at("uid"), "%d is outside 10000-24999, the range of normal accounts", a.UID)
	}
	// C2: "subid_start: optional. 1879048192 plus a multiple of 65536, at
	// most 2147287040."
	if f.has("subid_start") {
		if a.SubIDStart, e = f.integer("subid_start"); e != nil {
			return Account{}, e
		}
		if a.SubIDStart < subIDBase || a.SubIDStart > maxSubIDTop || (a.SubIDStart-subIDBase)%subIDBlock != 0 {
			return Account{}, reject(f.at("subid_start"), "%d is not 1879048192 plus a multiple of 65536, at most 2147287040", a.SubIDStart)
		}
	}
	// C2: "service: optional: true for a service account, left out for a
	// person". An optional member is left out when unused, so false is
	// refused.
	if f.has("service") {
		v, _ := f.obj.Get("service")
		if b, ok := v.(signing.Bool); !ok || !bool(b) {
			what := kindOf(v)
			if ok {
				what = "false"
			}
			return Account{}, reject(f.at("service"), "want true, and this is %s: service is left out for a person", what)
		}
		a.Service = true
	}
	if a.Gecos, e = f.text("gecos", checkGecos); e != nil {
		return Account{}, e
	}
	if a.Shell, e = f.text("shell", checkShell); e != nil {
		return Account{}, e
	}
	status, e := f.text("status", nil)
	if e != nil {
		return Account{}, e
	}
	a.Status = Status(status)
	if a.Status != Active && a.Status != Removed {
		return Account{}, reject(f.at("status"), "%s is not active or removed", quote(status))
	}
	// C2: "keys: SSH keys of the login types, sorted, at most 16. Empty when
	// status is removed."
	keys, e := f.array("keys")
	if e != nil {
		return Account{}, e
	}
	if len(keys) > MaxKeys {
		return Account{}, reject(f.at("keys"), "%d keys is over the limit of %d", len(keys), MaxKeys)
	}
	if a.Status == Removed && len(keys) > 0 {
		return Account{}, reject(f.at("keys"), "a removed account has no keys")
	}
	if a.Keys, e = stringList(keys, f.at("keys"), checkLoginKey); e != nil {
		return Account{}, e
	}
	// C2: "dotfiles: optional: repo (repo URL) and method (chezmoi, yadm,
	// stow or install.sh), both required when it is present".
	if f.has("dotfiles") {
		v, _ := f.obj.Get("dotfiles")
		r, e := fieldsOf(v, f.at("dotfiles"), repoMembers, nil)
		if e != nil {
			return Account{}, e
		}
		var repo Repo
		if repo.URL, e = r.text("repo", checkRepoURL); e != nil {
			return Account{}, e
		}
		if repo.Method, e = r.text("method", nil); e != nil {
			return Account{}, e
		}
		switch repo.Method {
		case MethodChezmoi, MethodYadm, MethodStow, MethodInstallSh:
		default:
			return Account{}, reject(r.at("method"), "%s is not chezmoi, yadm, stow or install.sh", quote(repo.Method))
		}
		a.Dotfiles = &repo
	}
	return a, nil
}

func parseGroups(f fields, accounts map[string]bool) ([]Group, *Error) {
	list, e := f.array("groups")
	if e != nil {
		return nil, e
	}
	var out []Group
	gids := make(map[int64]string, len(list))
	for i, v := range list {
		path := index("groups", i)
		g, e := fieldsOf(v, path, groupMembers, nil)
		if e != nil {
			return nil, e
		}
		var group Group
		if group.Name, e = g.text("name", checkGroupName); e != nil {
			return nil, e
		}
		// C2: "groups: sorted by name. No two share a gid. No group has
		// the name of an account."
		if i > 0 && group.Name <= out[i-1].Name {
			return nil, reject(path, "%s is not after %s: groups are sorted by name, and no two share one", quote(group.Name), quote(out[i-1].Name))
		}
		if accounts[group.Name] {
			return nil, reject(g.at("name"), "%s is also the name of an account", quote(group.Name))
		}
		// C2: "groups[].gid: integer in 40100-59999". R2: such a group
		// comes only from the outer payload, and no other GID may.
		if group.GID, e = g.integer("gid"); e != nil {
			return nil, e
		}
		if group.GID < minGID || group.GID > maxGID {
			return nil, reject(g.at("gid"), "%d is outside 40100-59999, the range of groups", group.GID)
		}
		if other, ok := gids[group.GID]; ok {
			return nil, reject(g.at("gid"), "gid %d is also the gid of %s", group.GID, quote(other))
		}
		gids[group.GID] = group.Name
		if group.Members, e = g.members("members", accounts); e != nil {
			return nil, e
		}
		out = append(out, group)
	}
	return out, nil
}

func parseTags(f fields, accounts, groups map[string]bool) ([]Tag, *Error) {
	list, e := f.array("tags")
	if e != nil {
		return nil, e
	}
	var out []Tag
	for i, v := range list {
		path := index("tags", i)
		t, e := fieldsOf(v, path, tagMembers, tagOptional)
		if e != nil {
			return nil, e
		}
		var tag Tag
		if tag.Name, e = t.text("name", func(s string) error { return checkTagOrSecretName("tag", s) }); e != nil {
			return nil, e
		}
		if i > 0 && tag.Name <= out[i-1].Name {
			return nil, reject(path, "%s is not after %s: tags are sorted by name, and no two share one", quote(tag.Name), quote(out[i-1].Name))
		}
		if tag.Login, e = t.members("login", accounts); e != nil {
			return nil, e
		}
		// C2: sudo is "required when the snapshot says the tag is
		// delegated, absent when it says protected", and addons the same.
		// So the two are present together or absent together, which is
		// checked here; which of the two the tag should be is step 10's,
		// with the snapshot.
		if t.has("sudo") != t.has("addons") {
			return nil, reject(path, "a tag has both sudo and addons, which a delegated tag has, or neither, as a protected tag")
		}
		if t.has("sudo") {
			var d Delegated
			if d.Sudo, e = t.members("sudo", accounts); e != nil {
				return nil, e
			}
			addons, e := t.array("addons")
			if e != nil {
				return nil, e
			}
			if d.Addons, e = stringList(addons, t.at("addons"), checkAddon); e != nil {
				return nil, e
			}
			if t.has("shared_folders") {
				if d.SharedFolders, e = parseFolders(t, groups); e != nil {
					return nil, e
				}
			}
			if d.NFSExports, d.NFSMounts, e = parseNFS(t); e != nil {
				return nil, e
			}
			tag.Delegated = &d
		} else {
			for _, key := range []string{"shared_folders", "nfs_exports", "nfs_mounts"} {
				if t.has(key) {
					return nil, reject(t.at(key), "a tag without sudo, as a protected tag, carries its %s in the snapshot", key)
				}
			}
		}
		if tag.LocalGroups, e = parseLocalGroups(t, accounts, groups); e != nil {
			return nil, e
		}
		if t.has("user_limits") {
			if tag.UserLimits, e = parseUserLimits(t); e != nil {
				return nil, e
			}
		}
		out = append(out, tag)
	}
	// tags[].nfs_mounts: "from names a tag of this payload that has sudo,
	// and an export of that name".
	mounts, exports, kinds := map[string][]signing.NFSMount{}, map[string][]signing.NFSExport{}, map[string]signing.TagKind{}
	for _, t := range out {
		kinds[t.Name] = signing.Protected
		if t.Delegated != nil {
			kinds[t.Name] = signing.Delegated
			mounts[t.Name], exports[t.Name] = t.Delegated.NFSMounts, t.Delegated.NFSExports
		}
	}
	if err := signing.CheckNFSMounts(mounts, exports, kinds); err != nil {
		return nil, reject("tags", "%v", err)
	}
	return out, nil
}

// parseNFS reads a delegated tag's nfs_exports and nfs_mounts, under the
// rules of the snapshot's.
func parseNFS(t fields) ([]signing.NFSExport, []signing.NFSMount, *Error) {
	var exports []signing.NFSExport
	var mounts []signing.NFSMount
	var err error
	if t.has("nfs_exports") {
		if exports, err = signing.ParseNFSExports(t.value("nfs_exports"), t.at("nfs_exports")); err != nil {
			return nil, nil, reject(t.at("nfs_exports"), "%v", err)
		}
	}
	if t.has("nfs_mounts") {
		if mounts, err = signing.ParseNFSMounts(t.value("nfs_mounts"), t.at("nfs_mounts")); err != nil {
			return nil, nil, reject(t.at("nfs_mounts"), "%v", err)
		}
	}
	return exports, mounts, nil
}

// parseUserLimits reads a tag's user_limits. C2: "optional: an object with
// at least one of memory_max (bytes, 268435456 to 1125899906842624),
// cpu_quota (percent of one CPU, 1 to 409600) and tasks_max (64 to
// 4194304), left out when the tag sets no limit."
func parseUserLimits(t fields) (*UserLimits, *Error) {
	v, _ := t.obj.Get("user_limits")
	f, e := fieldsOf(v, t.at("user_limits"), nil, userLimitsOptional)
	if e != nil {
		return nil, e
	}
	var u UserLimits
	for _, l := range []struct {
		name  string
		to    *int64
		check func(int64) error
	}{{"memory_max", &u.MemoryMax, names.UserMemory}, {"cpu_quota", &u.CPUQuota, names.UserCPU}, {"tasks_max", &u.TasksMax, names.UserTasks}} {
		if !f.has(l.name) {
			continue
		}
		if *l.to, e = f.integer(l.name); e != nil {
			return nil, e
		}
		if err := l.check(*l.to); err != nil {
			return nil, rejectErr(f.at(l.name), err)
		}
	}
	if u == (UserLimits{}) {
		return nil, reject(t.at("user_limits"), "it sets no limit, and it is left out when the tag sets none")
	}
	return &u, nil
}

// parseFolders reads a delegated tag's shared_folders. C2: "optional, and
// only where the tag has sudo: sorted by path, 1 to 16 entries, left out
// when the tag has none. Each entry has path (a shared folder path, C1) and
// group (a name from groups), and may have needs_mount (a path that is the
// folder or a directory above it) and read_only_for (another name from
// groups). No path is another's or inside another's."
func parseFolders(t fields, groups map[string]bool) ([]signing.SharedFolder, *Error) {
	list, e := t.array("shared_folders")
	if e != nil {
		return nil, e
	}
	if len(list) < 1 || len(list) > names.MaxSharedFolders {
		return nil, reject(t.at("shared_folders"), "%d entries, and it holds 1 to %d, left out when the tag has none", len(list), names.MaxSharedFolders)
	}
	isGroup := func(s string) error {
		if !groups[s] {
			return fmt.Errorf("%s is not the name of an entry in groups", quote(s))
		}
		return nil
	}
	var out []signing.SharedFolder
	for i, v := range list {
		path := index(t.at("shared_folders"), i)
		f, e := fieldsOf(v, path, folderMembers, folderOptional)
		if e != nil {
			return nil, e
		}
		var sf signing.SharedFolder
		if sf.Path, e = f.text("path", names.SharedFolder); e != nil {
			return nil, e
		}
		if i > 0 && sf.Path <= out[i-1].Path {
			return nil, reject(f.at("path"), "%s is not after %s: shared_folders is sorted by path", quote(sf.Path), quote(out[i-1].Path))
		}
		for _, other := range out {
			if strings.HasPrefix(sf.Path, other.Path+"/") {
				return nil, reject(f.at("path"), "%s is inside %s, which the tag also shares", quote(sf.Path), quote(other.Path))
			}
		}
		if sf.Group, e = f.text("group", isGroup); e != nil {
			return nil, e
		}
		if f.has("needs_mount") {
			if sf.NeedsMount, e = f.text("needs_mount", func(s string) error { return names.NeedsMount(s, sf.Path) }); e != nil {
				return nil, e
			}
		}
		if f.has("read_only_for") {
			if sf.ReadOnlyFor, e = f.text("read_only_for", isGroup); e != nil {
				return nil, e
			}
			if sf.ReadOnlyFor == sf.Group {
				return nil, reject(f.at("read_only_for"), "the folder's own group")
			}
		}
		out = append(out, sf)
	}
	return out, nil
}

// parseLocalGroups reads a tag's local_groups. C2: "sorted by group.
// Required on every tag, and may be empty. Each entry has group (a local
// group name that is not the name of any entry in groups) and members
// (usernames from accounts, sorted)."
//
// C2 is silent on a local group with the name of an account. Each account
// has a private group of its own name, which the host derives, so such an
// entry would add members to another account's private group. It is refused.
func parseLocalGroups(t fields, accounts, groups map[string]bool) ([]LocalGroup, *Error) {
	list, e := t.array("local_groups")
	if e != nil {
		return nil, e
	}
	var out []LocalGroup
	for i, v := range list {
		path := index(t.at("local_groups"), i)
		g, e := fieldsOf(v, path, localGroupMembers, nil)
		if e != nil {
			return nil, e
		}
		var lg LocalGroup
		if lg.Group, e = g.text("group", checkLocalGroupName); e != nil {
			return nil, e
		}
		if i > 0 && lg.Group <= out[i-1].Group {
			return nil, reject(path, "%s is not after %s: local_groups is sorted by group, and no two share one", quote(lg.Group), quote(out[i-1].Group))
		}
		if groups[lg.Group] {
			return nil, reject(g.at("group"), "%s is the name of a managed group in groups", quote(lg.Group))
		}
		if accounts[lg.Group] {
			return nil, reject(g.at("group"), "%s is the name of an account, and so of its private group", quote(lg.Group))
		}
		if lg.Members, e = g.members("members", accounts); e != nil {
			return nil, e
		}
		out = append(out, lg)
	}
	return out, nil
}

// checkAddon applies the rule for an add-on name. C2, Value rules: it
// "matches the pattern and length of a tag name in C1". Any such name is read; a
// host skips an add-on it does not have.
func checkAddon(s string) error {
	if err := names.Addon(s); err != nil {
		return fmt.Errorf("%s: %v", quote(s), err)
	}
	return nil
}

// parseSecrets reads secrets. C2: "sorted by name"; "secrets[].sops: base64
// of the secret's SOPS file, which is at most 1 MiB". Whether a name is in
// the snapshot is step 10's, and whether the file can be delivered decides
// only that secret (Drop).
func parseSecrets(f fields) ([]Secret, *Error) {
	list, e := f.array("secrets")
	if e != nil {
		return nil, e
	}
	var out []Secret
	for i, v := range list {
		path := index("secrets", i)
		s, e := fieldsOf(v, path, secretMembers, nil)
		if e != nil {
			return nil, e
		}
		var secret Secret
		if secret.Name, e = s.text("name", func(x string) error { return checkTagOrSecretName("secret", x) }); e != nil {
			return nil, e
		}
		if i > 0 && secret.Name <= out[i-1].Name {
			return nil, reject(path, "%s is not after %s: secrets are sorted by name, and no two share one", quote(secret.Name), quote(out[i-1].Name))
		}
		if secret.SOPS, e = s.base64("sops", MaxSecretFile, "a secret's SOPS file is at most 1 MiB"); e != nil {
			return nil, e
		}
		out = append(out, secret)
	}
	return out, nil
}

// parseDotfiles reads dotfiles. C2:
//
//   - "dotfiles.files: at most 1,000 entries, sorted by path. ... mode is 420
//     or 493. content is base64 of any bytes. The decoded contents together
//     are at most 4 MiB."
//   - "dotfiles.accounts: optional: the own dotfiles of normal accounts.
//     Sorted by username, at least 1 entry, left out when no account has
//     any. The decoded contents of dotfiles.files and of every
//     dotfiles.accounts[].files together are at most 8 MiB."
//   - "dotfiles.accounts[].username: a username from accounts whose status
//     is active."
//   - "dotfiles.accounts[].files: 1 to 64 entries, sorted by path, each under
//     the rule for dotfiles.files, with at most 64 KiB of decoded content."
//
// active says, for each username of accounts, whether its status is active.
func parseDotfiles(f fields, active map[string]bool) ([]Dotfile, []AccountDotfiles, *Error) {
	v, _ := f.obj.Get("dotfiles")
	d, e := fieldsOf(v, "dotfiles", dotfilesMembers, dotfilesOptional)
	if e != nil {
		return nil, nil, e
	}
	list, e := d.array("files")
	if e != nil {
		return nil, nil, e
	}
	if len(list) > MaxDotfiles {
		return nil, nil, reject("dotfiles.files", "%d files is over the limit of %d", len(list), MaxDotfiles)
	}
	team, total, e := parseFiles(list, "dotfiles.files", MaxDotfilesTotal, 0, MaxDotfilesTotal, "all dotfiles together are at most 4 MiB")
	if e != nil {
		return nil, nil, e
	}
	if !d.has("accounts") {
		return team, nil, nil
	}
	accounts, e := d.array("accounts")
	if e != nil {
		return nil, nil, e
	}
	if len(accounts) == 0 {
		return nil, nil, reject("dotfiles.accounts", "an empty list: the member is left out when no account has own dotfiles")
	}
	var own []AccountDotfiles
	for i, v := range accounts {
		path := index("dotfiles.accounts", i)
		g, e := fieldsOf(v, path, ownDotfilesMembers, nil)
		if e != nil {
			return nil, nil, e
		}
		var entry AccountDotfiles
		if entry.Username, e = g.text("username", checkUsername); e != nil {
			return nil, nil, e
		}
		if i > 0 && entry.Username <= own[i-1].Username {
			return nil, nil, reject(path, "%s is not after %s: dotfiles.accounts is sorted by username, and no two share one", quote(entry.Username), quote(own[i-1].Username))
		}
		if isActive, ok := active[entry.Username]; !ok || !isActive {
			return nil, nil, reject(g.at("username"), "%s is not the username of an active entry in accounts", quote(entry.Username))
		}
		files, e := g.array("files")
		if e != nil {
			return nil, nil, e
		}
		if len(files) == 0 || len(files) > MaxOwnDotfiles {
			return nil, nil, reject(g.at("files"), "%d files: an account has 1 to %d own dotfiles", len(files), MaxOwnDotfiles)
		}
		if entry.Files, total, e = parseFiles(files, g.at("files"), MaxOwnDotfile, total, MaxAllDotfilesTotal, "one own dotfile is at most 64 KiB, and all dotfiles together at most 8 MiB"); e != nil {
			return nil, nil, e
		}
		own = append(own, entry)
	}
	return team, own, nil
}

// parseFiles reads a list of dotfiles under the rule for dotfiles.files: each
// at most each bytes, and with total, the bytes counted before it, at most
// most bytes together. It returns the files and the new total; rule says
// what the limits are in an error.
func parseFiles(list signing.Array, at string, each, total, most int, rule string) ([]Dotfile, int, *Error) {
	var out []Dotfile
	for i, v := range list {
		path := index(at, i)
		g, e := fieldsOf(v, path, dotfileMembers, nil)
		if e != nil {
			return nil, 0, e
		}
		var file Dotfile
		if file.Path, e = g.text("path", checkDotfilePath); e != nil {
			return nil, 0, e
		}
		if i > 0 && file.Path <= out[i-1].Path {
			return nil, 0, reject(path, "%s is not after %s: files are sorted by path, and no two share one", quote(file.Path), quote(out[i-1].Path))
		}
		if file.Mode, e = g.integer("mode"); e != nil {
			return nil, 0, e
		}
		if file.Mode != ModeFile && file.Mode != ModeExecutable {
			return nil, 0, reject(g.at("mode"), "%d is not 420 or 493", file.Mode)
		}
		if file.Content, e = g.base64("content", min(each, most-total), rule); e != nil {
			return nil, 0, e
		}
		total += len(file.Content)
		out = append(out, file)
	}
	return out, total, nil
}

// parseAdminDotfiles reads admin_dotfiles. C2: "sorted by hash, may be
// empty. Each entry has hash and content, the base64 of at most 64 KiB. The
// SHA-256 of the decoded content equals hash ... All contents together are at
// most 4 MiB." Content that does not hash to its hash rejects the bundle
// (C2, Reject, drop or skip). That some admin account lists the hash is
// step 10's, with the snapshot, and rejects as well.
func parseAdminDotfiles(f fields) ([]AdminDotfile, *Error) {
	list, e := f.array("admin_dotfiles")
	if e != nil {
		return nil, e
	}
	var out []AdminDotfile
	total := 0
	for i, v := range list {
		path := index("admin_dotfiles", i)
		g, e := fieldsOf(v, path, adminDotfileMembers, nil)
		if e != nil {
			return nil, e
		}
		text, e := g.text("hash", nil)
		if e != nil {
			return nil, e
		}
		var file AdminDotfile
		if file.Hash, e = hashOf(g.at("hash"), text); e != nil {
			return nil, e
		}
		if i > 0 && text <= out[i-1].Hash.String() {
			return nil, reject(path, "%s is not after %s: admin_dotfiles is sorted by hash, and no two share one", text, out[i-1].Hash)
		}
		if file.Content, e = g.base64("content", MaxAdminDotfile, "one admin dotfile is at most 64 KiB"); e != nil {
			return nil, e
		}
		if total+len(file.Content) > MaxAdminDotfileTotal {
			return nil, reject(g.at("content"), "over the limit: all admin_dotfiles contents together are at most 4 MiB")
		}
		total += len(file.Content)
		if signing.HashOf(file.Content) != file.Hash {
			return nil, reject(g.at("content"), "the content does not hash to %s", text)
		}
		out = append(out, file)
	}
	return out, nil
}

// fields is an object of the payload and where it is.
type fields struct {
	obj  signing.Object
	path string
}

// fieldsOf checks that v is an object with exactly the members given.
func fieldsOf(v signing.Value, path string, required, optional []string) (fields, *Error) {
	obj, ok := v.(signing.Object)
	if !ok {
		return fields{}, reject(path, "want an object, and this is %s", kindOf(v))
	}
	if err := obj.CheckMembers(required, optional); err != nil {
		return fields{}, rejectErr(path, err)
	}
	return fields{obj: obj, path: path}, nil
}

// at returns the path of the member called name.
func (f fields) at(name string) string {
	if f.path == "" {
		return name
	}
	return f.path + "." + name
}

func (f fields) has(name string) bool {
	_, ok := f.obj.Get(name)
	return ok
}

// text returns the member called name, which must be a string, and applies
// check to it when check is not nil.
func (f fields) text(name string, check func(string) error) (string, *Error) {
	v, _ := f.obj.Get(name)
	s, ok := v.(signing.String)
	if !ok {
		return "", reject(f.at(name), "want a string, and this is %s", kindOf(v))
	}
	if check != nil {
		if err := check(string(s)); err != nil {
			return "", rejectErr(f.at(name), err)
		}
	}
	return string(s), nil
}

func (f fields) integer(name string) (int64, *Error) {
	v, _ := f.obj.Get(name)
	n, ok := v.(signing.Int)
	if !ok {
		return 0, reject(f.at(name), "want an integer, and this is %s", kindOf(v))
	}
	return int64(n), nil
}

func (f fields) array(name string) (signing.Array, *Error) {
	v, _ := f.obj.Get(name)
	a, ok := v.(signing.Array)
	if !ok {
		return nil, reject(f.at(name), "want an array, and this is %s", kindOf(v))
	}
	return a, nil
}

// members reads a list of usernames from accounts, sorted. C2: "usernames
// from accounts, sorted". A removed account may be listed: C2, Outer bundle:
// "a host that finds one there ignores it", so that is not a failure.
func (f fields) members(name string, accounts map[string]bool) ([]string, *Error) {
	list, e := f.array(name)
	if e != nil {
		return nil, e
	}
	return stringList(list, f.at(name), func(s string) error {
		if !accounts[s] {
			return fmt.Errorf("%s is not the username of an entry in accounts", quote(s))
		}
		return nil
	})
}

// base64 reads the member called name as the base64 of at most limit bytes.
// The limit is checked on the length of the text before anything is decoded,
// and rule says what it is in an error. It returns nil for an empty string.
func (f fields) base64(name string, limit int, rule string) ([]byte, *Error) {
	text, e := f.text(name, nil)
	if e != nil {
		return nil, e
	}
	if len(text) > base64.StdEncoding.EncodedLen(limit) {
		return nil, reject(f.at(name), "over the limit: %s", rule)
	}
	b, err := signing.DecodeBase64(text)
	if err != nil {
		return nil, rejectErr(f.at(name), err)
	}
	if len(b) > limit {
		return nil, reject(f.at(name), "over the limit: %s", rule)
	}
	if len(b) == 0 {
		return nil, nil
	}
	return b, nil
}

// stringList reads an array of strings that is "sorted": C2, Value rules,
// "strictly increasing in the strings themselves, so it has no duplicates".
// It applies check to each. It returns nil for an empty array.
func stringList(list signing.Array, path string, check func(string) error) ([]string, *Error) {
	var out []string
	for i, v := range list {
		s, ok := v.(signing.String)
		if !ok {
			return nil, reject(index(path, i), "want a string, and this is %s", kindOf(v))
		}
		if err := check(string(s)); err != nil {
			return nil, rejectErr(index(path, i), err)
		}
		if i > 0 && string(s) <= out[i-1] {
			return nil, reject(index(path, i), "%s is not after %s: the list is sorted, with no duplicates", quote(string(s)), quote(out[i-1]))
		}
		out = append(out, string(s))
	}
	return out, nil
}

func hashOf(path, s string) (signing.Hash, *Error) {
	h, err := signing.ParseHash(s)
	if err != nil {
		return signing.Hash{}, rejectErr(path, err)
	}
	return h, nil
}

func index(path string, i int) string {
	return fmt.Sprintf("%s[%d]", path, i)
}

// kindOf names the kind of a value in an error message.
func kindOf(v signing.Value) string {
	switch v.(type) {
	case signing.Null:
		return "a null"
	case signing.Bool:
		return "a boolean"
	case signing.Int:
		return "an integer"
	case signing.String:
		return "a string"
	case signing.Array:
		return "an array"
	case signing.Object:
		return "an object"
	case nil:
		return "no value"
	}
	return fmt.Sprintf("a %T", v)
}

// CheckHeader is the rest of step 5 of "How a host verifies a bundle" in C2:
// "org_id equals the pinned one. epoch equals the head's. admins_head equals
// the hash of the head." Parse has checked format. A mismatch rejects the
// bundle.
func (p *Payload) CheckHeader(orgID string, epoch int64, head signing.Hash) error {
	switch {
	case p.OrgID != orgID:
		return reject("org_id", "%s is not the pinned org id %s", p.OrgID, orgID)
	case p.Epoch != epoch:
		return reject("epoch", "%d is not the head's epoch %d", p.Epoch, epoch)
	case p.AdminsHead != head:
		return reject("admins_head", "%s is not the hash of the head, %s", p.AdminsHead, head)
	}
	return nil
}

// value is the member name, which the caller knows is there.
func (f fields) value(name string) signing.Value {
	v, _ := f.obj.Get(name)
	return v
}
