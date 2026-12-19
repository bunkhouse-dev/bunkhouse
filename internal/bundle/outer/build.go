package outer

import "bunkhouse.io/internal/signing"

// Build returns the canonical payload bytes of p, for the builder to sign.
// C2, Outer bundle: "The payload is in canonical form, although hosts do not
// require it."
//
// It refuses a p that Parse would refuse: it parses what it wrote, and
// returns the error Parse gives, an *Error. Parse of the result gives back p,
// as long as p uses nil for its empty lists and byte strings, as Parse does.
// The rules that need the snapshot are not checked, as they are not by Parse.
func Build(p *Payload) ([]byte, error) {
	v, err := p.value()
	if err != nil {
		return nil, err
	}
	b, err := signing.Canonical(v)
	if err != nil {
		return nil, rejectErr("", err)
	}
	if _, err := Parse(b); err != nil {
		return nil, err
	}
	return b, nil
}

// value returns p as the value tree Canonical writes. The order of members
// does not matter, because Canonical sorts them.
func (p *Payload) value() (signing.Object, error) {
	privileged, err := p.Privileged.Value(signing.MaxSnapshot)
	if err != nil {
		return nil, rejectErr("privileged", err)
	}
	lineage := make(signing.Array, 0, len(p.Lineage))
	for _, entry := range p.Lineage {
		lineage = append(lineage, signing.Object{
			{Name: "snapshot", Value: signing.String(signing.EncodeBase64(entry.Snapshot))},
			{Name: "last_carried", Value: signing.Int(entry.LastCarried)},
		})
	}
	approvals := make(signing.Array, 0, len(p.Approvals))
	for i, a := range p.Approvals {
		v, err := a.Value(signing.MaxTicket)
		if err != nil {
			return nil, rejectErr(index("approvals", i), err)
		}
		approvals = append(approvals, v)
	}

	accounts := make(signing.Array, 0, len(p.Accounts))
	for _, a := range p.Accounts {
		obj := signing.Object{
			{Name: "username", Value: signing.String(a.Username)},
			{Name: "uid", Value: signing.Int(a.UID)},
			{Name: "gecos", Value: signing.String(a.Gecos)},
			{Name: "shell", Value: signing.String(a.Shell)},
			{Name: "status", Value: signing.String(a.Status)},
			{Name: "keys", Value: stringArray(a.Keys)},
		}
		if a.SubIDStart != 0 {
			obj = append(obj, signing.Member{Name: "subid_start", Value: signing.Int(a.SubIDStart)})
		}
		if a.Service {
			obj = append(obj, signing.Member{Name: "service", Value: signing.Bool(true)})
		}
		if a.Dotfiles != nil {
			obj = append(obj, signing.Member{Name: "dotfiles", Value: signing.Object{
				{Name: "repo", Value: signing.String(a.Dotfiles.URL)},
				{Name: "method", Value: signing.String(a.Dotfiles.Method)},
			}})
		}
		accounts = append(accounts, obj)
	}

	groups := make(signing.Array, 0, len(p.Groups))
	for _, g := range p.Groups {
		groups = append(groups, signing.Object{
			{Name: "name", Value: signing.String(g.Name)},
			{Name: "gid", Value: signing.Int(g.GID)},
			{Name: "members", Value: stringArray(g.Members)},
		})
	}

	tags := make(signing.Array, 0, len(p.Tags))
	for _, t := range p.Tags {
		localGroups := make(signing.Array, 0, len(t.LocalGroups))
		for _, lg := range t.LocalGroups {
			localGroups = append(localGroups, signing.Object{
				{Name: "group", Value: signing.String(lg.Group)},
				{Name: "members", Value: stringArray(lg.Members)},
			})
		}
		obj := signing.Object{
			{Name: "name", Value: signing.String(t.Name)},
			{Name: "login", Value: stringArray(t.Login)},
			{Name: "local_groups", Value: localGroups},
		}
		if t.Delegated != nil {
			obj = append(obj,
				signing.Member{Name: "sudo", Value: stringArray(t.Delegated.Sudo)},
				signing.Member{Name: "addons", Value: stringArray(t.Delegated.Addons)})
			// shared_folders is left out when the tag has none.
			if len(t.Delegated.SharedFolders) > 0 {
				folders := make(signing.Array, 0, len(t.Delegated.SharedFolders))
				for _, sf := range t.Delegated.SharedFolders {
					f := signing.Object{
						{Name: "path", Value: signing.String(sf.Path)},
						{Name: "group", Value: signing.String(sf.Group)},
					}
					if sf.NeedsMount != "" {
						f = append(f, signing.Member{Name: "needs_mount", Value: signing.String(sf.NeedsMount)})
					}
					if sf.ReadOnlyFor != "" {
						f = append(f, signing.Member{Name: "read_only_for", Value: signing.String(sf.ReadOnlyFor)})
					}
					folders = append(folders, f)
				}
				obj = append(obj, signing.Member{Name: "shared_folders", Value: folders})
			}
			// nfs_exports and nfs_mounts are left out when the tag has
			// none.
			if len(t.Delegated.NFSExports) > 0 {
				obj = append(obj, signing.Member{Name: "nfs_exports", Value: signing.NFSExportsValue(t.Delegated.NFSExports)})
			}
			if len(t.Delegated.NFSMounts) > 0 {
				obj = append(obj, signing.Member{Name: "nfs_mounts", Value: signing.NFSMountsValue(t.Delegated.NFSMounts)})
			}
		}
		// user_limits is left out when the tag sets no limit, and so is
		// each limit it does not set.
		if u := t.UserLimits; u != nil {
			limits := signing.Object{}
			for _, l := range []struct {
				name string
				v    int64
			}{{"memory_max", u.MemoryMax}, {"cpu_quota", u.CPUQuota}, {"tasks_max", u.TasksMax}} {
				if l.v != 0 {
					limits = append(limits, signing.Member{Name: l.name, Value: signing.Int(l.v)})
				}
			}
			obj = append(obj, signing.Member{Name: "user_limits", Value: limits})
		}
		tags = append(tags, obj)
	}

	secrets := make(signing.Array, 0, len(p.Secrets))
	for _, s := range p.Secrets {
		secrets = append(secrets, signing.Object{
			{Name: "name", Value: signing.String(s.Name)},
			{Name: "sops", Value: signing.String(signing.EncodeBase64(s.SOPS))},
		})
	}

	dotfiles := signing.Object{{Name: "files", Value: dotfileArray(p.Dotfiles)}}
	if len(p.OwnDotfiles) > 0 {
		// C2: dotfiles.accounts is "left out when no account has any".
		own := make(signing.Array, 0, len(p.OwnDotfiles))
		for _, a := range p.OwnDotfiles {
			own = append(own, signing.Object{
				{Name: "username", Value: signing.String(a.Username)},
				{Name: "files", Value: dotfileArray(a.Files)},
			})
		}
		dotfiles = append(dotfiles, signing.Member{Name: "accounts", Value: own})
	}

	adminDotfiles := make(signing.Array, 0, len(p.AdminDotfiles))
	for _, f := range p.AdminDotfiles {
		adminDotfiles = append(adminDotfiles, signing.Object{
			{Name: "hash", Value: signing.String(f.Hash.String())},
			{Name: "content", Value: signing.String(signing.EncodeBase64(f.Content))},
		})
	}

	return signing.Object{
		{Name: "format", Value: signing.Int(Format)},
		{Name: "org_id", Value: signing.String(p.OrgID)},
		{Name: "epoch", Value: signing.Int(p.Epoch)},
		{Name: "serial", Value: signing.Int(p.Serial)},
		{Name: "issued_at", Value: signing.Int(p.IssuedAt)},
		{Name: "source_id", Value: signing.String(p.SourceID)},
		{Name: "admins_head", Value: signing.String(p.AdminsHead.String())},
		{Name: "privileged", Value: privileged},
		{Name: "lineage", Value: lineage},
		{Name: "approvals", Value: approvals},
		{Name: "accounts", Value: accounts},
		{Name: "groups", Value: groups},
		{Name: "tags", Value: tags},
		{Name: "secrets", Value: secrets},
		{Name: "dotfiles", Value: dotfiles},
		{Name: "admin_dotfiles", Value: adminDotfiles},
	}, nil
}

// dotfileArray returns a list of dotfiles as an array value.
func dotfileArray(list []Dotfile) signing.Array {
	a := make(signing.Array, 0, len(list))
	for _, f := range list {
		a = append(a, signing.Object{
			{Name: "path", Value: signing.String(f.Path)},
			{Name: "mode", Value: signing.Int(f.Mode)},
			{Name: "content", Value: signing.String(signing.EncodeBase64(f.Content))},
		})
	}
	return a
}

// stringArray returns a list of strings as an array value.
func stringArray(list []string) signing.Array {
	a := make(signing.Array, 0, len(list))
	for _, s := range list {
		a = append(a, signing.String(s))
	}
	return a
}
