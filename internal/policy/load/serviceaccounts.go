package load

// ServiceAccount is one entry of people/service-accounts.yaml. C1: "A
// service account is a normal account that people define by hand. Hosts
// treat it exactly like a person."
type ServiceAccount struct {
	Pos
	Username string
	UID      Value[int64]

	// SubIDStart has Line 0 when the entry has none: C1, "subid_start is
	// present only if a block was asked for".
	SubIDStart Value[int64]

	Name string

	// Status is active or removed, with where it is written, so that a
	// tool can change that one value in place.
	Status Value[string]
}

// Active reports whether the service account's status is active.
func (s ServiceAccount) Active() bool { return s.Status.V == "active" }

// Account is a normal account: a person of people/people.yaml or a service
// account of people/service-accounts.yaml. C1, "Accounts": "People and
// service accounts are normal accounts."
type Account struct {
	Pos
	Username   string
	UID        Value[int64]
	SubIDStart Value[int64] // Line 0 for a service account with no block
	Name       string
	Status     string

	// Service marks a service account.
	Service bool
}

// Active reports whether the account's status is active.
func (a Account) Active() bool { return a.Status == "active" }

// Accounts returns the normal accounts of the state: the people, then the
// service accounts, each in the order of its file.
func (p *Policy) Accounts() []Account {
	out := make([]Account, 0, len(p.People)+len(p.ServiceAccounts))
	for _, x := range p.People {
		out = append(out, Account{Pos: x.Pos, Username: x.Username, UID: x.UID, SubIDStart: x.SubIDStart, Name: x.Name, Status: x.Status})
	}
	for _, x := range p.ServiceAccounts {
		out = append(out, Account{Pos: x.Pos, Username: x.Username, UID: x.UID, SubIDStart: x.SubIDStart, Name: x.Name, Status: x.Status.V, Service: true})
	}
	return out
}

// serviceAccounts reads people/service-accounts.yaml and carries out the
// rules of its section for each entry: "uid, name and status are required.
// name follows the rule for a person's name. status is active or removed",
// and subid_start is optional. service_accounts is the last top-level key,
// since "the allocator appends new accounts" (C1, "Appending to YAML that
// people own").
//
// Names are check 2, IDs check 3, and the rules that tie an entry to other
// files (keys, extras, admin-keys) check 5.
func serviceAccounts(r *Report, path string, data []byte) []ServiceAccount {
	f := &yamlFile{r: r, path: path}
	root := f.parse(data)
	if root == nil {
		return nil
	}
	top, _ := f.fields(root, f.node(root), path, []string{"schema", "service_accounts"}, nil)
	e, ok := top["service_accounts"]
	if !ok {
		return nil
	}
	f.appendable(root, "service_accounts")
	var out []ServiceAccount
	for _, se := range f.mapping(e.Value, "service_accounts") {
		sa := ServiceAccount{Pos: f.entry(se), Username: se.Key}
		fields, ok := f.fields(se.Value, sa.Pos, "the service account "+Quote(se.Key),
			[]string{"uid", "name", "status"}, []string{"subid_start"})
		if !ok {
			continue
		}
		if v, ok := fields["uid"]; ok {
			sa.UID, _ = f.integer(v.Value)
		}
		if v, ok := fields["subid_start"]; ok {
			sa.SubIDStart, _ = f.integer(v.Value)
		}
		if v, ok := fields["name"]; ok {
			if name, ok := f.text(v.Value); ok {
				if problem := displayName(name); problem != "" {
					f.block(1, f.node(v.Value), "the display name %s %s", Quote(name), problem)
				}
				sa.Name = name
			}
		}
		if v, ok := fields["status"]; ok {
			if s, ok := f.oneOf(v.Value, "status", "active", "removed"); ok {
				sa.Status = Value[string]{Pos: f.node(v.Value), V: s}
			}
		}
		out = append(out, sa)
	}
	return out
}
