package edit

import (
	"fmt"
	"slices"
	"strings"

	"bunkhouse.io/internal/policy/load"
)

// memberRef reads a reference to a person, a service account or a group as
// a person typed it, user:NAME or group:NAME, and resolves it in the state
// (C1, "References": "Every field that names one of these uses the
// prefix"; user:NAME is "a person or service account"). A name without
// its prefix is refused, with the forms that exist; a name that resolves
// to nothing is refused with the nearest one, as bunkhouse check words it.
func (s *state) memberRef(text string) (load.Ref, error) {
	prefix, name, ok := strings.Cut(text, ":")
	if !ok {
		return load.Ref{}, s.bare(text)
	}
	switch prefix {
	case "user":
		if s.account(name) {
			return load.Ref{Prefix: "user", Name: name}, nil
		}
		return load.Ref{}, fmt.Errorf("there is no person or service account %s in %s or %s%s", load.Quote(name), PeopleFile, ServiceAccountsFile, didYouMean(text, s.refNames()))
	case "group":
		if s.group(name) != nil {
			return load.Ref{Prefix: "group", Name: name}, nil
		}
		return load.Ref{}, fmt.Errorf("there is no group %s in %s or %s%s", load.Quote(name), GroupsFile, IDPGroupsFile, didYouMean(text, s.refNames()))
	}
	return load.Ref{}, fmt.Errorf("%s is not user:NAME or group:NAME: this names a person, a service account or a group", load.Quote(text))
}

// bare refuses a name given without its prefix, naming the forms that
// exist: user:NAME for a person or a service account, group:NAME for a
// group.
func (s *state) bare(name string) error {
	var forms []string
	if s.account(name) {
		forms = append(forms, "user:"+name)
	}
	if s.group(name) != nil {
		forms = append(forms, "group:"+name)
	}
	if len(forms) == 0 {
		if m := Closest(name, s.bareNames()); m != "" {
			forms = append(forms, s.prefixed(m)...)
		}
	}
	msg := fmt.Sprintf("%s has no prefix: a reference is user:NAME for a person or a service account, or group:NAME for a group", load.Quote(name))
	if len(forms) > 0 {
		msg += fmt.Sprintf(" (did you mean %s?)", strings.Join(quoteAll(forms), " or "))
	}
	return fmt.Errorf("%s", msg)
}

// person reports whether name is a person of people/people.yaml.
func (s *state) person(name string) bool {
	return slices.ContainsFunc(s.p.People, func(p load.Person) bool { return p.Username == name })
}

// service is the service account name of people/service-accounts.yaml, or
// nil.
func (s *state) service(name string) *load.ServiceAccount {
	for i, a := range s.p.ServiceAccounts {
		if a.Username == name {
			return &s.p.ServiceAccounts[i]
		}
	}
	return nil
}

// account reports whether name is a person or a service account: what
// user:NAME names.
func (s *state) account(name string) bool {
	return s.person(name) || s.service(name) != nil
}

// group is the group name of groups.yaml or people/idp-groups.yaml, or nil.
func (s *state) group(name string) *load.Group {
	for i, g := range s.p.Groups {
		if g.Name == name {
			return &s.p.Groups[i]
		}
	}
	return nil
}

// refNames are every reference to a person, a service account or a group
// that the state has.
func (s *state) refNames() []string {
	var out []string
	for _, a := range s.p.Accounts() {
		out = append(out, "user:"+a.Username)
	}
	for _, g := range s.p.Groups {
		out = append(out, "group:"+g.Name)
	}
	return out
}

// bareNames are the names of every person, service account and group.
func (s *state) bareNames() []string {
	var out []string
	for _, a := range s.p.Accounts() {
		out = append(out, a.Username)
	}
	for _, g := range s.p.Groups {
		out = append(out, g.Name)
	}
	return out
}

// prefixed are the references that name has: user:, group: or both.
func (s *state) prefixed(name string) []string {
	var out []string
	if s.account(name) {
		out = append(out, "user:"+name)
	}
	if s.group(name) != nil {
		out = append(out, "group:"+name)
	}
	return out
}

// didYouMean is " (did you mean "X"?)" for the one candidate nearest to
// name, as bunkhouse check writes it, or "".
func didYouMean(name string, candidates []string) string {
	if m := Closest(name, candidates); m != "" {
		return fmt.Sprintf(" (did you mean %s?)", load.Quote(m))
	}
	return ""
}

func quoteAll(items []string) []string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = load.Quote(s)
	}
	return out
}
