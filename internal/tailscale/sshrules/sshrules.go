// Package sshrules makes the "ssh" section of a tailnet's policy file from
// the accepted policy, and checks a policy file against it.
//
// Tailscale SSH logs a person in only to an account that already exists on
// the machine. Bunkhouse makes the accounts; these rules say which person,
// known to Tailscale by their directory email, may log in as which
// account on the machines of which tag. The owner's decisions (2026-12-18):
//
//   - One accept rule per person and delegated tag where that person may log
//     in: src their email from people/people.yaml, dst the tag as tag:<name>,
//     users their own username. A person with no email is left out and
//     listed.
//   - Never generated: rules for protected tags, admin accounts, root,
//     autogroup:nonroot or localpart:. Protected machines keep OpenSSH, with
//     the security key and tickets.
//   - Stable sorted output, so that a diff of the policy file is readable.
//
// Package paste, a Destination, prints the section for a person to paste
// into the policy file. Package block puts its rules into Bunkhouse's own
// block of a policy file, which package tailnet reads and writes through
// Tailscale's API. This package imports no vendor library.
package sshrules

import (
	"context"
	"encoding/json"
	"strings"
)

// Kind is the kind of a tag, as the signed snapshot says.
type Kind string

// The two kinds of tag. C1, "Machine tags".
const (
	Protected Kind = "protected"
	Delegated Kind = "delegated"
)

// Input is the accepted policy, reduced to what the rules are made from.
type Input struct {
	// Source names the state the input was read from. The printed section
	// says it.
	Source string

	// People are the people of people/people.yaml, removed ones included.
	People []Person

	// Tags are the tags of the snapshot, each with the accounts that may
	// log in on its machines.
	Tags []Tag

	// Hosts are the machines of the snapshot, each with its tags.
	Hosts []Host
}

// Person is a person of people/people.yaml.
type Person struct {
	Username string
	Email    string // "" when the file has none
	Active   bool
}

// Tag is a tag of the snapshot.
type Tag struct {
	Name string
	Kind Kind

	// Login holds the active accounts that may log in on the tag's
	// machines: the tag's login list, flattened, as the bundle carries it.
	Login []string
}

// Host is a machine of the snapshot.
type Host struct {
	Name string
	Tags []string
}

// Rule is one rule of the policy file's "ssh" section, in Tailscale's
// field names.
type Rule struct {
	Action string   `json:"action"`
	Src    []string `json:"src"`
	Dst    []string `json:"dst"`
	Users  []string `json:"users"`
}

// Section is the generated "ssh" section.
type Section struct {
	// Source is Input.Source.
	Source string

	// Rules are sorted by account, then by tag. Never nil.
	Rules []Rule

	// Delegated and Protected are the tag names of each kind, sorted.
	// Rules reach only Delegated.
	Delegated, Protected []string

	// LeftOut are the accounts that may log in on a delegated tag and have
	// no rule, sorted by username, each once.
	LeftOut []LeftOut
}

// LeftOut is an account that has no rule, and why.
type LeftOut struct {
	Username string
	Reason   Reason
}

// Reason says why an account was left out.
type Reason string

// The reasons.
const (
	// NoEmail: people/people.yaml has no email for the person.
	NoEmail Reason = "no email in people/people.yaml"

	// SharedEmail: another active person has the same email, so Tailscale
	// could not tell them apart.
	SharedEmail Reason = "another active person has the same email"

	// UnusableEmail: the email holds a character that Tailscale's policy
	// syntax gives a meaning to, or does not look like a login name.
	UnusableEmail Reason = "the email is not a plain address that a rule can name"

	// NotAPerson: the account is not in people/people.yaml, such as a
	// service account. Rules are for people.
	NotAPerson Reason = "not a person in people/people.yaml"

	// Removed: the person's status is removed. The bundle names no removed
	// account in a login list, so this is a guard.
	Removed Reason = "removed"

	// NotPlainAccount: the name is root, an admin account, or Tailscale
	// syntax. Never generated.
	NotPlainAccount Reason = "not a plain account name; never generated"
)

// Destination is where a generated section goes.
type Destination interface {
	// Put delivers the section.
	Put(ctx context.Context, s *Section) error
}

// Line writes the rule as one line of HuJSON, with no comma after it, in
// Tailscale's field order: action, src, dst, users.
func (r Rule) Line() string {
	return "{\"action\": " + quote(r.Action) + ", \"src\": " + list(r.Src) +
		", \"dst\": " + list(r.Dst) + ", \"users\": " + list(r.Users) + "}"
}

// Comment returns s with each control character replaced by "?", so that
// it cannot end the line comment it is written in.
func Comment(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x2028 || r == 0x2029 || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}

// list writes a JSON array of strings on one line.
func list(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = quote(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// quote writes s as a JSON string, without escaping HTML characters.
func quote(s string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	return strings.TrimSuffix(b.String(), "\n")
}
