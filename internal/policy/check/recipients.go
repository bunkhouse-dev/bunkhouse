package check

import (
	"fmt"
	"slices"
	"strings"

	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
)

// RecipientChange is how the recipient labels of one secret file differ
// from the expected recipients (C1, "Expected recipients").
type RecipientChange struct {
	Secret string

	// Add are the expected recipients the file has no label for, and
	// Remove the labels that are not expected recipients, each with a name
	// for a person.
	Add, Remove []Recipient

	// NoneCanSync is set when no label of the file is one that a recipient
	// sync can decrypt with: for a secret with a reader group, an expected
	// laptop key; for a root-only one, an expected host, which reseals it.
	// The value then has to be given again with bunkhouse secret set.
	NoneCanSync bool
}

// Recipient is an age recipient and what it is, for a person to read: a
// host's name, or whose laptop key it is.
type Recipient struct {
	Age  string
	Name string
}

// String writes the recipient by its name, with the recipient where no name
// is known.
func (r Recipient) String() string {
	if r.Name == "" {
		return r.Age
	}
	return r.Name
}

// RecipientChanges compares the recipient labels of every secret file of p
// whose secret is in s with the expected recipients that
// derive.ExpectedRecipients computes, and returns the secrets whose labels
// differ, sorted by name. s must be a snapshot whose signatures have been
// checked from a trusted anchor. A file that breaks the SOPS profile has its
// blocking finding instead.
func RecipientChanges(p *load.Policy, s *signing.Snapshot) []RecipientChange {
	hostOf := map[string]string{}
	for _, h := range s.Hosts {
		hostOf[h.AgeRecipient] = "the host " + h.Name
	}
	for _, l := range p.RetiredIDs {
		if l.Kind == "age_recipient" {
			if _, ok := hostOf[l.Value]; !ok {
				hostOf[l.Value] = "the host " + l.Name + ", no longer enrolled with it"
			}
		}
	}
	laptopOf := map[string]string{}
	for _, f := range p.Recipients {
		for _, r := range f.Recipients {
			laptopOf[r.V] = f.Username + "'s laptop key " + short(r.V)
		}
	}
	name := func(age string) Recipient {
		if n, ok := hostOf[age]; ok {
			return Recipient{age, n}
		}
		return Recipient{age, laptopOf[age]}
	}

	var out []RecipientChange
	for _, f := range p.SecretFiles {
		i := slices.IndexFunc(s.Secrets, func(x signing.SnapshotSecret) bool { return x.Name == f.Name })
		if f.Parsed == nil || i < 0 {
			continue
		}
		hosts, laptops, err := derive.ExpectedRecipients(s, p, f.Name)
		if err != nil {
			continue
		}
		expected := slices.Concat(hosts, laptops)
		labels := f.Parsed.Recipients()
		c := RecipientChange{Secret: f.Name}
		for _, e := range expected {
			if !slices.Contains(labels, e) {
				c.Add = append(c.Add, name(e))
			}
		}
		for _, l := range labels {
			if !slices.Contains(expected, l) {
				c.Remove = append(c.Remove, name(l))
			}
		}
		if len(c.Add) == 0 && len(c.Remove) == 0 {
			continue
		}
		decrypts := laptops
		if s.Secrets[i].Readers != signing.ReadersGroup {
			decrypts = hosts
		}
		c.NoneCanSync = !slices.ContainsFunc(labels, func(l string) bool { return slices.Contains(decrypts, l) })
		out = append(out, c)
	}
	return out
}

// Recipients is follow-up 1: "A secret's recipient labels differ from the
// expected recipients. The report lists what to add and remove." s must be
// a snapshot whose signatures have been checked from a trusted anchor: the
// release check makes it once the snapshot has passed check 9. The fix is a
// recipient sync, or, where nobody who can decrypt is still a recipient,
// the value given again ("Where no host can reseal the secret, follow-up 1
// reports it, and the fix is set").
func Recipients(p *load.Policy, s *signing.Snapshot) []load.Finding {
	var r report
	for _, c := range RecipientChanges(p, s) {
		var parts []string
		if len(c.Add) > 0 {
			parts = append(parts, "add "+joinRecipients(c.Add))
		}
		if len(c.Remove) > 0 {
			parts = append(parts, "remove "+joinRecipients(c.Remove))
		}
		fix := fmt.Sprintf("run `bunkhouse secret sync %s`", c.Secret)
		if c.NoneCanSync {
			fix = fmt.Sprintf("nobody who can decrypt it is still a recipient, so give its value again with `bunkhouse secret set %s`", c.Secret)
		}
		r.followUp(1, load.Pos{File: secretPath(c.Secret)}, "the secret %s is not encrypted for the machines and people expected to read it: %s. To fix it, %s (the check compares labels; it cannot prove who can decrypt)",
			load.Quote(c.Secret), strings.Join(parts, "; "), fix)
	}
	return r.Findings
}

func joinRecipients(rs []Recipient) string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.String()
	}
	return strings.Join(out, ", ")
}

// short writes an age recipient as its first 12 characters, enough to tell
// a person's keys apart.
func short(age string) string {
	if len(age) <= 16 {
		return age
	}
	return age[:12] + "..."
}
