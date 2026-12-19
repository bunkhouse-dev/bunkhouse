package sshrules

import (
	"fmt"
	"slices"
	"strings"

	"bunkhouse.io/internal/tailscale/hujson"
)

// policyFile is the part of a tailnet policy file that Check reads.
type policyFile struct {
	Groups    map[string][]string `json:"groups"`
	TagOwners map[string][]string `json:"tagOwners"`
	SSH       []fileRule          `json:"ssh"`
}

type fileRule struct {
	Action string   `json:"action"`
	Src    []string `json:"src"`
	Dst    []string `json:"dst"`
	Users  []string `json:"users"`
}

// grant is one person logging in as one account on one tag.
type grant struct{ email, user, tag string }

// Check reads a tailnet policy file and returns a warning for each thing in
// it that the policy in disagrees with, in this order: for each ssh rule in
// turn, that it reaches a protected tag, grants root, autogroup:nonroot or
// a localpart: mapping on one of the policy's tags, lets something that is
// not one person log in on a delegated tag, or grants a login that the
// generated rules do not; then each machine whose tags are not all in
// tagOwners; then each generated rule that no rule of the file grants.
// An error means the file could not be read as a policy file.
//
// A file's rule grants what the generated rules grant if it has the action
// accept or check, its src names the person's email, directly or through a
// group of the file, its dst the tag (or "*"), and its users the account.
// Emails are compared without regard to case.
func Check(file []byte, in Input) ([]string, error) {
	var pf policyFile
	if err := hujson.Unmarshal(file, &pf); err != nil {
		return nil, fmt.Errorf("the policy file: %w", err)
	}
	kinds := map[string]Kind{}
	var all []string
	for _, t := range in.Tags {
		kinds[t.Name] = t.Kind
		all = append(all, t.Name)
	}
	slices.Sort(all)

	want := map[grant]bool{}
	for _, r := range Generate(in).Rules {
		want[grant{r.Src[0], r.Users[0], strings.TrimPrefix(r.Dst[0], "tag:")}] = true
	}

	var warnings []string
	granted := map[grant]bool{}
	for i, r := range pf.SSH {
		n := i + 1
		reached := reaches(r.Dst, kinds, all)
		var protected, delegated []string
		for _, t := range reached {
			if kinds[t] == Delegated {
				delegated = append(delegated, t)
			} else {
				protected = append(protected, t)
			}
		}
		if len(protected) > 0 {
			verb := "is"
			if len(protected) > 1 {
				verb = "are"
			}
			warnings = append(warnings, fmt.Sprintf("ssh rule %d reaches %s, which %s protected: Tailscale SSH must not reach protected machines, which keep OpenSSH",
				n, tagList(protected), verb))
		}
		if len(reached) == 0 {
			continue
		}
		var accounts []string
		var keywords []string
		for _, u := range r.Users {
			switch {
			case u == "root", u == "autogroup:nonroot", strings.HasPrefix(u, "localpart:"):
				if !slices.Contains(keywords, u) {
					keywords = append(keywords, u)
				}
			default:
				accounts = append(accounts, u)
			}
		}
		slices.SortFunc(keywords, keywordOrder)
		for _, k := range keywords {
			warnings = append(warnings, fmt.Sprintf("ssh rule %d grants %s on %s: never on Bunkhouse machines", n, k, tagList(reached)))
		}
		if len(delegated) == 0 || (r.Action != "accept" && r.Action != "check") {
			continue
		}
		emails, others := expand(r.Src, pf.Groups)
		if len(others) > 0 {
			warnings = append(warnings, fmt.Sprintf("ssh rule %d lets %s log in on %s: Bunkhouse rules name one person each",
				n, strings.Join(others, ", "), tagList(delegated)))
		}
		for _, email := range emails {
			for _, user := range accounts {
				for _, tag := range delegated {
					g := grant{email, user, tag}
					granted[g] = true
					if !want[g] {
						warnings = append(warnings, fmt.Sprintf("ssh rule %d lets %s log in as %s on tag:%s, which the policy does not grant", n, email, user, tag))
					}
				}
			}
		}
	}

	hosts := slices.Clone(in.Hosts)
	slices.SortFunc(hosts, func(a, b Host) int { return strings.Compare(a.Name, b.Name) })
	for _, h := range hosts {
		var missing []string
		for _, t := range h.Tags {
			if _, ok := pf.TagOwners["tag:"+t]; !ok {
				missing = append(missing, t)
			}
		}
		if len(missing) > 0 {
			slices.Sort(missing)
			verb := "is"
			if len(missing) > 1 {
				verb = "are"
			}
			warnings = append(warnings, fmt.Sprintf("machine %s: %s %s not in tagOwners", h.Name, tagList(missing), verb))
		}
	}

	var missing []grant
	for g := range want {
		if !granted[g] {
			missing = append(missing, g)
		}
	}
	slices.SortFunc(missing, func(a, b grant) int {
		if c := strings.Compare(a.user, b.user); c != 0 {
			return c
		}
		return strings.Compare(a.tag, b.tag)
	})
	for _, g := range missing {
		warnings = append(warnings, fmt.Sprintf("missing: no rule lets %s log in as %s on tag:%s", g.email, g.user, g.tag))
	}
	return warnings, nil
}

// reaches returns the policy's tags that dst names, sorted: tag:<name>, or
// every tag for "*". Anything else in dst is a device a person owns, which
// a Bunkhouse machine never is.
func reaches(dst []string, kinds map[string]Kind, all []string) []string {
	var out []string
	for _, d := range dst {
		if d == "*" {
			return all
		}
		if name, ok := strings.CutPrefix(d, "tag:"); ok {
			if _, ours := kinds[name]; ours && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	slices.Sort(out)
	return out
}

// expand returns the emails that src names, lowercased, directly or
// through a group of the file, and the entries that name something other
// than one person: autogroups, tags, "*", and groups the file lacks.
func expand(src []string, groups map[string][]string) (emails, others []string) {
	add := func(s string) {
		if isLogin(s) {
			if e := strings.ToLower(s); !slices.Contains(emails, e) {
				emails = append(emails, e)
			}
			return
		}
		if !slices.Contains(others, s) {
			others = append(others, s)
		}
	}
	for _, s := range src {
		members, ok := groups[s]
		if !strings.HasPrefix(s, "group:") || !ok {
			add(s)
			continue
		}
		for _, m := range members {
			add(m)
		}
	}
	return emails, others
}

// isLogin reports whether s names one Tailscale login: it has an @ and none
// of the characters of Tailscale's other forms.
func isLogin(s string) bool {
	return strings.Contains(s, "@") && !strings.ContainsAny(s, ":*")
}

// keywordOrder puts root first, then autogroup:nonroot, then localpart:
// mappings by name.
func keywordOrder(a, b string) int {
	rank := func(s string) int {
		switch s {
		case "root":
			return 0
		case "autogroup:nonroot":
			return 1
		}
		return 2
	}
	if c := rank(a) - rank(b); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

// tagList writes tag names as "tag:a", "tag:a and tag:b" or
// "tag:a, tag:b and tag:c".
func tagList(names []string) string {
	tags := make([]string, len(names))
	for i, n := range names {
		tags[i] = "tag:" + n
	}
	if len(tags) == 1 {
		return tags[0]
	}
	return strings.Join(tags[:len(tags)-1], ", ") + " and " + tags[len(tags)-1]
}
