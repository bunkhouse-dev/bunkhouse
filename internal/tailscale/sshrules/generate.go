package sshrules

import (
	"regexp"
	"slices"
	"strings"
)

// plainAccount is a username a rule may name: the username pattern of C1,
// which leaves out every Tailscale keyword (they hold a colon or a star).
// root and admin accounts are refused besides.
var plainAccount = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// plainEmail is an email a rule may name as src: a local part of letters,
// digits and . _ + ' -, and a domain of at least two labels. Anything else,
// a star, a colon or a quote above all, is left out rather than guessed at.
var plainEmail = regexp.MustCompile(`^[A-Za-z0-9._+'-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)

// Generate makes the section from in: one accept rule for each person and
// delegated tag where the person may log in, from their email to their own
// account. Protected tags, and tags of no known kind, get none.
func Generate(in Input) *Section {
	s := &Section{Source: in.Source, Rules: []Rule{}}

	people := map[string]Person{}
	holders := map[string]int{} // active people by lowercased email
	for _, p := range in.People {
		people[p.Username] = p
		if p.Active && p.Email != "" {
			holders[strings.ToLower(p.Email)]++
		}
	}

	left := map[string]Reason{}
	for _, tag := range in.Tags {
		if tag.Kind != Delegated {
			s.Protected = append(s.Protected, tag.Name)
			continue
		}
		s.Delegated = append(s.Delegated, tag.Name)
		for _, user := range tag.Login {
			email, why := emailOf(user, people, holders)
			if why != "" {
				left[user] = why
				continue
			}
			s.Rules = append(s.Rules, Rule{
				Action: "accept",
				Src:    []string{email},
				Dst:    []string{"tag:" + tag.Name},
				Users:  []string{user},
			})
		}
	}

	slices.Sort(s.Delegated)
	slices.Sort(s.Protected)
	slices.SortFunc(s.Rules, func(a, b Rule) int {
		if c := strings.Compare(a.Users[0], b.Users[0]); c != 0 {
			return c
		}
		return strings.Compare(a.Dst[0], b.Dst[0])
	})
	s.Rules = slices.CompactFunc(s.Rules, func(a, b Rule) bool {
		return a.Users[0] == b.Users[0] && a.Dst[0] == b.Dst[0]
	})
	for user, why := range left {
		s.LeftOut = append(s.LeftOut, LeftOut{Username: user, Reason: why})
	}
	slices.SortFunc(s.LeftOut, func(a, b LeftOut) int { return strings.Compare(a.Username, b.Username) })
	return s
}

// emailOf returns the email that a rule for user names as src, lowercased,
// or why there is no rule for user.
func emailOf(user string, people map[string]Person, holders map[string]int) (string, Reason) {
	if !plainAccount.MatchString(user) || user == "root" || strings.HasSuffix(user, "-admin") {
		return "", NotPlainAccount
	}
	p, ok := people[user]
	switch {
	case !ok:
		return "", NotAPerson
	case !p.Active:
		return "", Removed
	case p.Email == "":
		return "", NoEmail
	case !plainEmail.MatchString(p.Email):
		return "", UnusableEmail
	case holders[strings.ToLower(p.Email)] > 1:
		return "", SharedEmail
	}
	return strings.ToLower(p.Email), ""
}
