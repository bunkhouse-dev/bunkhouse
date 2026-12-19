package tailscale

import (
	"os"
	"strings"
	"testing"

	"bunkhouse.io/internal/tailscale/sshrules"
)

// What the rule generator does with a person's email is what C1's rule for
// email and the ssh-rules help say: the email is the tailnet login, no two
// active people share it, and a missing, unusable or shared one is left
// out and listed.
func TestEmailRuleDocumented(t *testing.T) {
	said := map[sshrules.Reason]string{
		sshrules.NoEmail:       "missing",
		sshrules.UnusableEmail: "not a plain address a rule can name",
		sshrules.SharedEmail:   "shared",
	}
	doc, err := os.ReadFile("../../docs/contracts/C1-policy-repo.md")
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(string(doc), "\n- `email` is ")
	if start < 0 {
		t.Fatal("C1 has no rule for email")
	}
	rule := string(doc[start+1:])
	if end := strings.Index(rule, "\n- "); end >= 0 {
		rule = rule[:end]
	}
	rule = strings.Join(strings.Fields(rule), " ")
	help := strings.Join(strings.Fields(usage), " ")
	for _, want := range []string{"tailnet login", "no two active people may share it", "lists who it left out"} {
		if !strings.Contains(rule, want) {
			t.Errorf("C1's rule for email does not say %q:\n%s", want, rule)
		}
	}
	if strings.Contains(rule, "Nothing identifies a person by it") {
		t.Errorf("C1's rule for email says nothing identifies a person by it, and Tailscale SSH rules do:\n%s", rule)
	}
	for reason, phrase := range said {
		if !strings.Contains(rule, phrase) {
			t.Errorf("C1's rule for email does not say that a person is left out when %s (%q)", reason, phrase)
		}
		if !strings.Contains(help, phrase) {
			t.Errorf("the ssh-rules help does not say that a person is left out when %s (%q)", reason, phrase)
		}
	}
}
