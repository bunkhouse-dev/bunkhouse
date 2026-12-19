package sshrules

import (
	"reflect"
	"strings"
	"testing"
)

// matching is a policy file whose ssh section is exactly team()'s, with
// every machine's tag owned.
const matching = `{
  // Bunkhouse machines join as tagged devices.
  "tagOwners": {
    "tag:dev":     ["autogroup:admin"],
    "tag:gpu":     ["autogroup:admin"],
    "tag:sandbox": ["autogroup:admin"],
  },
  "ssh": [
    {"action": "accept", "src": ["priya@example.com"], "dst": ["tag:dev"], "users": ["priya"]},
    {"action": "accept", "src": ["sarah.chen@example.com"], "dst": ["tag:dev"], "users": ["sarah"]},
    {"action": "accept", "src": ["sarah.chen@example.com"], "dst": ["tag:sandbox"], "users": ["sarah"]},
    /* A rule for the team's own laptops is none of Bunkhouse's business. */
    {"action": "check", "src": ["autogroup:member"], "dst": ["autogroup:self"], "users": ["autogroup:nonroot"]},
  ],
}`

func TestCheckMatching(t *testing.T) {
	got, err := Check([]byte(matching), team())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("warnings for a matching file:\n%s", strings.Join(got, "\n"))
	}
}

// Rules may be written in other shapes, so long as they grant the same:
// several tags in one rule, a group for src, check in place of accept, and
// an email in another case.
func TestCheckEquivalentShapes(t *testing.T) {
	file := `{
  "groups": {"group:sarah": ["Sarah.Chen@example.com"]},
  "tagOwners": {"tag:dev": [], "tag:gpu": [], "tag:sandbox": []},
  "ssh": [
    {"action": "check", "src": ["group:sarah"], "dst": ["tag:dev", "tag:sandbox"], "users": ["sarah"]},
    {"action": "accept", "src": ["priya@example.com"], "dst": ["tag:dev"], "users": ["priya"], "checkPeriod": "12h"},
  ],
}`
	got, err := Check([]byte(file), team())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("warnings:\n%s", strings.Join(got, "\n"))
	}
}

func TestCheckWarns(t *testing.T) {
	file := `{
  "tagOwners": {"tag:dev": []},
  "ssh": [
    // Tailscale's default, widened to every device.
    {"action": "check", "src": ["autogroup:member"], "dst": ["*"], "users": ["autogroup:nonroot", "root"]},
    {"action": "accept", "src": ["priya@example.com"], "dst": ["tag:dev"], "users": ["priya", "root"]},
    {"action": "accept", "src": ["sarah.chen@example.com"], "dst": ["tag:gpu"], "users": ["sarah"]},
    {"action": "accept", "src": ["lou@example.com"], "dst": ["tag:dev"], "users": ["lou"]},
    {"action": "accept", "src": ["priya@example.com"], "dst": ["tag:dev"], "users": ["localpart:*@example.com"]},
    {"action": "accept", "src": ["tag:ci"], "dst": ["tag:sandbox"], "users": ["sarah"]},
  ],
}`
	got, err := Check([]byte(file), team())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ssh rule 1 reaches tag:gpu and tag:prod, which are protected: Tailscale SSH must not reach protected machines, which keep OpenSSH",
		"ssh rule 1 grants root on tag:dev, tag:gpu, tag:prod and tag:sandbox: never on Bunkhouse machines",
		"ssh rule 1 grants autogroup:nonroot on tag:dev, tag:gpu, tag:prod and tag:sandbox: never on Bunkhouse machines",
		"ssh rule 1 lets autogroup:member log in on tag:dev and tag:sandbox: Bunkhouse rules name one person each",
		"ssh rule 2 grants root on tag:dev: never on Bunkhouse machines",
		"ssh rule 3 reaches tag:gpu, which is protected: Tailscale SSH must not reach protected machines, which keep OpenSSH",
		"ssh rule 4 lets lou@example.com log in as lou on tag:dev, which the policy does not grant",
		"ssh rule 5 grants localpart:*@example.com on tag:dev: never on Bunkhouse machines",
		"ssh rule 6 lets tag:ci log in on tag:sandbox: Bunkhouse rules name one person each",
		"machine gpu-1: tag:gpu is not in tagOwners",
		"missing: no rule lets sarah.chen@example.com log in as sarah on tag:dev",
		"missing: no rule lets sarah.chen@example.com log in as sarah on tag:sandbox",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("warnings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A file with no ssh section misses every rule.
func TestCheckNoSection(t *testing.T) {
	got, err := Check([]byte(`{"tagOwners": {"tag:dev": [], "tag:gpu": []}}`), team())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || !strings.HasPrefix(got[0], "missing: ") {
		t.Errorf("warnings:\n%s", strings.Join(got, "\n"))
	}
}

func TestCheckRefusesBadFile(t *testing.T) {
	for _, file := range []string{`{"ssh": [}`, `{"ssh": {}}`, `[]`, `{"ssh": [{"src": "x"}]}`} {
		if _, err := Check([]byte(file), team()); err == nil {
			t.Errorf("%s: no error", file)
		}
	}
}
