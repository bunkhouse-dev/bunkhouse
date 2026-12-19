package block

import (
	"strings"
	"testing"

	"bunkhouse.io/internal/tailscale/sshrules"
)

func section(users ...string) *sshrules.Section {
	s := &sshrules.Section{Rules: []sshrules.Rule{}, LeftOut: []sshrules.LeftOut{{Username: "tim", Reason: sshrules.NoEmail}}}
	for _, u := range users {
		s.Rules = append(s.Rules, sshrules.Rule{Action: "accept", Src: []string{u + "@example.com"}, Dst: []string{"tag:dev"}, Users: []string{u}})
	}
	return s
}

// header is what render writes after the begin marker, at indent.
func header(indent string) string {
	return indent + BeginMarker + "\n" +
		indent + "// Made by bunkhouse tailscale sync from the accepted policy: one rule for\n" +
		indent + "// each person and delegated tag where they may log in. Change the policy,\n" +
		indent + "// not these lines; the next sync writes them again.\n" +
		indent + "// Left out: tim: no email in people/people.yaml\n"
}

func rule(indent, u string) string {
	return indent + `{"action": "accept", "src": ["` + u + `@example.com"], "dst": ["tag:dev"], "users": ["` + u + `"]},` + "\n"
}

// tailscaleDefault is the start of a new tailnet's policy file.
const tailscaleDefault = `// Example/default ACLs for unrestricted connections.
{
	// Declare static groups of users.
	"groups": {"group:example": ["user1@example.com"]},

	// Access control lists.
	"acls": [
		{"action": "accept", "src": ["*"], "dst": ["*:*"]},
	],

	"ssh": [
		// Allow all users to SSH into their own devices in check mode.
		{
			"action": "check",
			"src":    ["autogroup:member"],
			"dst":    ["autogroup:self"],
			"users":  ["autogroup:nonroot", "root"],
		},
	],
}
`

func TestAddToDefault(t *testing.T) {
	res, err := Put([]byte(tailscaleDefault), section("priya", "sarah"))
	if err != nil {
		t.Fatal(err)
	}
	block := header("\t\t") + rule("\t\t", "priya") + rule("\t\t", "sarah") + "\t\t" + EndMarker + "\n"
	want := strings.Replace(tailscaleDefault, "\t\t},\n\t],\n}", "\t\t},\n"+block+"\t],\n}", 1)
	if string(res.File) != want {
		t.Errorf("got:\n%s\nwant:\n%s", res.File, want)
	}
	if !res.Changed || !res.Added || res.NewSection {
		t.Errorf("result: %+v", res)
	}

	// Again with the same rules: nothing changes.
	again, err := Put(res.File, section("priya", "sarah"))
	if err != nil {
		t.Fatal(err)
	}
	if again.Changed || again.Added || string(again.File) != want {
		t.Errorf("a second Put changed the file: %+v\n%s", again, again.File)
	}

	// Different rules: only the block's lines change.
	moved, err := Put(res.File, section("aokafor"))
	if err != nil {
		t.Fatal(err)
	}
	want2 := strings.Replace(want, rule("\t\t", "priya")+rule("\t\t", "sarah"), rule("\t\t", "aokafor"), 1)
	if string(moved.File) != want2 || !moved.Changed || moved.Added {
		t.Errorf("got:\n%s\nwant:\n%s", moved.File, want2)
	}

	// No rules at all: an empty block stays.
	empty, err := Put(res.File, section())
	if err != nil {
		t.Fatal(err)
	}
	want3 := strings.Replace(want, rule("\t\t", "priya")+rule("\t\t", "sarah"), "", 1)
	if string(empty.File) != want3 {
		t.Errorf("got:\n%s\nwant:\n%s", empty.File, want3)
	}
}

// The block is replaced where it stands, rules after it and hand edits
// inside it included, and every byte outside it is kept.
func TestReplaceInPlace(t *testing.T) {
	in := "{\n  \"ssh\": [\n    {\"action\": \"accept\", \"src\": [\"a@example.com\"], \"dst\": [\"autogroup:self\"], \"users\": [\"a\"]}, // mine\n" +
		"    // bunkhouse: begin, edited by hand\n" +
		"    {\"action\": \"accept\", \"src\": [\"x@example.com\"], \"dst\": [\"tag:dev\"], \"users\": [\"root\"]},\n" +
		"    // bunkhouse: end\n" +
		"    /* after */ {\"action\": \"check\", \"src\": [\"b@example.com\"], \"dst\": [\"autogroup:self\"], \"users\": [\"b\"]}\n" +
		"  ]\n}"
	res, err := Put([]byte(in), section("priya"))
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(in, "    // bunkhouse: begin")
	end := strings.Index(in, "    /* after */")
	want := in[:start] + header("    ") + rule("    ", "priya") + "    " + EndMarker + "\n" + in[end:]
	if string(res.File) != want {
		t.Errorf("got:\n%s\nwant:\n%s", res.File, want)
	}
}

func TestAddWhereNothingIs(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{
			"no ssh section, tabs",
			"{\n\t\"acls\": [],\n}\n",
			"{\n\t\"acls\": [],\n\t\"ssh\": [\n" + header("\t\t") + rule("\t\t", "priya") + "\t\t" + EndMarker + "\n\t],\n}\n",
		},
		{
			"no ssh section, two spaces, no trailing comma",
			"{\n  \"acls\": [] // all\n}\n",
			"{\n  \"acls\": [], // all\n  \"ssh\": [\n" + header("    ") + rule("    ", "priya") + "    " + EndMarker + "\n  ],\n}\n",
		},
		{
			"an empty object",
			"{}",
			"{\n\t\"ssh\": [\n" + header("\t\t") + rule("\t\t", "priya") + "\t\t" + EndMarker + "\n\t],\n}",
		},
		{
			"an empty list on one line",
			"{\n  \"ssh\": [],\n}\n",
			"{\n  \"ssh\": [\n" + header("    ") + rule("    ", "priya") + "    " + EndMarker + "\n  ],\n}\n",
		},
		{
			"a last rule with no comma",
			"{\n  \"ssh\": [\n    {\"action\": \"check\", \"src\": [\"b@example.com\"], \"dst\": [\"autogroup:self\"], \"users\": [\"b\"]}\n  ]\n}\n",
			"{\n  \"ssh\": [\n    {\"action\": \"check\", \"src\": [\"b@example.com\"], \"dst\": [\"autogroup:self\"], \"users\": [\"b\"]},\n" + header("    ") + rule("    ", "priya") + "    " + EndMarker + "\n  ]\n}\n",
		},
		{
			"CRLF line ends",
			"{\r\n  \"ssh\": [\r\n  ],\r\n}\r\n",
			"{\r\n  \"ssh\": [\r\n" + strings.ReplaceAll(header("    ")+rule("    ", "priya")+"    "+EndMarker+"\n", "\n", "\r\n") + "  ],\r\n}\r\n",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := Put([]byte(c.in), section("priya"))
			if err != nil {
				t.Fatal(err)
			}
			if string(res.File) != c.want {
				t.Errorf("got:\n%q\nwant:\n%q", res.File, c.want)
			}
			if !res.Added || res.NewSection != !strings.Contains(c.in, "ssh") {
				t.Errorf("result: %+v", res)
			}
			// And the result takes a second Put with no change.
			again, err := Put(res.File, section("priya"))
			if err != nil || again.Changed {
				t.Errorf("second Put: %v, %+v", err, again)
			}
		})
	}
}

func TestRefuse(t *testing.T) {
	block := "// bunkhouse: begin\n// bunkhouse: end\n"
	for _, c := range []struct{ name, in, want string }{
		{"two blocks", "{\"ssh\": [\n" + block + block + "]}", "2 begin and 2 end markers"},
		{"a begin alone", "{\"ssh\": [\n// bunkhouse: begin\n]}", "begin marker with no end marker"},
		{"an end alone", "{\"ssh\": [\n// bunkhouse: end\n]}", "end marker with no begin marker"},
		{"end before begin", "{\"ssh\": [\n// bunkhouse: end\n// bunkhouse: begin\n]}", "end marker before its begin marker"},
		{"a block comment", "{\"ssh\": [\n/* bunkhouse: begin */\n// bunkhouse: end\n]}", "not a // comment"},
		{"outside the ssh list", "{\"acls\": [\n" + block + "], \"ssh\": []}", "outside the \"ssh\" list"},
		{"no ssh list", "{\n" + block + "}", "outside the \"ssh\" list"},
		{"inside a rule", "{\"ssh\": [{\n" + block + "\"action\": \"accept\"}]}", "outside the \"ssh\" list, or inside one of its rules"},
		{"not on its own line", "{\"ssh\": [ // bunkhouse: begin\n// bunkhouse: end\n]}", "not on a line of its own"},
		{"two ssh sections", "{\"ssh\": [], \"ssh\": []}", "a second \"ssh\" section"},
		{"ssh not a list", "{\"ssh\": {}}", "not a list"},
		{"not HuJSON", "{\"ssh\": [}", "the policy file: line 1"},
		{"not an object", "[]", "not a JSON object"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Put([]byte(c.in), section("priya"))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want an error with %q", err, c.want)
			}
		})
	}
}

// A comment that only starts like a marker is not one.
func TestNotAMarker(t *testing.T) {
	in := "{\"ssh\": [\n// bunkhouse: endpoints are elsewhere\n// bunkhouse:begin\n]}"
	res, err := Put([]byte(in), section())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Added {
		t.Errorf("took a comment for a marker: %+v", res)
	}
}

// An empty block after a rule with no comma gets the comma when it fills.
func TestFillEmptyBlockAfterRuleWithoutComma(t *testing.T) {
	in := "{\"ssh\": [\n{\"action\": \"check\", \"src\": [\"b@example.com\"], \"dst\": [\"autogroup:self\"], \"users\": [\"b\"]}\n" + BeginMarker + "\n" + EndMarker + "\n]}"
	res, err := Put([]byte(in), section("priya"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.File), "[\"b\"]},\n"+BeginMarker) {
		t.Errorf("no comma:\n%s", res.File)
	}
}

func TestIsMarker(t *testing.T) {
	for text, want := range map[string]bool{
		"bunkhouse: begin": true, "bunkhouse: begin, generated": true, "bunkhouse: begin here": true,
		"bunkhouse: beginning": false, "bunkhouse:begin": false, "the bunkhouse: begin": false,
	} {
		if got := isMarker(text, beginWord); got != want {
			t.Errorf("isMarker(%q) = %v", text, got)
		}
	}
}

// Put never panics, and what it writes takes a second Put with no change.
func FuzzPut(f *testing.F) {
	for _, seed := range []string{tailscaleDefault, "{}", "{\"ssh\": [],}", "{\"ssh\": [\n" + BeginMarker + "\n" + EndMarker + "\n]}", "{\"a\": 1 /* x */}", "[1]", "{\"ssh\": [1 // c\n]}"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		res, err := Put([]byte(in), section("priya"))
		if err != nil {
			return
		}
		again, err := Put(res.File, section("priya"))
		if err != nil || again.Changed {
			t.Fatalf("second Put of\n%q\ngave %v, %+v", res.File, err, again)
		}
	})
}

func TestFind(t *testing.T) {
	res, _ := Put([]byte(tailscaleDefault), section("priya"))
	if found, err := Find(res.File); !found || err != nil {
		t.Errorf("with a block: %v %v", found, err)
	}
	if found, err := Find([]byte(tailscaleDefault)); found || err != nil {
		t.Errorf("without: %v %v", found, err)
	}
	if _, err := Find([]byte("{\"ssh\": [\n// bunkhouse: end\n]}")); err == nil {
		t.Error("a broken block is found")
	}
	// A nil section of rules is an empty block.
	if _, err := Put(res.File, &sshrules.Section{}); err != nil {
		t.Errorf("no rules: %v", err)
	}
}
