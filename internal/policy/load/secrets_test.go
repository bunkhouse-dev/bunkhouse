package load_test

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/memsource"
)

// accessExample is the example of C1, "secrets/access.yaml", byte for byte.
const accessExample = `schema: 1
secrets:
  aws-research:
    generation: 1
    machines:
      - "tag:gpu"
    reader_group: "group:ml-readers"
    home_link: ".aws/credentials"
  hf-token:
    generation: 1
    machines:
      - "tag:gpu"
    reader_group: "group:ml-research"
    env_var: "HF_TOKEN"
  models-deploy-key:
    generation: 1
    machines:
      - "tag:inference"
    services:
      - "model-server.service"
    restart: "auto"
  old-token:
    generation: 2
    machines:
      - "tag:gpu"
    status: "removed"
`

// sopsExample is a secret file in the SOPS profile, from the tests of
// internal/sopsfile.
func sopsExample(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../sopsfile/testdata/hf-token.sops.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSecretAccessExample: C1's example loads, every value as written, and
// renders back to the same bytes.
func TestSecretAccessExample(t *testing.T) {
	m := example(t)
	m.WriteString("secrets/access.yaml", accessExample)
	p, findings := load.Load(m)
	expect(t, findings)
	a := p.SecretAccess
	if a == nil || len(a.Secrets) != 4 {
		t.Fatalf("secrets/access.yaml read as %+v", a)
	}
	aws, hf, models, old := a.Secrets[0], a.Secrets[1], a.Secrets[2], a.Secrets[3]
	switch {
	case aws.Name != "aws-research" || aws.Generation.V != 1 || len(aws.Machines) != 1 || aws.Machines[0].String() != "tag:gpu" ||
		aws.ReaderGroup == nil || aws.ReaderGroup.String() != "group:ml-readers" || aws.HomeLink.V != ".aws/credentials" || aws.EnvVar.Line != 0:
		t.Errorf("aws-research: %+v", aws)
	case hf.EnvVar.V != "HF_TOKEN" || hf.HomeLink.Line != 0 || hf.Removed:
		t.Errorf("hf-token: %+v", hf)
	case models.ReaderGroup != nil || len(models.Services) != 1 || models.Services[0].V != "model-server.service" || models.Restart.V != "auto":
		t.Errorf("models-deploy-key: %+v", models)
	case !old.Removed || old.Generation.V != 2 || old.Restart.V != "" || old.Restart.Line != 0:
		t.Errorf("old-token: %+v", old)
	}
	if got := load.RenderSecretAccess(a.Secrets); !bytes.Equal(got, []byte(accessExample)) {
		t.Errorf("the example renders as\n%s", got)
	}
	if got := string(load.RenderSecretAccess(nil)); got != "schema: 1\nsecrets: {}\n" {
		t.Errorf("no secrets render as %q", got)
	}
}

// accessRule is one change to C1's example of secrets/access.yaml and the
// findings it gives.
func accessRule(name, old, new string, want ...string) rule {
	return rule{name, func(t *testing.T, m *memsource.Mem) {
		if !strings.Contains(accessExample, old) {
			t.Fatalf("the example does not hold %q", old)
		}
		m.WriteString("secrets/access.yaml", strings.Replace(accessExample, old, new, 1))
	}, want}
}

// TestSecretAccessRules covers the value rules of "secrets/access.yaml" and
// its fixed form.
func TestSecretAccessRules(t *testing.T) {
	const f = "secrets/access.yaml"
	runRules(t, []rule{
		{"an empty file in its fixed form", write(f, "schema: 1\nsecrets: {}\n"), nil},
		{"no schema", write(f, "secrets: {}\n"), []string{f + ":1 blocking 1"}},
		accessRule("generation 0", "generation: 2", "generation: 0", f+":23 blocking 1"),
		accessRule("no generation", "    generation: 2\n", "", f+":22 blocking 1"),
		accessRule("no machines", "    machines:\n      - \"tag:inference\"\n", "", f+":15 blocking 1"),
		accessRule("machines empty", "    machines:\n      - \"tag:inference\"\n", "    machines: []\n", f+":17 blocking 1"),
		accessRule("a machine that is a group", `"tag:inference"`, `"group:ml"`, f+":18 blocking 5"),
		accessRule("a reader that is a tag", `"group:ml-readers"`, `"tag:gpu"`, f+":7 blocking 5"),
		accessRule("an env_var in small letters", `"HF_TOKEN"`, `"hf_token"`, f+":14 blocking 1"),
		accessRule("an env_var LD_PRELOAD", `"HF_TOKEN"`, `"LD_PRELOAD"`, f+":14 blocking 1"),
		accessRule("an env_var PATH", `"HF_TOKEN"`, `"PATH"`, f+":14 blocking 1"),
		accessRule("an env_var for root only", `    restart: "auto"`, "    env_var: \"X\"\n    restart: \"auto\"", f+":21 blocking 1"),
		accessRule("a home_link of 5 segments", `".aws/credentials"`, `"a/b/c/d/e"`, f+":8 blocking 1"),
		accessRule("a home_link with ..", `".aws/credentials"`, `"../x"`, f+":8 blocking 1"),
		accessRule("a service that is not a unit", `"model-server.service"`, `"model server"`, f+":20 blocking 11"),
		accessRule("restart sometimes", `restart: "auto"`, `restart: "sometimes"`, f+":21 blocking 11"),
		accessRule("restart manual is left out of the fixed form", `restart: "auto"`, `restart: "manual"`, f+":21 blocking 1"),
		accessRule("status active", `status: "removed"`, `status: "active"`, f+":26 blocking 1"),
		accessRule("an unknown key", `    restart: "auto"`, "    restart: \"auto\"\n    owner: \"tim\"", f+":22 blocking 1"),
		accessRule("keys out of order", "    reader_group: \"group:ml-research\"\n    env_var: \"HF_TOKEN\"\n",
			"    env_var: \"HF_TOKEN\"\n    reader_group: \"group:ml-research\"\n", f+":13 blocking 1"),
		accessRule("secrets out of order", "  aws-research:", "  zz-research:", f+":3 blocking 1"),
		accessRule("a flow list", "    machines:\n      - \"tag:gpu\"\n    reader_group: \"group:ml-readers\"",
			"    machines: [\"tag:gpu\"]\n    reader_group: \"group:ml-readers\"", f+":5 blocking 1"),
		accessRule("a comment", "schema: 1\n", "schema: 1\n# who reads what\n", f+":2 blocking 1"),
		accessRule("machines unsorted", "      - \"tag:gpu\"\n    reader_group: \"group:ml-readers\"",
			"      - \"tag:gpu\"\n      - \"tag:dev\"\n    reader_group: \"group:ml-readers\"", f+":6 blocking 1"),
	})
}

// TestSecretFiles: a secret file is read as bytes and parsed under the SOPS
// profile, up to 1 MiB. One that breaks the profile is a blocking finding of
// check 1 at its line, and is kept, unparsed.
func TestSecretFiles(t *testing.T) {
	m := example(t)
	m.WriteString("secrets/zz.sops.yaml", "not yaml at all: [\n")
	m.Write("secrets/hf-token.sops.yaml", sopsExample(t))
	m.WriteString("secrets/bad.sops.yaml", strings.Replace(string(sopsExample(t)), "sops:\n", "sops:\n    unencrypted_suffix: _unencrypted\n", 1))
	m.WriteString("secrets/big.sops.yaml", strings.Repeat("x", load.MaxSecretFile+1))
	p, findings := load.Load(m)
	expect(t, findings, "secrets/big.sops.yaml:0 blocking 11", "secrets/bad.sops.yaml:4 blocking 1", "secrets/zz.sops.yaml:1 blocking 1")
	for _, f := range findings {
		if f.Line > 0 && f.Column != 1 {
			t.Errorf("a finding at a line names column %d: %s", f.Column, f)
		}
		if !strings.Contains(f.Message, "bunkhouse secret set") {
			t.Errorf("a finding does not say how to fix it: %s", f)
		}
	}
	if len(p.SecretFiles) != 3 || p.SecretFiles[0].Name != "bad" || p.SecretFiles[1].Name != "hf-token" || p.SecretFiles[2].Name != "zz" ||
		p.SecretFiles[2].File != "secrets/zz.sops.yaml" || p.SecretFiles[1].Parsed == nil || p.SecretFiles[0].Parsed != nil || p.SecretFiles[2].Parsed != nil {
		t.Errorf("the secret files read as %+v", p.SecretFiles)
	}
}

// TestDotfileTrees: the three trees are read as paths, modes and bytes,
// sorted by path in byte order, each file up to its limit.
func TestDotfileTrees(t *testing.T) {
	m := example(t)
	m.WriteString("dotfiles/a/b", "1")
	m.WriteString("dotfiles/a.b", "2")
	m.WriteExec("dotfiles/bin/tool", []byte("#!/bin/sh\n"))
	m.WriteString("dotfiles/.empty", "")
	m.WriteString("people/dotfiles/sarah/.vimrc", "set nu\n")
	m.WriteString("people/dotfiles/sarah/big", strings.Repeat("x", load.MaxOwnDotfile+1))
	m.Mkdir("people/dotfiles/priya")
	m.WriteString("people/admin-dotfiles/tim/.bashrc", "PS1='# '\n")
	m.WriteString("people/admin-dotfiles/tim/.inputrc", strings.Repeat("x", load.MaxAdminDotfile))
	p, findings := load.Load(m)
	expect(t, findings, "people/dotfiles/sarah/big:0 blocking 15")

	var team []string
	for _, f := range p.Dotfiles {
		team = append(team, f.Path+" "+modeString(f.Mode)+" "+string(f.Data))
	}
	if want := []string{".empty 644 ", "a.b 644 2", "a/b 644 1", "bin/tool 755 #!/bin/sh\n"}; strings.Join(team, "|") != strings.Join(want, "|") {
		t.Errorf("dotfiles/ read as %q, want %q", team, want)
	}
	if p.Dotfiles[2].File != "dotfiles/a/b" {
		t.Errorf("the place of a/b is %q", p.Dotfiles[2].File)
	}
	sarah := p.OwnDotfiles["sarah"]
	priya, priyaHas := p.OwnDotfiles["priya"]
	if len(p.OwnDotfiles) != 2 || !priyaHas || len(priya) != 0 || len(sarah) != 1 || sarah[0].Path != ".vimrc" || sarah[0].Mode != load.ModeFile {
		t.Errorf("people/dotfiles/ read as %+v", p.OwnDotfiles)
	}
	tim := p.AdminDotfiles["tim"]
	if len(p.AdminDotfiles) != 1 || len(tim) != 2 || tim[0].Path != ".bashrc" || len(tim[1].Data) != load.MaxAdminDotfile {
		t.Errorf("people/admin-dotfiles/ read as %+v", p.AdminDotfiles)
	}
}

// TestDotfileLimits: a file over its limit is a finding of check 15 and is
// left out.
func TestDotfileLimits(t *testing.T) {
	m := example(t)
	m.WriteString("dotfiles/huge", strings.Repeat("x", load.MaxTeamDotfiles+1))
	m.WriteString("people/admin-dotfiles/tim/.bashrc", strings.Repeat("x", load.MaxAdminDotfile+1))
	p, findings := load.Load(m)
	expect(t, findings, "dotfiles/huge:0 blocking 15", "people/admin-dotfiles/tim/.bashrc:0 blocking 15")
	if len(p.Dotfiles) != 0 || len(p.AdminDotfiles["tim"]) != 0 {
		t.Errorf("a file over its limit was read: %+v %+v", p.Dotfiles, p.AdminDotfiles)
	}
}

func modeString(m int64) string {
	switch m {
	case load.ModeFile:
		return "644"
	case load.ModeExecutable:
		return "755"
	}
	return "?"
}
