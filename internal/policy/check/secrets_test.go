package check_test

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

// sopsFile is a secret file in the SOPS profile, from the tests of
// internal/sopsfile. Nothing here decrypts it.
func sopsFile(t testing.TB) []byte {
	t.Helper()
	b, err := os.ReadFile("../../sopsfile/testdata/hf-token.sops.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// access writes secrets/access.yaml with one entry per secret, each given
// as its lines below the name, in the fixed form.
func access(m *memsource.Mem, secrets ...string) {
	var b strings.Builder
	b.WriteString("schema: 1\nsecrets:\n")
	for _, s := range secrets {
		b.WriteString(s)
	}
	m.WriteString("secrets/access.yaml", b.String())
}

// write returns a change that writes a file.
func write(path, data string) func(t *testing.T, m *memsource.Mem) {
	return func(t *testing.T, m *memsource.Mem) { m.WriteString(path, data) }
}

// hfToken is an entry for hf-token on tag:dev, read by engineering. Its
// lines are 3 to 7 when it is the first entry.
const hfToken = "  hf-token:\n    generation: 1\n    machines:\n      - \"tag:dev\"\n    reader_group: \"group:engineering\"\n"

// The checks of one state on secrets: names (2), references (5), a file
// with no entry (11), and follow-ups 3 and 7. Each message names the fix.
func TestSecrets(t *testing.T) {
	const f = "secrets/access.yaml"
	withFile := func(name string) func(t *testing.T, m *memsource.Mem) {
		return func(t *testing.T, m *memsource.Mem) { m.Write("secrets/"+name+".sops.yaml", sopsFile(t)) }
	}
	both := func(changes ...func(t *testing.T, m *memsource.Mem)) func(t *testing.T, m *memsource.Mem) {
		return func(t *testing.T, m *memsource.Mem) {
			for _, c := range changes {
				c(t, m)
			}
		}
	}
	entry := func(e string) func(t *testing.T, m *memsource.Mem) {
		return func(t *testing.T, m *memsource.Mem) { access(m, e) }
	}
	runRules(t, []rule{
		{"a secret and its file", both(entry(hfToken), withFile("hf-token")), nil},
		{"no file yet", entry(hfToken), []string{f + ":3 follow-up 3"}},
		{"a secret whose name breaks its rule", both(entry(strings.Replace(hfToken, "hf-token", "hf_token", 1)), withFile("hf_token")),
			[]string{f + ":3 blocking 2", "secrets/hf_token.sops.yaml:0 blocking 2"}},
		{"a tag that does not exist", both(entry(strings.Replace(hfToken, "tag:dev", "tag:dve", 1)), withFile("hf-token")),
			[]string{f + ":6 blocking 5"}},
		{"a group that does not exist", both(entry(strings.Replace(hfToken, "group:engineering", "group:enginering", 1)), withFile("hf-token")),
			[]string{f + ":7 blocking 5"}},
		{"a file with no entry", both(entry(hfToken), withFile("hf-token"), withFile("other")),
			[]string{"secrets/other.sops.yaml:0 blocking 11"}},
		{"a file and no secrets/access.yaml", withFile("hf-token"), []string{"secrets/hf-token.sops.yaml:0 blocking 11"}},
		{"a file of a removed secret", both(entry(hfToken+"    status: \"removed\"\n"), withFile("hf-token")),
			[]string{"secrets/hf-token.sops.yaml:0 blocking 11"}},
		{"a removed secret has no file", entry(hfToken + "    status: \"removed\"\n"), nil},
		{"tags of both kinds", both(func(t *testing.T, m *memsource.Mem) {
			addTag(m, "gpu", "protected", "")
			access(m, strings.Replace(hfToken, "      - \"tag:dev\"\n", "      - \"tag:dev\"\n      - \"tag:gpu\"\n", 1))
		}, withFile("hf-token")), []string{f + ":3 follow-up 7"}},
		{"a file that breaks the SOPS profile", both(entry(hfToken), func(t *testing.T, m *memsource.Mem) {
			m.WriteString("secrets/hf-token.sops.yaml", strings.Replace(string(sopsFile(t)), "version: 3.", "version: 4.", 1))
		}), []string{"secrets/hf-token.sops.yaml:25 blocking 1"}},
	})

	m := example(t)
	access(m, strings.Replace(hfToken, "group:engineering", "group:enginering", 1))
	for _, f := range check.Tree(m, now) {
		switch f.Check {
		case 5:
			if !strings.Contains(f.Message, `did you mean "engineering"?`) {
				t.Errorf("no suggestion: %s", f)
			}
		case 3:
			if !strings.Contains(f.Message, "`bunkhouse secret set hf-token`") {
				t.Errorf("no fix: %s", f)
			}
		}
	}
}

// Check 12 and the rows of check 15 on the three trees of dotfiles.
func TestDotfiles(t *testing.T) {
	kib := func(n int, fill byte) string { return strings.Repeat(string(fill), n<<10) }
	adminKeys := func(m *memsource.Mem, user string, n int) {
		m.WriteString("people/admin-keys/"+user+".pub", sshKey(n)+"\n")
	}
	runRules(t, []rule{
		{"the three trees, clean", func(t *testing.T, m *memsource.Mem) {
			m.WriteString("dotfiles/.bashrc", "x\n")
			m.WriteExec("dotfiles/.config/git/config", []byte("x\n"))
			m.WriteString("people/dotfiles/tim/.vimrc", "x\n")
			adminKeys(m, "tim", 1)
			m.WriteString("people/admin-dotfiles/tim/.bashrc", "x\n")
		}, nil},
		{"a segment with a space, reported once", func(t *testing.T, m *memsource.Mem) {
			m.WriteString("dotfiles/my config/a", "x\n")
			m.WriteString("dotfiles/my config/b", "x\n")
			m.WriteString("people/dotfiles/tim/a+b", "x\n")
		}, []string{"dotfiles/my config:0 blocking 12", "people/dotfiles/tim/a+b:0 blocking 12"}},
		{"own dotfiles for a username that is no account", write("people/dotfiles/sarah/.vimrc", "x\n"),
			[]string{"people/dotfiles/sarah/:0 blocking 12"}},
		{"65 own dotfiles for one account", func(t *testing.T, m *memsource.Mem) {
			for i := range 65 {
				m.WriteString(fmt.Sprintf("people/dotfiles/tim/f%d", i), "x")
			}
		}, []string{"people/dotfiles/tim/:0 blocking 15"}},
		{"an admin dotfile for someone with no admin account", write("people/admin-dotfiles/tim/.bashrc", "x\n"),
			[]string{"people/admin-dotfiles/tim/:0 blocking 12"}},
		{"a refused admin dotfile", func(t *testing.T, m *memsource.Mem) {
			adminKeys(m, "tim", 1)
			m.WriteString("people/admin-dotfiles/tim/.ssh/authorized_keys", sshKey(2)+"\n")
			m.WriteString("people/admin-dotfiles/tim/.ssh/authorized_keys2", sshKey(2)+"\n")
		}, []string{"people/admin-dotfiles/tim/.ssh/authorized_keys:0 blocking 12", "people/admin-dotfiles/tim/.ssh/authorized_keys2:0 blocking 12"}},
		{"33 admin dotfiles", func(t *testing.T, m *memsource.Mem) {
			adminKeys(m, "tim", 1)
			for i := range 33 {
				m.WriteString(fmt.Sprintf("people/admin-dotfiles/tim/f%d", i), "x")
			}
		}, []string{"people/admin-dotfiles/tim/:0 blocking 15"}},
		{"1,001 team dotfiles", func(t *testing.T, m *memsource.Mem) {
			for i := range 1001 {
				m.WriteString(fmt.Sprintf("dotfiles/f%d", i), "x")
			}
		}, []string{"dotfiles/:0 blocking 15"}},
		{"team dotfiles over 4 MiB", func(t *testing.T, m *memsource.Mem) {
			for i := range 4 {
				m.WriteString(fmt.Sprintf("dotfiles/f%d", i), kib(1024, 'x'))
			}
			m.WriteString("dotfiles/one-more", "x")
		}, []string{"dotfiles/:0 blocking 15"}},
		{"team and own dotfiles over 8 MiB together", func(t *testing.T, m *memsource.Mem) {
			addPerson(m, "sarah", 10001, 1879048192+65536)
			for i := range 4 {
				m.WriteString(fmt.Sprintf("dotfiles/f%d", i), kib(1024, 'x'))
			}
			for i := range 64 {
				m.WriteString(fmt.Sprintf("people/dotfiles/tim/f%d", i), kib(64, 'x'))
			}
			m.WriteString("people/dotfiles/sarah/one-more", "x")
		}, []string{"dotfiles/:0 blocking 15"}},
		{"a removed account's own dotfiles do not count", func(t *testing.T, m *memsource.Mem) {
			addPerson(m, "sarah", 10001, 1879048192+65536)
			edit(t, m, "people/people.yaml", "    name: \"sarah\"\n    status: \"active\"\n", "    name: \"sarah\"\n    status: \"removed\"\n    removed_at: \"2026-12-17T10:00:00Z\"\n")
			for i := range 4 {
				m.WriteString(fmt.Sprintf("dotfiles/f%d", i), kib(1024, 'x'))
			}
			for i := range 64 {
				m.WriteString(fmt.Sprintf("people/dotfiles/tim/f%d", i), kib(64, 'x'))
			}
			m.WriteString("people/dotfiles/sarah/one-more", "x")
		}, nil},
		{"admin dotfiles over 4 MiB of distinct content", func(t *testing.T, m *memsource.Mem) {
			addPerson(m, "sarah", 10001, 1879048192+65536)
			addPerson(m, "priya", 10002, 1879048192+2*65536)
			adminKeys(m, "tim", 1)
			adminKeys(m, "sarah", 2)
			adminKeys(m, "priya", 3)
			n := 0
			for _, user := range []string{"tim", "sarah"} {
				for i := range 32 {
					m.WriteString(fmt.Sprintf("people/admin-dotfiles/%s/f%d", user, i), fmt.Sprintf("%08d", n)+kib(64, 'x')[8:])
					n++
				}
			}
			// The same content again counts once.
			m.WriteString("people/admin-dotfiles/priya/f0", "00000000"+kib(64, 'x')[8:])
			m.WriteString("people/admin-dotfiles/priya/f1", "one more")
		}, []string{"people/admin-dotfiles/:0 blocking 15"}},
	})
}

// Checks 4 and 11 against the base: no secret entry goes, and no
// generation goes down.
func TestSecretsAgainstBase(t *testing.T) {
	base := example(t)
	access(base, hfToken)
	for _, c := range []struct {
		name string
		now  string // the entries now; "-" for no secrets/access.yaml
		want string
	}{
		{"unchanged", hfToken, ""},
		{"removed", hfToken + "    status: \"removed\"\n", ""},
		{"rotated", strings.Replace(hfToken, "generation: 1", "generation: 2", 1), ""},
		{"deleted", "", "secrets/access.yaml:0 blocking 4"},
		{"the file deleted", "-", "secrets/access.yaml:0 blocking 4"},
		{"generation down", strings.Replace(hfToken, "generation: 1", "generation: 0", 1), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := example(t)
			switch c.now {
			case "-":
			case "":
				m.WriteString("secrets/access.yaml", "schema: 1\nsecrets: {}\n")
			default:
				access(m, c.now)
			}
			got := againstBase(base, m)
			if c.want == "" {
				expect(t, got)
			} else {
				expect(t, got, c.want)
			}
		})
	}

	// A removed secret stays removed, at the generation it was removed at.
	removed := hfToken + "    status: \"removed\"\n"
	for _, c := range []struct {
		name string
		now  string
		want string
	}{
		{"still removed", removed, ""},
		{"removal taken off", hfToken, "secrets/access.yaml:3 blocking 4"},
		{"generation raised", strings.Replace(removed, "generation: 1", "generation: 2", 1), "secrets/access.yaml:4 blocking 11"},
	} {
		t.Run("removed at the base, "+c.name, func(t *testing.T) {
			base := example(t)
			access(base, removed)
			m := example(t)
			access(m, c.now)
			got := againstBase(base, m)
			if c.want == "" {
				expect(t, got)
			} else {
				expect(t, got, c.want)
			}
		})
	}

	// "a secret whose generation went down", one of C1's trees that must
	// fail.
	base = example(t)
	access(base, strings.Replace(hfToken, "generation: 1", "generation: 3", 1))
	m := example(t)
	access(m, strings.Replace(hfToken, "generation: 1", "generation: 2", 1))
	got := againstBase(base, m)
	expect(t, got, "secrets/access.yaml:4 blocking 11")
	if len(got) == 1 && !strings.Contains(got[0].Message, "`bunkhouse secret rotate hf-token`") {
		t.Errorf("no fix: %s", got[0])
	}
}

type softKey struct{ *sshsigtest.SoftKey }

func (k softKey) SignSSH(t testing.TB, namespace string, msg []byte) string {
	return k.Sign(t, msg, sshsigtest.Good(namespace))
}

// Follow-up 1: the recipient labels against the expected recipients of the
// signed snapshot, with what to add and remove by name, and the fix.
func TestRecipients(t *testing.T) {
	o := buildtest.New(t, softKey{sshsigtest.NewSoftKeyFromSeed(t, sshsig.KeyTypeEd25519, "", "check/tim")}, "check")
	o.AddSecretsExample()
	o.Sign()
	o.WriteSecret("hf-token", []byte("hf_AbCd"))
	o.WriteSecret("models-deploy-key", []byte("key"))
	if got := check.Recipients(o.Policy(), o.Snapshot()); len(got) != 0 {
		t.Fatalf("a fresh file: %v", got)
	}

	// sarah leaves ml-research, and gpu-4 is enrolled with tag:gpu and
	// signed; inf-1 gets another age recipient.
	o.Edit("groups.yaml", "members: [user:priya, user:sarah]", "members: [user:priya]")
	gpu4, inf := buildtest.Identity(t, "gpu-4"), buildtest.Identity(t, "inf-1 again")
	enrolled, _ := o.Tree.Read("machines/enrolled.yaml")
	text := string(enrolled) + fmt.Sprintf("  gpu-4:\n    host_key: %q\n    age_recipient: %s\n    tags: [tag:gpu]\n    enrolled_at: 2026-12-17T09:30:00Z\n", gpu4.HostKey(), gpu4.AgeRecipient())
	text = strings.Replace(text, buildtest.Identity(t, "inf-1").AgeRecipient(), inf.AgeRecipient(), 1)
	o.Tree.WriteString("machines/enrolled.yaml", text)
	retired, _ := o.Tree.Read("retired-ids")
	o.Tree.WriteString("retired-ids", string(retired)+fmt.Sprintf("host_key %s gpu-4 2026-12-17\nage_recipient %s gpu-4 2026-12-17\nage_recipient %s inf-1 2026-12-17\n",
		gpu4.HostKey(), gpu4.AgeRecipient(), inf.AgeRecipient()))
	o.Sign()

	got := check.Recipients(o.Policy(), o.Snapshot())
	expect(t, got, "secrets/hf-token.sops.yaml:0 follow-up 1", "secrets/models-deploy-key.sops.yaml:0 follow-up 1")
	if len(got) != 2 {
		return
	}
	for _, want := range []string{"add the host gpu-4", "remove sarah's laptop key age1", "`bunkhouse secret sync hf-token`"} {
		if !strings.Contains(got[0].Message, want) {
			t.Errorf("hf-token: %q does not say %q", got[0].Message, want)
		}
	}
	// No host that holds models-deploy-key is still a recipient, so no
	// recipient sync can read it.
	for _, want := range []string{"add the host inf-1", "remove the host inf-1, no longer enrolled with it", "`bunkhouse secret set models-deploy-key`"} {
		if !strings.Contains(got[1].Message, want) {
			t.Errorf("models-deploy-key: %q does not say %q", got[1].Message, want)
		}
	}
	changes := check.RecipientChanges(o.Policy(), o.Snapshot())
	if len(changes) != 2 || changes[0].NoneCanSync || !changes[1].NoneCanSync {
		t.Errorf("changes %+v", changes)
	}

	// A file that breaks the profile has its own finding instead.
	o.Tree.WriteString("secrets/hf-token.sops.yaml", "x\n")
	p, _ := load.Load(o.Tree)
	if got := check.Recipients(p, o.Snapshot()); len(got) != 1 {
		t.Errorf("findings %v", got)
	}
}
