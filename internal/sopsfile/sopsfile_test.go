package sopsfile

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/cryptotest"
	"time"

	"filippo.io/age/armor"

	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/sopsfile/agex25519"
)

var update = flag.Bool("update", false, "rewrite testdata/hf-token.sops.yaml")

// Two public test identities from the C2SP age test kit. They protect nothing.
const (
	testIdentity1 = "AGE-SECRET-KEY-1EGTZVFFV20835NWYV6270LXYVK2VKNX2MMDKWYKLMGR48UAWX40Q2P2LM0"
	testIdentity2 = "AGE-SECRET-KEY-143WN7DCXU4G8R5AXQSSYD9AEPYDNT3HXSLWSPK36CDU6E8M59SSSAGZ3KG"
)

// The scopes of C2's two worked examples.
var (
	hfTokenScope   = mustHash("sha256:132b314b71564cd1cdd2178aa4ee89c59c3d33ca0eec22f17daf1b4a90607dd6")
	deployKeyScope = mustHash("sha256:83c52772a69f6c7d088075c83bbccdb0ae0568b3f64f74a1dd27eddece32cd0b")
	when           = time.Date(2026, 12, 17, 9, 30, 0, 0, time.UTC)
)

func mustHash(s string) signing.Hash {
	h, err := signing.ParseHash(s)
	if err != nil {
		panic(err)
	}
	return h
}

func identity(t *testing.T, s string) *agex25519.Identity {
	t.Helper()
	id, err := agex25519.ParseIdentity(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func seal(t *testing.T, d Document, recipients ...string) []byte {
	t.Helper()
	b, err := Seal(d, recipients, when)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return b
}

func open(t *testing.T, b []byte, id Unwrapper) (*Document, error) {
	t.Helper()
	f, err := Parse(b)
	if err != nil {
		t.Fatalf("Parse: %v\n%s", err, b)
	}
	return Open(f, id)
}

func TestSealOpen(t *testing.T) {
	a, b, c := identity(t, testIdentity1), identity(t, testIdentity2), mustGenerate(t)
	doc := Document{Scope: hfTokenScope, Value: []byte("hf_AbCd\x00\xff and more\n")}
	file := seal(t, doc, b.Recipient(), a.Recipient())

	f, err := Parse(file)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Recipients(); len(got) != 2 || got[0] > got[1] {
		t.Errorf("Recipients() = %v, want both, sorted", got)
	}
	if f.Age[0].Recipient > f.Age[1].Recipient {
		t.Error("Seal did not write the recipients sorted")
	}
	if f.Version != WriterVersion || !f.LastModified.Equal(when) {
		t.Errorf("version %s, lastmodified %s", f.Version, f.LastModified)
	}
	for _, id := range []*agex25519.Identity{a, b} {
		got, err := Open(f, id)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if got.Scope != doc.Scope || !bytes.Equal(got.Value, doc.Value) {
			t.Errorf("Open = %s %q, want %s %q", got.Scope, got.Value, doc.Scope, doc.Value)
		}
		if err := got.CheckScope(hfTokenScope); err != nil {
			t.Errorf("CheckScope: %v", err)
		}
	}
	if _, err := Open(f, c); !errors.Is(err, ErrNotMine) {
		t.Errorf("Open by a stranger: %v, want ErrNotMine", err)
	}

	// Every write starts from nothing: a fresh data key, so fresh values,
	// and fresh wrappings.
	again, _ := Parse(seal(t, doc, a.Recipient(), b.Recipient()))
	if again.Scope == f.Scope || again.Value == f.Value || again.MAC == f.MAC ||
		again.Age[0].Enc == f.Age[0].Enc || again.Age[1].Enc == f.Age[1].Enc {
		t.Error("two writes of one document share an encrypted string or a wrapping")
	}
}

// C2's substitution example: hf-token and backup-key go to the same hosts.
// backup-key's file put in under hf-token's name decrypts and verifies, and
// fails the scope check. The values of two files cannot be mixed: each file
// has its own data key.
func TestSubstitution(t *testing.T) {
	id := identity(t, testIdentity1)
	hf := seal(t, Document{Scope: hfTokenScope, Value: []byte("safe to share")}, id.Recipient())
	backup := seal(t, Document{Scope: deployKeyScope, Value: []byte("live credential")}, id.Recipient())

	d, err := open(t, backup, id)
	if err != nil {
		t.Fatalf("the substituted file does not open: %v", err)
	}
	if err := d.CheckScope(hfTokenScope); !errors.Is(err, ErrScope) {
		t.Errorf("CheckScope of the substituted file: %v, want ErrScope", err)
	}

	mixed := replaceLine(t, hf, "value: ", lineOf(t, backup, "value: "))
	if _, err := open(t, mixed, id); !errors.Is(err, ErrMAC) {
		t.Errorf("a value from another file: %v, want ErrMAC", err)
	}
	mixed = replaceLine(t, hf, "    mac: ", lineOf(t, backup, "    mac: "))
	if _, err := open(t, mixed, id); !errors.Is(err, ErrMAC) {
		t.Errorf("an authentication code from another file: %v, want ErrMAC", err)
	}
}

func TestTampering(t *testing.T) {
	id := identity(t, testIdentity1)
	file := seal(t, Document{Scope: hfTokenScope, Value: []byte("hf_AbCdEfGh")}, id.Recipient())

	for _, prefix := range []string{"scope: ", "value: ", "    mac: "} {
		for _, part := range []string{"data:", "iv:", "tag:"} {
			t.Run(strings.TrimSpace(prefix)+part, func(t *testing.T) {
				line := lineOf(t, file, prefix)
				at := strings.Index(line, part) + len(part) + 2
				flipped := line[:at] + flipBase64(line[at]) + line[at+1:]
				_, err := open(t, replaceLine(t, file, prefix, flipped), id)
				if !errors.Is(err, ErrMAC) {
					t.Errorf("a changed %s in %s: %v, want ErrMAC", part, prefix, err)
				}
			})
		}
	}

	// lastmodified is the additional data of the authentication code.
	changed := replaceLine(t, file, "    lastmodified: ", `    lastmodified: "2026-12-17T09:30:01Z"`)
	if _, err := open(t, changed, id); !errors.Is(err, ErrMAC) {
		t.Errorf("a changed lastmodified: %v, want ErrMAC", err)
	}

	// The authentication code covers the values in the file's order.
	scope, value := lineOf(t, file, "scope: "), lineOf(t, file, "value: ")
	swapped := replaceLine(t, replaceLine(t, file, "scope: ", "XX"), "value: ", scope)
	swapped = replaceLine(t, swapped, "XX", value)
	if _, err := open(t, swapped, id); !errors.Is(err, ErrMAC) {
		t.Errorf("scope and value swapped: %v, want ErrMAC", err)
	}

	// A wrapping that is for this identity and does not open is an error,
	// not "not mine": its header MAC is changed here.
	f, _ := Parse(file)
	enc := f.Age[0].Enc
	bin := mustUnarmor(t, enc)
	i := bytes.Index(bin, []byte("\n--- ")) + 6
	bin[i] = flipBase64(bin[i])[0]
	f.Age[0].Enc = armored(bin)
	if _, err := Open(f, id); err == nil || errors.Is(err, ErrNotMine) || !strings.Contains(err.Error(), "line 5") {
		t.Errorf("a broken wrapping for this key: %v, want an error naming line 5", err)
	}
}

// What SOPS allows and the profile leaves open: members in any order. The
// metadata is outside the authentication code, so its order does not matter;
// the values are inside it, in the file's order.
func TestMemberOrder(t *testing.T) {
	id := identity(t, testIdentity1)
	file := seal(t, Document{Scope: hfTokenScope, Value: []byte("v")}, id.Recipient())
	lines := strings.SplitAfter(string(file), "\n")
	lm, version := find(t, lines, "    lastmodified:", 1), find(t, lines, "    version:", 1)

	// SOPS writes enc before recipient, and its members sorted.
	sopsOrder := strings.Join(lines[:4], "") + "        - enc: |\n" + strings.Join(lines[6:lm], "") +
		"          recipient: " + strings.TrimPrefix(lines[4], "        - recipient: ") +
		strings.Join(lines[lm:], "")
	if d, err := open(t, []byte(sopsOrder), id); err != nil || string(d.Value) != "v" {
		t.Errorf("SOPS's order of members: %v\n%s", err, sopsOrder)
	}

	// sops first, version first inside it.
	reordered := lines[2] + lines[version] + strings.Join(lines[3:version], "") + lines[0] + lines[1]
	if _, err := open(t, []byte(reordered), id); err != nil {
		t.Errorf("sops first: %v\n%s", err, reordered)
	}

	// value before scope, with the authentication code in that order.
	f, _ := Parse(file)
	key, _ := id.Unwrap(f.Age[0].Enc)
	gcm, _ := newGCM(key)
	f.valueFirst = true
	f.MAC = sealEnc(gcm, computeMAC([]byte(hfTokenScope.String()), []byte("v"), true), f.LastModified.Format(timeLayout))
	out := render(f)
	valueFirst := lineOf(t, out, "value: ") + "\n" + lineOf(t, out, "scope: ") + "\n" + strings.Join(strings.SplitAfter(string(out), "\n")[2:], "")
	g, err := Parse([]byte(valueFirst))
	if err != nil || !g.valueFirst {
		t.Fatalf("Parse with value first: %v, valueFirst %v", err, g != nil && g.valueFirst)
	}
	if d, err := Open(g, id); err != nil || string(d.Value) != "v" {
		t.Errorf("Open with value first: %v", err)
	}
}

// Seal is byte-stable for a fixed source of randomness and a fixed time, and
// writes the layout of C1's example. testdata/hf-token.sops.yaml is that
// output; it also stays readable whatever the writer does later.
func TestGolden(t *testing.T) {
	golden := filepath.Join("testdata", "hf-token.sops.yaml")
	id1, id2 := identity(t, testIdentity1), identity(t, testIdentity2)
	doc := Document{Scope: hfTokenScope, Value: []byte("hf_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")}

	cryptotest.SetGlobalRandom(t, 1)
	out := seal(t, doc, id1.Recipient(), id2.Recipient())
	cryptotest.SetGlobalRandom(t, 1)
	if again := seal(t, doc, id1.Recipient(), id2.Recipient()); !bytes.Equal(out, again) {
		t.Fatal("two writes with the same randomness and time differ")
	}
	if *update {
		if err := os.WriteFile(golden, out, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []*agex25519.Identity{id1, id2} {
		d, err := open(t, want, id)
		if err != nil || d.CheckScope(hfTokenScope) != nil || !bytes.Equal(d.Value, doc.Value) {
			t.Errorf("the golden file does not open to the document: %v", err)
		}
	}
	if !bytes.Equal(out, want) {
		t.Errorf("Seal's output differs from %s. If the Go release or filippo.io/age changed how they use randomness, rerun with -update and review the diff.\n%s", golden, out)
	}
}

func TestMaxValue(t *testing.T) {
	var recipients []string
	for range 8 {
		recipients = append(recipients, mustGenerate(t).Recipient())
	}
	for _, n := range []int{1, 2, 8} {
		most := MaxValue(n)
		if most < 780_000 {
			t.Errorf("MaxValue(%d) = %d, too small", n, most)
		}
		out, err := Seal(Document{Scope: hfTokenScope, Value: make([]byte, most)}, recipients[:n], when)
		if err != nil {
			t.Fatalf("Seal of MaxValue(%d) bytes: %v", n, err)
		}
		if len(out) > MaxFile || len(out) <= MaxFile-4 {
			t.Errorf("Seal of MaxValue(%d) bytes made %d bytes; want within 4 of %d", n, len(out), MaxFile)
		}
		_, err = Seal(Document{Scope: hfTokenScope, Value: make([]byte, most+1)}, recipients[:n], when)
		if err == nil || !strings.Contains(err.Error(), "the largest value that fits a 1 MiB file is") {
			t.Errorf("Seal of MaxValue(%d)+1 bytes: %v", n, err)
		}
	}
	if MaxValue(0) != 0 || MaxValue(1<<30) != 0 {
		t.Error("MaxValue of no recipients or of too many is not 0")
	}
}

func TestSealRefuses(t *testing.T) {
	r := identity(t, testIdentity1).Recipient()
	doc := Document{Scope: hfTokenScope, Value: []byte("v")}
	for _, tt := range []struct {
		name       string
		doc        Document
		recipients []string
		want       string
	}{
		{"an empty value", Document{Scope: hfTokenScope}, []string{r}, "at least one byte"},
		{"no recipients", doc, nil, "nobody could read"},
		{"a recipient twice", doc, []string{r, r}, "given twice"},
		{"a post-quantum recipient", doc, []string{"age1pq1" + strings.Repeat("q", 100)}, "not a classic age recipient"},
		{"a bad checksum", doc, []string{r[:len(r)-1] + map[bool]string{true: "p", false: "q"}[r[len(r)-1] == 'q']}, "checksum"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Seal(tt.doc, tt.recipients, when)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Seal: %v, want an error with %q", err, tt.want)
			}
		})
	}
}

// Each rule of the profile, broken once on a good file, with the line and the
// words the error has to name.
func TestParseRefuses(t *testing.T) {
	r1, r2 := identity(t, testIdentity1).Recipient(), identity(t, testIdentity2).Recipient()
	good := string(seal(t, Document{Scope: hfTokenScope, Value: []byte("hf_AbCd")}, r1, r2))
	lines := strings.SplitAfter(good, "\n")
	// 0 scope, 1 value, 2 sops, 3 age, 4 and rec2 the recipients, 5 and
	// rec2+1 their enc, then lastmodified, mac and version.
	rec2 := find(t, lines, "        - recipient:", 2)
	lm, mac, ver := find(t, lines, "    lastmodified:", 1), find(t, lines, "    mac:", 1), find(t, lines, "    version:", 1)
	at := func(i int, s string) string { // line i replaced by s
		l := append([]string(nil), lines...)
		l[i] = s
		return strings.Join(l, "")
	}
	insert := func(i int, s string) string { // s inserted before line i
		return strings.Join(lines[:i], "") + s + strings.Join(lines[i:], "")
	}
	enc := strings.TrimSuffix(strings.TrimPrefix(lines[1], "value: "), "\n")
	first := strings.TrimSuffix(strings.TrimPrefix(lines[4], "        - recipient: "), "\n")
	scopeEnc := strings.TrimSuffix(strings.TrimPrefix(lines[0], "scope: "), "\n")

	for _, tt := range []struct {
		name string
		file string
		line int
		want string
	}{
		{"unencrypted_suffix", insert(ver, "    unencrypted_suffix: _unencrypted\n"), ver + 1, "unencrypted_suffix, which is an option that leaves values in the clear"},
		{"encrypted_regex", insert(ver, "    encrypted_regex: ^data$\n"), ver + 1, "encrypted_regex, which is an option that leaves values in the clear"},
		{"mac_only_encrypted", insert(ver, "    mac_only_encrypted: true\n"), ver + 1, "mac_only_encrypted, which is an option that leaves values outside"},
		{"kms", insert(ver, "    kms: arn\n"), ver + 1, "kms, which is another key service"},
		{"pgp", insert(ver, "    pgp: FBC7B9E2A4F9289AC0C1D4843D16CEE4A27381B4\n"), ver + 1, "pgp, which is another key service"},
		{"key groups", insert(ver, "    key_groups: x\n"), ver + 1, "key_groups, which is key groups"},
		{"an unknown member of sops", insert(ver, "    note: hi\n"), ver + 1, "sops has a member note; it has exactly age, lastmodified, mac and version"},
		{"an unknown top-level key", insert(2, "comment: hi\n"), 3, "the file has a member comment; it has exactly scope, value and sops"},
		{"a member of a wrapping", insert(5, "          label: x\n"), 6, "a wrapping in sops.age has a member label"},
		{"no value", strings.Replace(good, lines[1], "", 1), 1, "the file has no value"},
		{"no mac", strings.Replace(good, lines[mac], "", 1), 3, "sops has no mac"},
		{"no recipient", strings.Replace(good, lines[4]+lines[5], "        - enc: |\n", 1), 5, "a wrapping in sops.age has no recipient"},
		{"scope twice", insert(1, lines[0]), 2, "scope appears twice (first on line 1)"},
		{"lastmodified twice", insert(mac, lines[lm]), mac + 1, "lastmodified appears twice"},
		{"a value in the clear", at(1, "value: hf_AbCd\n"), 2, "value is in the clear"},
		{"a value null", at(1, "value: null\n"), 2, "value is empty or null"},
		{"a value empty", at(1, "value: \"\"\n"), 2, "value is empty or null"},
		{"a value a number", at(1, "value: 5\n"), 2, "value is in the clear"},
		{"a value a list", at(1, "value:\n    - "+enc+"\n"), 2, "value is a list"},
		{"a value a mapping", at(1, "value:\n    inner: "+enc+"\n"), 2, "value is a mapping"},
		{"a value a block", at(1, "value: |\n    "+enc+"\n"), 2, "value is a block of text"},
		{"an empty encrypted value", at(1, "value: ENC[AES256_GCM,data:,iv:"+strings.Split(enc, "iv:")[1]+"\n"), 2, "value holds 0 bytes; it holds at least 1"},
		{"type int", at(1, "value: "+strings.Replace(enc, "type:str", "type:int", 1)+"\n"), 2, "value has type:int"},
		{"a short iv", at(1, "value: "+replaceIV(enc, "AAAAAAAAAAAAAAAA")+"\n"), 2, "value has an iv of 12 bytes, not 32"},
		{"a non-canonical base64 tag", at(1, "value: "+strings.Replace(enc, "==,type", "=,type", 1)+"\n"), 2, "value has a tag that is not canonical base64"},
		{"a scope of the wrong size", at(0, "scope: "+enc+"\n"), 1, "scope holds 7 bytes, not 71"},
		{"a mac of the wrong size", at(mac, "    mac: "+scopeEnc+"\n"), mac + 1, "mac holds 71 bytes, not 128"},
		{"a quoted value is fine but not a quoted block", at(1, "value: \""+enc+"\\n\"\n"), 2, "escape"},
		{"a comment line", insert(2, "# a note\n"), 3, "a comment"},
		{"a comment after a value", at(ver, "    version: 3.13.3 # by sops\n"), ver + 1, "a comment"},
		{"an anchor", at(1, "value: &v "+enc+"\n"), 2, "an anchor"},
		{"an alias", at(1, "value: *v\n"), 2, "an alias"},
		{"a tag", at(1, "value: !!str "+enc+"\n"), 2, "a tag"},
		{"a flow list", at(3, "    age: []\n"), 4, "a flow list"},
		{"a flow mapping", at(1, "value: {a: b}\n"), 2, "a flow mapping"},
		{"a single-quoted value", at(1, "value: '"+enc+"'\n"), 2, "a single-quoted string"},
		{"a document marker first", "---\n" + good, 1, "document marker"},
		{"a second document", good + "---\n" + good, len(lines), "document marker"},
		{"CRLF", strings.ReplaceAll(good, "\n", "\r\n"), 1, "a carriage return"},
		{"a tab", at(2, "sops:\t\n"), 3, "a tab"},
		{"no final newline", strings.TrimSuffix(good, "\n"), len(lines) - 1, "does not end with a newline"},
		{"a blank line", insert(2, "\n"), 3, "a blank line"},
		{"a trailing space", at(2, "sops: \n"), 3, "ends in a space"},
		{"non-ASCII", at(1, "value: é\n"), 2, "the byte 0xc3"},
		{"an indented key", at(1, " value: "+enc+"\n"), 2, "unexpected indentation"},
		{"sops not a mapping", at(2, "sops: x\n"), 4, "unexpected indentation"},
		{"age not a list", at(3, "    age: x\n"), 5, "unexpected indentation"},
		{"age with nothing", strings.Join(lines[:4], "") + strings.Join(lines[lm:], ""), 4, "age has no value"},
		{"an uppercase recipient", at(4, "        - recipient: "+strings.ToUpper(r1)+"\n"), 5, "not a classic age recipient"},
		{"a bad checksum", at(4, "        - recipient: "+r1[:len(r1)-1]+map[bool]string{true: "p", false: "q"}[r1[len(r1)-1] == 'q']+"\n"), 5, "checksum"},
		{"a post-quantum recipient", at(4, "        - recipient: age1pq1"+strings.Repeat("q", 100)+"\n"), 5, "not a classic age recipient"},
		{"a recipient twice", at(rec2, lines[4]), rec2 + 1, "the recipient " + first + " has two wrappings (first on line 5)"},
		{"enc quoted", strings.Join(lines[:5], "") + "          enc: \"x\"\n" + strings.Join(lines[rec2:], ""), 6, "enc is a quoted string"},
		{"enc strip chomping", at(5, "          enc: |-\n"), 6, "the profile has only |"},
		{"enc folded", at(5, "          enc: >\n"), 6, "a folded block scalar"},
		{"enc with a broken line", at(7, lines[7][:20]+"*"+lines[7][21:]), 6, "armor"},
		{"enc indented unevenly", at(7, " "+lines[7]), 6, "armor"},
		{"lastmodified with an offset", at(lm, "    lastmodified: \"2026-12-17T10:30:00+01:00\"\n"), lm + 1, "lastmodified is \"2026-12-17T10:30:00+01:00\"; it is a time in UTC to the second"},
		{"lastmodified with fractions", at(lm, "    lastmodified: \"2026-12-17T09:30:00.5Z\"\n"), lm + 1, "a time in UTC to the second"},
		{"lastmodified not a date", at(lm, "    lastmodified: \"2026-02-30T09:30:00Z\"\n"), lm + 1, "a time in UTC to the second"},
		{"version 2", at(ver, "    version: 2.0.9\n"), ver + 1, "version is \"2.0.9\"; it is a SOPS 3 version"},
		{"a big file", good + strings.Repeat("x", MaxFile), 0, "at most 1048576 (1 MiB)"},
		{"an empty file", "", 0, "empty"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.file))
			var pe *ProfileError
			if !errors.As(err, &pe) || !errors.Is(err, ErrProfile) {
				t.Fatalf("Parse: %v, want a *ProfileError", err)
			}
			if pe.Line != tt.line || !strings.Contains(pe.Msg, tt.want) {
				t.Errorf("Parse: %v\nwant line %d and %q", err, tt.line, tt.want)
			}
		})
	}
}

func replaceIV(enc, iv string) string {
	before, after, _ := strings.Cut(enc, ",iv:")
	_, rest, _ := strings.Cut(after, ",tag:")
	return before + ",iv:" + iv + ",tag:" + rest
}

// The parser on the shapes of YAML the profile allows but Seal does not
// write: other indentation, quoted values, a list at its key's column.
func TestParseOtherLayouts(t *testing.T) {
	id := identity(t, testIdentity1)
	good := string(seal(t, Document{Scope: hfTokenScope, Value: []byte("v")}, id.Recipient()))
	lines := strings.SplitAfter(good, "\n")
	reindent := func(l string, from, to int) string {
		if indentOf(l) >= from {
			return strings.Repeat(" ", to) + l[from:]
		}
		return l
	}
	var two strings.Builder // indentation of 2, list at its key's column
	for _, l := range lines {
		switch n := indentOf(l); {
		case n >= 12:
			two.WriteString(reindent(l, 12, 6))
		case n >= 10:
			two.WriteString(reindent(l, 10, 4))
		case n >= 8:
			two.WriteString(reindent(l, 8, 2))
		case n >= 4:
			two.WriteString(reindent(l, 4, 2))
		default:
			two.WriteString(l)
		}
	}
	quoted := strings.Replace(good, "version: 3.13.3", `version: "3.13.3"`, 1)
	quoted = strings.Replace(quoted, `lastmodified: "2026-12-17T09:30:00Z"`, `lastmodified: 2026-12-17T09:30:00Z`, 1)
	quoted = strings.Replace(quoted, "value: ENC", `value: "ENC`, 1)
	quoted = strings.Replace(quoted, "type:str]\nsops", "type:str]\"\nsops", 1)
	dashAlone := strings.Replace(good, "        - recipient: ", "        -\n          recipient: ", 1)

	for name, file := range map[string]string{"indent 2": two.String(), "quoted": quoted, "a dash alone": dashAlone} {
		if d, err := open(t, []byte(file), id); err != nil || string(d.Value) != "v" {
			t.Errorf("%s: %v\n%s", name, err, file)
		}
	}
}

func FuzzParse(f *testing.F) {
	golden, err := os.ReadFile(filepath.Join("testdata", "hf-token.sops.yaml"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(golden)
	f.Add([]byte("scope: x\nvalue: y\nsops:\n    age:\n        - recipient: z\n          enc: |\n            w\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		file, err := Parse(b)
		if err != nil {
			var pe *ProfileError
			if !errors.As(err, &pe) {
				t.Fatalf("Parse returned %T, not a *ProfileError: %v", err, err)
			}
			return
		}
		// What parses opens, or fails as one of Open's errors.
		_, err = Open(file, identity(t, testIdentity1))
		if err != nil && !errors.Is(err, ErrNotMine) && !errors.Is(err, ErrMAC) && !errors.Is(err, ErrScope) {
			t.Fatalf("Open: %v", err)
		}
	})
}

// find returns the index of the nth line that starts with prefix.
func find(t *testing.T, lines []string, prefix string, nth int) int {
	t.Helper()
	for i, l := range lines {
		if strings.HasPrefix(l, prefix) {
			if nth--; nth == 0 {
				return i
			}
		}
	}
	t.Fatalf("no line %d starts with %q", nth, prefix)
	return 0
}

func mustUnarmor(t *testing.T, enc string) []byte {
	t.Helper()
	b, err := io.ReadAll(armor.NewReader(strings.NewReader(enc)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func armored(b []byte) string {
	var out bytes.Buffer
	w := armor.NewWriter(&out)
	w.Write(b)
	w.Close()
	return out.String()
}

func mustGenerate(t *testing.T) *agex25519.Identity {
	t.Helper()
	id, err := agex25519.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// lineOf returns the line of b that starts with prefix.
func lineOf(t *testing.T, b []byte, prefix string) string {
	t.Helper()
	for l := range strings.Lines(string(b)) {
		if strings.HasPrefix(l, prefix) {
			return strings.TrimSuffix(l, "\n")
		}
	}
	t.Fatalf("no line starts with %q", prefix)
	return ""
}

// replaceLine replaces the line of b that starts with prefix.
func replaceLine(t *testing.T, b []byte, prefix, with string) []byte {
	t.Helper()
	return []byte(strings.Replace(string(b), lineOf(t, b, prefix)+"\n", with+"\n", 1))
}

// flipBase64 returns another base64 character in place of c.
func flipBase64(c byte) string {
	if c == 'A' {
		return "B"
	}
	return "A"
}
