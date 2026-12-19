package outer

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"bunkhouse.io/internal/signing"
)

// FuzzParse: Parse refuses with a Reject or returns a payload whose build
// parses back to it. When the input is canonical, the build is the input.
// C2, Value rules: "A host rejects a payload that breaks any of these."
func FuzzParse(f *testing.F) {
	in := fixture(f)
	f.Add(in)
	p, err := Parse(in)
	if err != nil {
		f.Fatal(err)
	}
	canonical, err := Build(p)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(canonical)
	f.Add([]byte(`{}`))
	for _, seed := range [][]byte{{0}, {1, 2, 3, 200, 7}, bytes.Repeat([]byte{0x5a}, 64)} {
		if b, err := Build(generate(f, seed)); err == nil {
			f.Add(b)
		}
	}

	canonicalRules := rules
	canonicalRules.Canonical = true
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data)
		if err != nil {
			mustReject(t, err)
			return
		}
		b, err := Build(p)
		if err != nil {
			t.Fatalf("build of a parsed payload: %v", err)
		}
		q, err := Parse(b)
		if err != nil {
			t.Fatalf("parse of build: %v", err)
		}
		if !reflect.DeepEqual(p, q) {
			t.Fatal("parse of build differs from the parse")
		}
		if _, err := signing.Decode(data, canonicalRules); err == nil && !bytes.Equal(b, data) {
			t.Fatalf("build of a canonical payload differs:\n%s\n%s", data, b)
		}
	})
}

// FuzzRoundTrip: for a Payload made from the fuzzer's bytes, Build refuses
// with a Reject, or Parse of the build gives back the Payload and Build of
// that gives back the bytes.
func FuzzRoundTrip(f *testing.F) {
	for _, seed := range [][]byte{nil, {0}, {1, 2, 3, 200, 7}, bytes.Repeat([]byte{0x5a}, 64), bytes.Repeat([]byte{0xff, 0x01}, 100)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p := generate(t, data)
		b, err := Build(p)
		if err != nil {
			mustReject(t, err)
			return
		}
		q, err := Parse(b)
		if err != nil {
			t.Fatalf("parse of build: %v", err)
		}
		if !reflect.DeepEqual(p, q) {
			t.Fatalf("parse of build differs:\n%+v\n%+v", p, q)
		}
		b2, err := Build(q)
		if err != nil || !bytes.Equal(b, b2) {
			t.Fatalf("build of parse differs: %v", err)
		}
	})
}

// Valid payloads come out of generate often enough for the round trip to be
// tested, and the property holds on a fixed set of inputs.
func TestGenerate(t *testing.T) {
	valid := 0
	for i := range 500 {
		data := []byte(fmt.Sprintf("%d-%d-%d", i, i*i, i*7919))
		data = append(data, bytes.Repeat([]byte{byte(i)}, i%97)...)
		p := generate(t, data)
		b, err := Build(p)
		if err != nil {
			mustReject(t, err)
			continue
		}
		valid++
		q, err := Parse(b)
		if err != nil || !reflect.DeepEqual(p, q) {
			t.Fatalf("round trip of %q: %v", data, err)
		}
	}
	if valid < 100 {
		t.Errorf("only %d of 500 generated payloads are valid", valid)
	}
}

// source hands out the fuzzer's bytes, and zeros once they run out.
type source struct{ b []byte }

func (s *source) byte() byte {
	if len(s.b) == 0 {
		return 0
	}
	c := s.b[0]
	s.b = s.b[1:]
	return c
}

// n returns a number from 0 to max.
func (s *source) n(max int) int { return int(s.byte()) % (max + 1) }

// rare is true about once in 32, for a choice that breaks a rule.
func (s *source) rare() bool { return s.byte()%32 == 31 }

// subset picks entries of a sorted list, keeping their order. It returns nil
// for none.
func (s *source) subset(list []string) []string {
	var out []string
	for _, x := range list {
		if s.byte()&1 == 1 {
			out = append(out, x)
		}
	}
	return out
}

func (s *source) bytes(max int) []byte {
	n := s.n(max)
	if n == 0 {
		return nil
	}
	out := make([]byte, n)
	for i := range out {
		out[i] = s.byte()
	}
	return out
}

// text makes a string from the given pieces.
func (s *source) text(pieces []string, max int) string {
	n := 1 + s.n(max-1)
	var out string
	for range n {
		out += pieces[s.n(len(pieces)-1)]
	}
	return out
}

// pick takes some entries of a sorted pool, keeping the order, so that the
// result is sorted. Rarely it also swaps two, to break the order.
func (s *source) pick(pool []string) []string {
	out := s.subset(pool)
	if len(out) > 1 && s.rare() {
		out[0], out[1] = out[1], out[0]
	}
	return out
}

var (
	userPool       = []string{"a", "amy", "b-c", "bunkhouse-x", "priya", "sam", "tim", "tim-admin", "zed_9"}
	groupPool      = []string{"data", "eng", "ml-research", "oncall", "sam", "x-admin"}
	localGroupPool = []string{"_ssh", "docker", "eng", "incus-admin", "render", "systemd-journal"}
	tagPool        = []string{"dev", "gpu", "inference", "x"}
	secretPool     = []string{"aws", "hf-token", "models-deploy-key"}
	pathPool       = []string{".bashrc", ".config/git/config", ".profile", "bin/x", "../x"}
	gecosPieces    = []string{"A", "b", " ", "\u00e9", "\u65e5", "-", "'", ":", "\n"}
	shellPool      = []string{"/bin/bash", "/usr/bin/zsh", "/bin/fish", "bash"}
	repoPool       = []string{"https://git.example.com/a/dotfiles", "https://example.org/x", "http://example.org/x"}
	methodPool     = []string{MethodChezmoi, MethodYadm, MethodStow, MethodInstallSh, "rsync"}
	addonPool      = []string{AddonMySQLRoles, AddonPostgresRoles}
)

// generate makes a Payload from data. Most of what it makes is valid; a rare
// choice breaks a rule, so that Build's refusals are exercised too. It uses
// nil for every empty list and byte string, as Parse does.
func generate(t testing.TB, data []byte) *Payload {
	s := &source{b: data}
	p := &Payload{
		OrgID:    "org-" + s.text([]string{"a", "7", "z", "0"}, 1) + "abcdefghi",
		Epoch:    1 + int64(s.byte()),
		Serial:   1 + int64(s.byte())<<8 + int64(s.byte()),
		IssuedAt: 1797500000 + int64(s.byte()),
		SourceID: s.text([]string{"a", "B", "1", ".", "_", ":", "-"}, 20),
	}
	if len(p.OrgID) != 14 {
		p.OrgID = "org-7f3k2m9xq4"
	}
	if s.rare() {
		p.Serial = 0
	}
	p.AdminsHead = signing.HashOf(s.bytes(8))
	p.Privileged = envelope(t, s, signing.MaxSnapshot)
	for i := range s.n(3) {
		e := envelope(t, s, signing.MaxTicket)
		e.Payload = []byte(fmt.Sprintf(`{"approval_id":"apr-%026d"}`, i*3+s.n(2)))
		p.Approvals = append(p.Approvals, e)
	}
	if len(p.Approvals) > 1 && s.rare() {
		p.Approvals[0], p.Approvals[1] = p.Approvals[1], p.Approvals[0]
	}

	keys := []string{genEd25519(0), genEd25519(1), genEd25519SK(0), genECDSA(t, 0), genECDSASK(t, 0)}
	slices.Sort(keys)
	users := s.pick(userPool)
	for i, name := range users {
		a := Account{
			Username: name,
			UID:      10000 + int64(i)*37 + int64(s.n(30)),
			Gecos:    s.text(gecosPieces[:7], 10),
			Shell:    shellPool[s.n(1)],
			Status:   Active,
			Keys:     s.subset(keys),
		}
		if s.rare() {
			a.Gecos = s.text(gecosPieces, 10)
		}
		if s.rare() {
			a.Shell = shellPool[s.n(3)]
		}
		if s.rare() {
			a.UID = 25000 + int64(s.byte())
		}
		if s.byte()&1 == 1 {
			a.SubIDStart = subIDBase + subIDBlock*int64(i*3+s.n(2))
		}
		if s.byte()&3 == 0 {
			a.Status = Removed
			a.Keys = nil
		}
		if s.byte()&3 == 0 {
			a.Dotfiles = &Repo{URL: repoPool[s.n(1)], Method: methodPool[s.n(3)]}
			if s.rare() {
				a.Dotfiles = &Repo{URL: repoPool[s.n(2)], Method: methodPool[s.n(4)]}
			}
		}
		p.Accounts = append(p.Accounts, a)
	}

	for i, name := range s.pick(groupPool) {
		p.Groups = append(p.Groups, Group{Name: name, GID: 40100 + int64(i)*10 + int64(s.n(9)), Members: s.pick(users)})
	}
	for _, name := range s.pick(tagPool) {
		tag := Tag{Name: name, Login: s.pick(users)}
		for _, lg := range s.pick(localGroupPool) {
			tag.LocalGroups = append(tag.LocalGroups, LocalGroup{Group: lg, Members: s.pick(users)})
		}
		if s.byte()&1 == 1 {
			tag.Delegated = &Delegated{Sudo: s.pick(users), Addons: s.pick(addonPool)}
		}
		p.Tags = append(p.Tags, tag)
	}

	for _, name := range s.pick(secretPool) {
		p.Secrets = append(p.Secrets, Secret{Name: name, SOPS: s.bytes(40)})
	}
	for _, path := range s.pick(pathPool) {
		mode := int64(ModeFile)
		if s.byte()&1 == 1 {
			mode = ModeExecutable
		}
		p.Dotfiles = append(p.Dotfiles, Dotfile{Path: path, Mode: mode, Content: s.bytes(40)})
	}
	var admin []AdminDotfile
	for range s.n(3) {
		content := s.bytes(40)
		if content == nil {
			content = []byte{0}
		}
		f := AdminDotfile{Hash: signing.HashOf(content), Content: content}
		if s.rare() {
			f.Content = append(slices.Clone(content), 1)
		}
		admin = append(admin, f)
	}
	slices.SortFunc(admin, func(a, b AdminDotfile) int { return bytes.Compare(a.Hash[:], b.Hash[:]) })
	p.AdminDotfiles = admin
	return p
}

// envelope makes an admin-signed envelope with a payload of up to 20 bytes
// and up to two signature entries, in the form ParseEnvelope returns.
func envelope(t testing.TB, s *source, limit int) signing.Envelope {
	e := signing.Envelope{Payload: s.bytes(20)}
	for i := range s.n(2) {
		fingerprint := signing.HashOf([]byte{byte(i)})
		e.Signatures = append(e.Signatures, signing.AdminSignature{
			Admin:  []string{"amy", "tim"}[i],
			Key:    "SHA256:" + signing.EncodeBase64(fingerprint[:])[:43],
			SSHSig: append([]byte("SSHSIG"), s.bytes(10)...),
		})
	}
	v, err := e.Value(limit)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := signing.ParseEnvelope(v, limit)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
