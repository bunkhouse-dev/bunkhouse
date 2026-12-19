// Package sopsfile reads and writes a secret file, secrets/<name>.sops.yaml,
// under the closed SOPS profile of C1 ("The SOPS profile", "How bunkhouse
// secret writes") and the scope rule of C2 ("A secret names its signed
// scope").
//
// It is shared: bunkhouse writes and reads secret files with it, and the host
// agent decrypts them with it. C2: "The host uses its own small decryptor,
// written to the SOPS profile and tested against it, never the upstream sops
// library." It links the standard library, golang.org/x/crypto and
// filippo.io/age, and no YAML library: yaml.go parses the profile's subset.
//
// A file is used in three steps. Parse applies every rule of the profile that
// needs no key. Open decrypts the data key with an identity, decrypts the two
// values and checks the message authentication code. CheckScope compares the
// decrypted scope with the one computed from the signed snapshot in hand;
// every caller makes that check, because Open does not ("One check,
// everywhere").
package sopsfile

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/sopsfile/agex25519"
)

// MaxFile is the largest secret file, in bytes. C1: "at most 1 MiB".
const MaxFile = 1 << 20

// WriterVersion is the version Seal writes in sops.version: the SOPS release
// whose format it follows. C1 says only that version is "the SOPS format
// version the writer followed"; Parse accepts any 3.x.y (VersionPattern),
// because the format checks are what protect.
const WriterVersion = "3.13.3"

// VersionPattern is the sops.version that Parse accepts.
var VersionPattern = regexp.MustCompile(`^3\.[0-9]{1,4}\.[0-9]{1,4}$`)

// The errors of Parse, Open and CheckScope. Each is wrapped in an error that
// says what is wrong; test with errors.Is.
var (
	// ErrProfile: the file breaks a rule of the SOPS profile. The error is a
	// *ProfileError, which gives the line.
	ErrProfile = errors.New("not in the SOPS profile")

	// ErrNotMine: no wrapping in the file opens with the identity given.
	ErrNotMine = agex25519.ErrNotMine

	// ErrMAC: a value or the message authentication code does not verify,
	// so the file was changed after it was written.
	ErrMAC = errors.New("the file was changed after it was written: its values or authentication code do not verify")

	// ErrScope: the decrypted scope is not the one computed from the signed
	// snapshot, or not a scope at all.
	ErrScope = errors.New("the file was written for another scope")
)

// ProfileError is a rule of the SOPS profile that a file breaks, with the
// line it breaks it on (0 when the rule is about the whole file). Callers
// that show it put the file's name in front.
type ProfileError struct {
	Line int
	Msg  string
}

func (e *ProfileError) Error() string {
	if e.Line == 0 {
		return e.Msg
	}
	return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
}

func (e *ProfileError) Unwrap() error { return ErrProfile }

// File is a parsed secret file. Nothing in it is decrypted or verified yet.
type File struct {
	// Line says where each member was, for messages: "scope", "value",
	// "sops", "sops.age", "sops.lastmodified", "sops.mac" and
	// "sops.version".
	Line map[string]int

	// Scope, Value and MAC are the encrypted strings, ENC[AES256_GCM,...].
	Scope, Value, MAC string

	// Age holds the wrappings of the data key in the file's order.
	Age []Wrapping

	LastModified time.Time
	Version      string

	// valueFirst records that value came before scope in the file. The
	// authentication code covers the values in the file's order.
	valueFirst bool
}

// Wrapping is one entry of sops.age: a recipient's label and the armored age
// file that wraps the data key. C1: the label is not authenticated.
type Wrapping struct {
	Recipient string
	Enc       string
	Line      int
}

// Recipients returns the recipient labels, sorted.
func (f *File) Recipients() []string {
	r := make([]string, len(f.Age))
	for i, w := range f.Age {
		r[i] = w.Recipient
	}
	slices.Sort(r)
	return r
}

// timeLayout is C1's timestamp: RFC 3339 in UTC with a Z, to the second.
const timeLayout = "2006-01-02T15:04:05Z"

var timePattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)

// The members a secret file has, and why each member SOPS knows and the
// profile does not allow is refused.
var (
	topMembers  = []string{"scope", "value", "sops"}
	sopsMembers = []string{"age", "lastmodified", "mac", "version"}
	ageMembers  = []string{"recipient", "enc"}

	refusedSopsMembers = map[string]string{
		"kms":                       "another key service",
		"gcp_kms":                   "another key service",
		"azure_kv":                  "another key service",
		"hc_vault":                  "another key service",
		"pgp":                       "another key service",
		"key_groups":                "key groups",
		"shamir_threshold":          "key groups",
		"unencrypted_suffix":        "an option that leaves values in the clear",
		"encrypted_suffix":          "an option that leaves values in the clear",
		"unencrypted_regex":         "an option that leaves values in the clear",
		"encrypted_regex":           "an option that leaves values in the clear",
		"unencrypted_comment_regex": "an option for comments",
		"encrypted_comment_regex":   "an option for comments",
		"mac_only_encrypted":        "an option that leaves values outside the authentication code",
	}
)

// Parse reads a secret file and applies every rule of the SOPS profile that
// needs no key: one YAML document of at most MaxFile bytes in the profile's
// subset of YAML; exactly scope, value and sops at the top; scope, value and
// sops.mac each one encrypted string of the right size; sops exactly age,
// lastmodified, mac and version; 1 or more wrappings, each exactly a classic
// X25519 recipient and one canonical age wrapping; no member anywhere else.
// Members may come in any order, each exactly once.
//
// Every error is a *ProfileError.
func Parse(b []byte) (*File, error) {
	if len(b) > MaxFile {
		return nil, &ProfileError{Msg: fmt.Sprintf("the file is %d bytes; a secret file is at most %d (1 MiB)", len(b), MaxFile)}
	}
	if len(b) == 0 {
		return nil, &ProfileError{Msg: "the file is empty"}
	}
	line := 1
	for _, c := range b {
		switch {
		case c == '\n':
			line++
		case c == '\r':
			return nil, &ProfileError{Line: line, Msg: "a carriage return; lines end in LF only"}
		case c == '\t':
			return nil, &ProfileError{Line: line, Msg: "a tab; a secret file indents with spaces"}
		case c < 0x20 || c > 0x7e:
			return nil, &ProfileError{Line: line, Msg: fmt.Sprintf("the byte 0x%02x; a secret file is printable ASCII", c)}
		}
	}
	if b[len(b)-1] != '\n' {
		return nil, &ProfileError{Line: line, Msg: "the file does not end with a newline"}
	}
	root, err := parseYAML(b)
	if err != nil {
		return nil, err
	}

	f := &File{Line: map[string]int{}}
	if err := members(root, "the file", topMembers, nil); err != nil {
		return nil, err
	}
	for _, k := range root.keys {
		f.Line[k.value] = k.line
	}
	f.valueFirst = f.Line["value"] < f.Line["scope"]
	if f.Scope, err = encString(root.get("scope"), "scope", scopeSize, scopeSize); err != nil {
		return nil, err
	}
	if f.Value, err = encString(root.get("value"), "value", 1, MaxFile); err != nil {
		return nil, err
	}

	sops := root.get("sops")
	if sops.kind != mappingNode {
		return nil, errorAt(sops.line, "sops is %s; it is a mapping of age, lastmodified, mac and version", sops.describe())
	}
	if err := members(sops, "sops", sopsMembers, refusedSopsMembers); err != nil {
		return nil, err
	}
	for _, k := range sops.keys {
		f.Line["sops."+k.value] = k.line
	}

	age := sops.get("age")
	if age.kind != sequenceNode || len(age.items) == 0 {
		return nil, errorAt(f.Line["sops.age"], "sops.age is %s; it is a list of 1 or more wrappings, each a recipient and enc", age.describe())
	}
	seen := map[string]int{}
	for _, item := range age.items {
		if item.kind != mappingNode {
			return nil, errorAt(item.line, "a wrapping in sops.age is %s; it is a mapping of recipient and enc", item.describe())
		}
		if err := members(item, "a wrapping in sops.age", ageMembers, nil); err != nil {
			return nil, err
		}
		r, enc := item.get("recipient"), item.get("enc")
		if r.kind != scalarNode || r.style == literalStyle {
			return nil, errorAt(r.line, "recipient is %s; it is a classic age recipient, age1...", r.describe())
		}
		if err := agex25519.ParseRecipient(r.value); err != nil {
			return nil, errorAt(r.line, "recipient %v", err)
		}
		if first, dup := seen[r.value]; dup {
			return nil, errorAt(r.line, "the recipient %s has two wrappings (first on line %d)", r.value, first)
		}
		seen[r.value] = r.line
		if enc.kind != scalarNode || enc.style != literalStyle {
			return nil, errorAt(enc.line, "enc is %s; it is an armored age file in a block of text (enc: |)", enc.describe())
		}
		if err := agex25519.CheckEnc(enc.value); err != nil {
			return nil, errorAt(enc.line, "%v", err)
		}
		f.Age = append(f.Age, Wrapping{Recipient: r.value, Enc: enc.value, Line: item.line})
	}

	lm, err := plainOrQuoted(sops.get("lastmodified"), "lastmodified")
	if err != nil {
		return nil, err
	}
	t, terr := time.Parse(timeLayout, lm)
	if !timePattern.MatchString(lm) || terr != nil {
		return nil, errorAt(f.Line["sops.lastmodified"], "lastmodified is %q; it is a time in UTC to the second, like 2026-12-17T09:30:00Z", short(lm))
	}
	f.LastModified = t
	if f.MAC, err = encString(sops.get("mac"), "mac", macSize, macSize); err != nil {
		return nil, err
	}
	if f.Version, err = plainOrQuoted(sops.get("version"), "version"); err != nil {
		return nil, err
	}
	if !VersionPattern.MatchString(f.Version) {
		return nil, errorAt(f.Line["sops.version"], "version is %q; it is a SOPS 3 version, like %s", short(f.Version), WriterVersion)
	}
	return f, nil
}

// members checks that mapping m has exactly the members want. refused names
// what a member SOPS knows would be.
func members(m *node, what string, want []string, refused map[string]string) error {
	for _, k := range m.keys {
		if slices.Contains(want, k.value) {
			continue
		}
		if why, ok := refused[k.value]; ok {
			return errorAt(k.line, "%s has %s, which is %s; the SOPS profile does not allow it", what, k.value, why)
		}
		return errorAt(k.line, "%s has a member %s; it has exactly %s", what, k.value, list(want))
	}
	for _, w := range want {
		if m.get(w) == nil {
			return errorAt(m.line, "%s has no %s; it has exactly %s", what, w, list(want))
		}
	}
	return nil
}

func list(names []string) string {
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

func short(s string) string {
	if len(s) > 72 {
		return s[:72] + "..."
	}
	return s
}

func plainOrQuoted(n *node, name string) (string, error) {
	if n.kind != scalarNode || n.style == literalStyle {
		return "", errorAt(n.line, "%s is %s; it is one value on its line", name, n.describe())
	}
	return n.value, nil
}

// The sizes of the encrypted strings, in bytes of plaintext: a scope is
// "sha256:" and 64 hex digits, and the authentication code is the 128
// upper-case hex digits of a SHA-512.
const (
	scopeSize = len("sha256:") + 64
	macSize   = 2 * sha512.Size
	ivSize    = 32 // SOPS's AES-GCM nonce
	tagSize   = 16
)

var encPattern = regexp.MustCompile(`^ENC\[AES256_GCM,data:([A-Za-z0-9+/=]*),iv:([A-Za-z0-9+/=]*),tag:([A-Za-z0-9+/=]*),type:([a-z]*)\]$`)

// encString checks that n is one encrypted string whose plaintext is from
// least to most bytes, and returns it.
func encString(n *node, name string, least, most int) (string, error) {
	if n.kind != scalarNode || n.style == literalStyle {
		return "", errorAt(n.line, "%s is %s; it is one encrypted string, ENC[AES256_GCM,...,type:str]", name, n.describe())
	}
	_, _, _, err := splitEnc(n.value, least, most)
	if err != nil {
		return "", errorAt(n.line, "%s %v", name, err)
	}
	return n.value, nil
}

// splitEnc returns the parts of an encrypted string after checking its form:
// ENC[AES256_GCM,data:...,iv:...,tag:...,type:str], each part canonical
// base64, a 32-byte iv, a 16-byte tag and from least to most bytes of data.
func splitEnc(s string, least, most int) (data, iv, tag []byte, err error) {
	m := encPattern.FindStringSubmatch(s)
	if m == nil {
		what := "is in the clear"
		switch s {
		case "", "null", "Null", "NULL", "~":
			what = "is empty or null"
		}
		return nil, nil, nil, fmt.Errorf("%s; it is one encrypted string, ENC[AES256_GCM,data:...,iv:...,tag:...,type:str]", what)
	}
	if m[4] != "str" {
		return nil, nil, nil, fmt.Errorf("has type:%s; it is a string, type:str", m[4])
	}
	var parts [3][]byte
	for i, name := range []string{"data", "iv", "tag"} {
		b, err := base64.StdEncoding.Strict().DecodeString(m[i+1])
		if err != nil || base64.StdEncoding.EncodeToString(b) != m[i+1] {
			return nil, nil, nil, fmt.Errorf("has a %s that is not canonical base64", name)
		}
		parts[i] = b
	}
	data, iv, tag = parts[0], parts[1], parts[2]
	switch {
	case len(iv) != ivSize:
		return nil, nil, nil, fmt.Errorf("has an iv of %d bytes, not %d", len(iv), ivSize)
	case len(tag) != tagSize:
		return nil, nil, nil, fmt.Errorf("has a tag of %d bytes, not %d", len(tag), tagSize)
	case len(data) < least && least == most:
		return nil, nil, nil, fmt.Errorf("holds %d bytes, not %d", len(data), least)
	case len(data) < least:
		return nil, nil, nil, fmt.Errorf("holds %d bytes; it holds at least %d", len(data), least)
	case len(data) > most:
		return nil, nil, nil, fmt.Errorf("holds %d bytes, not %d", len(data), most)
	}
	return data, iv, tag, nil
}

// Document is a decrypted secret: C2, "The plaintext of every secret is a
// document with two strings".
type Document struct {
	// Scope is the scope the file was written for.
	Scope signing.Hash

	// Value is the secret, at least one byte.
	Value []byte
}

// Unwrapper opens one wrapping of a data key: an identity, such as a host's
// key or a laptop's. *agex25519.Identity is one.
type Unwrapper interface {
	// Unwrap returns the 32-byte data key, or an error wrapping ErrNotMine
	// when the wrapping is not for this identity.
	Unwrap(enc string) ([]byte, error)
}

// Open decrypts a parsed file with an identity: it finds the wrapping that
// opens, decrypts scope and value, and checks the authentication code over
// both and lastmodified. It does not compare the scope with anything; the
// caller calls CheckScope.
func Open(f *File, u Unwrapper) (*Document, error) {
	var key []byte
	for _, w := range f.Age {
		k, err := u.Unwrap(w.Enc)
		if errors.Is(err, ErrNotMine) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("the wrapping on line %d: %w", w.Line, err)
		}
		key = k
		break
	}
	if key == nil {
		return nil, fmt.Errorf("%w: none of the file's %d wrappings opens with this key", ErrNotMine, len(f.Age))
	}
	defer clear(key)
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}

	scope, err := openEnc(gcm, f.Scope, "scope:", scopeSize, scopeSize)
	if err != nil {
		return nil, fmt.Errorf("%w (scope: %v)", ErrMAC, err)
	}
	value, err := openEnc(gcm, f.Value, "value:", 1, MaxFile)
	if err != nil {
		return nil, fmt.Errorf("%w (value: %v)", ErrMAC, err)
	}
	mac, err := openEnc(gcm, f.MAC, f.LastModified.UTC().Format(timeLayout), macSize, macSize)
	if err != nil {
		return nil, fmt.Errorf("%w (mac: %v)", ErrMAC, err)
	}
	want := computeMAC(scope, value, f.valueFirst)
	if subtle.ConstantTimeCompare(mac, want) != 1 {
		return nil, ErrMAC
	}
	h, err := signing.ParseHash(string(scope))
	if err != nil {
		return nil, fmt.Errorf("%w: the decrypted scope is not a scope", ErrScope)
	}
	return &Document{Scope: h, Value: value}, nil
}

// CheckScope is the scope check of C2: the document's scope equals want, the
// scope computed from the signed snapshot in hand.
func (d *Document) CheckScope(want signing.Hash) error {
	if d.Scope != want {
		return fmt.Errorf("%w: the file says %s and the signed entry gives %s", ErrScope, d.Scope, want)
	}
	return nil
}

// computeMAC is SOPS's authentication code: the SHA-512 of every value in the
// file's order, in upper-case hex.
func computeMAC(scope, value []byte, valueFirst bool) []byte {
	h := sha512.New()
	if valueFirst {
		h.Write(value)
		h.Write(scope)
	} else {
		h.Write(scope)
		h.Write(value)
	}
	return []byte(strings.ToUpper(hex.EncodeToString(h.Sum(nil))))
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithNonceSize(block, ivSize)
}

// openEnc decrypts one encrypted string. aad is SOPS's additional data: the
// key's path and a colon for a value, lastmodified for the authentication
// code.
func openEnc(gcm cipher.AEAD, s, aad string, least, most int) ([]byte, error) {
	data, iv, tag, err := splitEnc(s, least, most)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, iv, append(data, tag...), []byte(aad))
	if err != nil {
		return nil, errors.New("does not decrypt")
	}
	return plain, nil
}

// sealEnc encrypts one string under a fresh iv.
func sealEnc(gcm cipher.AEAD, plain []byte, aad string) string {
	iv := make([]byte, ivSize)
	rand.Read(iv)
	out := gcm.Seal(nil, iv, plain, []byte(aad))
	data, tag := out[:len(plain)], out[len(plain):]
	return "ENC[AES256_GCM,data:" + base64.StdEncoding.EncodeToString(data) +
		",iv:" + base64.StdEncoding.EncodeToString(iv) +
		",tag:" + base64.StdEncoding.EncodeToString(tag) + ",type:str]"
}

// Seal writes a secret file from nothing (C1, "How bunkhouse secret
// writes"): a fresh data key, fresh wrappings for every recipient, the
// document's scope and value encrypted under the key, and the authentication
// code under lastmodified, which is now to the second. The recipients are
// written sorted. The caller computes the recipients and the scope from the
// verified snapshot; Seal only checks that each recipient is a classic age
// recipient, and that the file fits MaxFile.
func Seal(d Document, recipients []string, now time.Time) ([]byte, error) {
	if len(d.Value) == 0 {
		return nil, errors.New("the value is empty; a secret's value is at least one byte")
	}
	if len(recipients) == 0 {
		return nil, errors.New("there are no recipients, so nobody could read the secret")
	}
	sorted := slices.Sorted(slices.Values(recipients))
	for i, r := range sorted {
		if err := agex25519.ParseRecipient(r); err != nil {
			return nil, fmt.Errorf("recipient %v", err)
		}
		if i > 0 && r == sorted[i-1] {
			return nil, fmt.Errorf("the recipient %s is given twice", r)
		}
	}
	if most := MaxValue(len(sorted)); len(d.Value) > most {
		return nil, fmt.Errorf("the value is %s; with %d recipients the largest value that fits a 1 MiB file is %s",
			size(len(d.Value)), len(sorted), size(most))
	}

	key := make([]byte, agex25519.DataKeySize)
	rand.Read(key)
	defer clear(key)
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	scope := []byte(d.Scope.String())
	f := &File{
		Scope:        sealEnc(gcm, scope, "scope:"),
		Value:        sealEnc(gcm, d.Value, "value:"),
		LastModified: now.UTC().Truncate(time.Second),
		Version:      WriterVersion,
	}
	f.MAC = sealEnc(gcm, computeMAC(scope, d.Value, false), f.LastModified.Format(timeLayout))
	for _, r := range sorted {
		enc, err := agex25519.Wrap(key, r)
		if err != nil {
			return nil, err
		}
		f.Age = append(f.Age, Wrapping{Recipient: r, Enc: enc})
	}
	out := render(f)
	if _, err := Parse(out); err != nil {
		return nil, fmt.Errorf("the file written does not parse: %v", err)
	}
	return out, nil
}

// render writes a file in the profile's YAML, in the order and indentation
// of C1's example, which is also the indentation SOPS writes.
func render(f *File) []byte {
	var b bytes.Buffer
	b.WriteString("scope: " + f.Scope + "\n")
	b.WriteString("value: " + f.Value + "\n")
	b.WriteString("sops:\n    age:\n")
	for _, w := range f.Age {
		b.WriteString("        - recipient: " + w.Recipient + "\n")
		b.WriteString("          enc: |\n")
		for l := range strings.Lines(w.Enc) {
			b.WriteString("            " + l)
		}
	}
	b.WriteString(`    lastmodified: "` + f.LastModified.Format(timeLayout) + "\"\n")
	b.WriteString("    mac: " + f.MAC + "\n")
	b.WriteString("    version: " + f.Version + "\n")
	return b.Bytes()
}

// MaxValue returns the largest value, in bytes, that Seal fits into MaxFile
// with the given number of recipients, or 0 when none fits.
func MaxValue(recipients int) int {
	if recipients < 1 || recipients > MaxFile/agex25519.EncLen {
		return 0
	}
	// A file of this shape with an empty value, then the base64 of the value.
	enc := func(n int) string {
		return "ENC[AES256_GCM,data:" + strings.Repeat("A", base64.StdEncoding.EncodedLen(n)) +
			",iv:" + strings.Repeat("A", base64.StdEncoding.EncodedLen(ivSize)) +
			",tag:" + strings.Repeat("A", base64.StdEncoding.EncodedLen(tagSize)) + ",type:str]"
	}
	wrapping := strings.Repeat("x\n", agex25519.EncLines-1) +
		strings.Repeat("x", agex25519.EncLen-2*agex25519.EncLines+1) + "\n"
	f := &File{Scope: enc(scopeSize), Value: enc(0), MAC: enc(macSize), Version: WriterVersion}
	f.Age = slices.Repeat([]Wrapping{{Recipient: "age1" + strings.Repeat("q", 58), Enc: wrapping}}, recipients)
	room := MaxFile - len(render(f))
	if room < 4 {
		return 0
	}
	return room / 4 * 3
}

// size writes a number of bytes for a person.
func size(n int) string {
	if n < 10*1024 {
		return fmt.Sprintf("%d bytes", n)
	}
	return fmt.Sprintf("%d KiB (%d bytes)", n/1024, n)
}
