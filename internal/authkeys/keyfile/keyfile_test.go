package keyfile

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
)

// wire writes strings in the SSH wire format, independently of marshal.
func wire(fields ...[]byte) []byte {
	var out []byte
	for _, f := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

func line(typ string, blob []byte) string {
	return typ + " " + base64.StdEncoding.EncodeToString(blob)
}

func ed25519Point() []byte {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey)
}

func p256Point(t testing.TB) []byte {
	k, err := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

// Two security keys made by OpenSSH, from internal/signing/sshsig/testdata.
const (
	realEd25519SK = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBznSTdgTqLA7CgMwb3Sw8JdIpz0i+ybhUBnMEL2Zv/dAAAABHNzaDo="
	realECDSASK   = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBGsFVAYab4Rs/wgZ5RcDkCVJHWW1fblUFgErwltoHOdJROuk6HJV0YBZbUuTlcbMyai4WukEOeIc/aSelKUK1ZAAAAAEc3NoOg=="
)

// goodKeys returns one key of each allowed type.
func goodKeys(t testing.TB) []string {
	return []string{
		realEd25519SK,
		realECDSASK,
		line(TypeEd25519, wire([]byte(TypeEd25519), ed25519Point())),
		line(TypeECDSA, wire([]byte(TypeECDSA), []byte("nistp256"), p256Point(t))),
	}
}

func TestCheckKeyAccepts(t *testing.T) {
	for _, k := range goodKeys(t) {
		got, err := CheckKey(k)
		if err != nil {
			t.Errorf("CheckKey(%s): %v", k, err)
		}
		if got != k {
			t.Errorf("CheckKey(%s) = %s", k, got)
		}
	}
}

func TestCheckKeyRefuses(t *testing.T) {
	ed := ed25519Point()
	p := p256Point(t)
	compressed := append([]byte{2 + p[64]&1}, p[1:33]...)
	offCurve := slices.Clone(p)
	offCurve[64] ^= 1
	edLine := line(TypeEd25519, wire([]byte(TypeEd25519), ed))
	tests := map[string]string{
		"no space":                       TypeEd25519,
		"a type not allowed":             line("ssh-rsa", wire([]byte("ssh-rsa"), []byte{1}, []byte{1})),
		"a DSA key":                      line("ssh-dss", wire([]byte("ssh-dss"))),
		"a certificate":                  line("ssh-ed25519-cert-v01@openssh.com", wire([]byte("ssh-ed25519-cert-v01@openssh.com"), ed)),
		"another type inside":            line(TypeEd25519, wire([]byte(TypeEd25519SK), ed, []byte("ssh:"))),
		"a type inside not allowed":      line(TypeEd25519, wire([]byte("ssh-rsa"), ed)),
		"a comment after it":             edLine + " sarah@laptop",
		"two spaces":                     strings.Replace(edLine, " ", "  ", 1),
		"options in front":               `from="10.0.0.1" ` + edLine,
		"base64 without padding":         strings.TrimRight(realEd25519SK, "="),
		"base64 with a line break":       edLine[:30] + "\n" + edLine[30:],
		"base64 with spare bits set":     realEd25519SK[:len(realEd25519SK)-2] + "p=",
		"base64 in the URL alphabet":     strings.NewReplacer("+", "-", "/", "_").Replace(line(TypeEd25519, wire([]byte(TypeEd25519), bytes.Repeat([]byte{0xfb}, 32)))),
		"a second key after a newline":   edLine + "\n" + edLine,
		"something after the key":        line(TypeEd25519, append(wire([]byte(TypeEd25519), ed), 0)),
		"a string after the key":         line(TypeEd25519, wire([]byte(TypeEd25519), ed, []byte("x"))),
		"cut short":                      line(TypeEd25519, wire([]byte(TypeEd25519), ed)[:40]),
		"a length past the end":          line(TypeEd25519, append(wire([]byte(TypeEd25519)), 0xff, 0xff, 0xff, 0xff)),
		"empty":                          "",
		"an empty binary form":           TypeEd25519 + " ",
		"an Ed25519 key of 31 bytes":     line(TypeEd25519, wire([]byte(TypeEd25519), ed[:31])),
		"an Ed25519 key of small order":  line(TypeEd25519, wire([]byte(TypeEd25519), make([]byte, 32))),
		"an Ed25519 key that is 1":       line(TypeEd25519, wire([]byte(TypeEd25519), append([]byte{1}, make([]byte, 31)...))),
		"an sk key of small order":       line(TypeEd25519SK, wire([]byte(TypeEd25519SK), make([]byte, 32), []byte("ssh:"))),
		"an sk key with no application":  line(TypeEd25519SK, wire([]byte(TypeEd25519SK), ed)),
		"an ECDSA key on another curve":  line(TypeECDSA, wire([]byte(TypeECDSA), []byte("nistp384"), p)),
		"an ECDSA point off the curve":   line(TypeECDSA, wire([]byte(TypeECDSA), []byte("nistp256"), offCurve)),
		"an ECDSA point compressed":      line(TypeECDSA, wire([]byte(TypeECDSA), []byte("nistp256"), compressed)),
		"an ECDSA point at infinity":     line(TypeECDSA, wire([]byte(TypeECDSA), []byte("nistp256"), []byte{0})),
		"an sk ECDSA key on a bad point": line(TypeECDSASK, wire([]byte(TypeECDSASK), []byte("nistp256"), offCurve, []byte("ssh:"))),
	}
	for name, k := range tests {
		if got, err := CheckKey(k); err == nil {
			t.Errorf("%s: CheckKey accepted %q as %q", name, k, got)
		}
	}
}

func goodFile(t testing.TB) File {
	return File{Account: "sarah", UID: 10042, Deadline: 1798104600, Keys: goodKeys(t)[:2]}
}

const goodText = "bunkhouse-keys 1\naccount sarah\nuid 10042\ndeadline 1798104600\nkey " + realEd25519SK + "\nkey " + realECDSASK + "\n"

func TestWriteAndParse(t *testing.T) {
	b, err := Write(goodFile(t))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != goodText {
		t.Fatalf("Write =\n%s\nwant\n%s", b, goodText)
	}
	f, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	want := goodFile(t)
	if f.Account != want.Account || f.UID != want.UID || f.Deadline != want.Deadline || !slices.Equal(f.Keys, want.Keys) {
		t.Errorf("Parse = %+v, want %+v", f, want)
	}

	// The edges of each value.
	for _, f := range []File{
		{Account: "a", UID: MinUID, Deadline: 0, Keys: goodKeys(t)[:1]},
		{Account: "sarah-admin", UID: MaxUID, Deadline: 1<<53 - 1, Keys: goodKeys(t)},
		{Account: "sarah", UID: 10042, Deadline: 1, Keys: sixteenKeys(t)},
	} {
		b, err := Write(f)
		if err != nil {
			t.Fatalf("Write(%+v): %v", f, err)
		}
		g, err := Parse(b)
		if err != nil {
			t.Fatalf("Parse(%q): %v", b, err)
		}
		if g.Account != f.Account || g.UID != f.UID || g.Deadline != f.Deadline || !slices.Equal(g.Keys, f.Keys) {
			t.Errorf("Parse(Write(%+v)) = %+v", f, g)
		}
	}
}

// sixteenKeys returns 16 different Ed25519 keys.
func sixteenKeys(t testing.TB) []string {
	var keys []string
	for i := range 16 {
		pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, 32)).Public().(ed25519.PublicKey)
		keys = append(keys, line(TypeEd25519, wire([]byte(TypeEd25519), pub)))
	}
	return keys
}

func TestWriteRefuses(t *testing.T) {
	tests := map[string]func(f *File){
		"an account name that is a path":   func(f *File) { f.Account = "../root" },
		"an account name with a dot":       func(f *File) { f.Account = ".sarah" },
		"an empty account name":            func(f *File) { f.Account = "" },
		"a UID below 10000":                func(f *File) { f.UID = 9999 },
		"a UID above 39999":                func(f *File) { f.UID = 40000 },
		"a negative deadline":              func(f *File) { f.Deadline = -1 },
		"a deadline past 2^53-1":           func(f *File) { f.Deadline = 1 << 53 },
		"no keys":                          func(f *File) { f.Keys = nil },
		"17 keys":                          func(f *File) { f.Keys = append(sixteenKeys(t), goodKeys(t)[0]) },
		"a key twice":                      func(f *File) { f.Keys = append(f.Keys, f.Keys[0]) },
		"a key with a comment":             func(f *File) { f.Keys[0] += " sarah@laptop" },
		"a key with a newline and another": func(f *File) { f.Keys[0] += "\nkey " + f.Keys[1] },
		"a key of a type not allowed":      func(f *File) { f.Keys[0] = "ssh-rsa AAAAB3NzaC1yc2E=" },
	}
	for name, change := range tests {
		f := goodFile(t)
		change(&f)
		if b, err := Write(f); err == nil {
			t.Errorf("%s: Write succeeded:\n%s", name, b)
		}
	}
}

// One test for each rule of C4, "Form", each by changing one thing in a
// good file.
func TestParseRefuses(t *testing.T) {
	head := "bunkhouse-keys 1\naccount sarah\nuid 10042\ndeadline 1798104600\n"
	key := "key " + realEd25519SK + "\n"
	tests := map[string]string{
		"empty":                         "",
		"no line feed at the end":       strings.TrimSuffix(goodText, "\n"),
		"something after the last line": goodText + "x",
		"a blank line at the end":       goodText + "\n",
		"a blank line inside":           head + "\n" + key,
		"a carriage return":             strings.ReplaceAll(goodText, "\n", "\r\n"),
		"a space at the end of a line":  strings.Replace(goodText, "sarah\n", "sarah \n", 1),
		"a space at the end of a key":   head + strings.TrimSuffix(key, "\n") + " \n",
		"a tab":                         strings.Replace(goodText, "uid ", "uid\t", 1),
		"a comment line":                head + "# sarah's laptop\n" + key,
		"a comment at the end":          goodText[:len(goodText)-1] + " # laptop\n",
		"a zero byte":                   strings.Replace(goodText, "sarah", "sarah\x00", 1),
		"a byte that is not ASCII":      strings.Replace(goodText, "sarah", "sar\u00e9h", 1),
		"version 2":                     strings.Replace(goodText, "bunkhouse-keys 1", "bunkhouse-keys 2", 1),
		"version 01":                    strings.Replace(goodText, "bunkhouse-keys 1", "bunkhouse-keys 01", 1),
		"no header":                     strings.TrimPrefix(goodText, "bunkhouse-keys 1\n"),
		"lines out of order":            "bunkhouse-keys 1\nuid 10042\naccount sarah\ndeadline 1798104600\n" + key,
		"an account name that is bad":   strings.Replace(goodText, "account sarah", "account ../sarah", 1),
		"an empty account":              strings.Replace(goodText, "account sarah", "account ", 1),
		"no account line keyword":       strings.Replace(goodText, "account sarah", "sarah", 1),
		"no uid keyword":                strings.Replace(goodText, "uid 10042", "10042", 1),
		"a UID with a leading zero":     strings.Replace(goodText, "uid 10042", "uid 010042", 1),
		"a UID with a sign":             strings.Replace(goodText, "uid 10042", "uid +10042", 1),
		"a UID below 10000":             strings.Replace(goodText, "uid 10042", "uid 9999", 1),
		"a UID above 39999":             strings.Replace(goodText, "uid 10042", "uid 40000", 1),
		"a UID of 0":                    strings.Replace(goodText, "uid 10042", "uid 0", 1),
		"a UID in hex":                  strings.Replace(goodText, "uid 10042", "uid 0x273a", 1),
		"a huge UID":                    strings.Replace(goodText, "uid 10042", "uid 4294977338", 1),
		"no deadline keyword":           strings.Replace(goodText, "deadline 1798104600", "1798104600", 1),
		"a deadline with a leading 0":   strings.Replace(goodText, "deadline 1798104600", "deadline 01798104600", 1),
		"a negative deadline":           strings.Replace(goodText, "deadline 1798104600", "deadline -1", 1),
		"a deadline past 2^53-1":        strings.Replace(goodText, "deadline 1798104600", "deadline 9007199254740992", 1),
		"a deadline past 2^64":          strings.Replace(goodText, "deadline 1798104600", "deadline 18446744073709551617", 1),
		"an empty deadline":             strings.Replace(goodText, "deadline 1798104600", "deadline ", 1),
		"two spaces after a keyword":    strings.Replace(goodText, "uid 10042", "uid  10042", 1),
		"no keys":                       head,
		"17 keys":                       head + strings.Repeat(key, 17),
		"a key twice":                   head + key + key,
		"a key type not allowed":        head + "key ssh-rsa AAAAB3NzaC1yc2E=\n",
		"a key with options":            head + `key from="10.0.0.1" ` + realEd25519SK + "\n",
		"a key with a comment":          head + strings.TrimSuffix(key, "\n") + " laptop\n",
		"a key without its keyword":     head + realEd25519SK + "\n",
		"a key with nothing after type": head + "key ssh-ed25519\n",
		"a key with an empty base64":    head + "key ssh-ed25519 \n",
		"a key with base64 not base64":  head + "key ssh-ed25519 AAAA*AAA\n",
		"too large":                     head + key + strings.Repeat("x", MaxSize),
	}
	for name, text := range tests {
		if f, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: Parse accepted %q as %+v", name, text, f)
		}
	}
}
