package keyfile

import (
	"bytes"
	"testing"
)

// FuzzParse checks, for any bytes, that Parse and CheckKey do not panic, and
// that a file Parse accepts, whose keys all pass CheckKey, is exactly what
// Write gives for its content: the form has one spelling.
func FuzzParse(f *testing.F) {
	f.Add([]byte(goodText))
	for _, k := range goodKeys(f) {
		f.Add([]byte("bunkhouse-keys 1\naccount sarah-admin\nuid 25042\ndeadline 0\nkey " + k + "\n"))
	}
	f.Add([]byte("bunkhouse-keys 1\naccount sarah\nuid 10042\ndeadline 1798104600\nkey ssh-ed25519 AAAA\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		file, err := Parse(b)
		if err != nil {
			return
		}
		for _, k := range file.Keys {
			got, err := CheckKey(k)
			if err != nil {
				return
			}
			if got != k {
				t.Fatalf("CheckKey(%q) = %q", k, got)
			}
		}
		again, err := Write(file)
		if err != nil {
			t.Fatalf("Parse and CheckKey accepted a file that Write refuses: %v", err)
		}
		if !bytes.Equal(again, b) {
			t.Fatalf("Write gives\n%q\nfor\n%q", again, b)
		}
	})
}
