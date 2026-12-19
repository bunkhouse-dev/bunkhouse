package signing_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"bunkhouse.io/internal/signing"
)

// The rules a fuzzed payload is decoded under: each exception alone, and
// together.
var fuzzRules = []struct {
	name  string
	rules signing.Rules
}{
	{"strict", signing.Rules{MaxBytes: 1 << 20}},
	{"snapshot", signing.Rules{MaxBytes: 1 << 20, NullMembers: []string{"prev"}}},
	{"outer", signing.Rules{MaxBytes: 1 << 20, Unicode: true}},
	{"widest", signing.Rules{MaxBytes: 1 << 20, Unicode: true, NullMembers: []string{"prev"}}},
}

// FuzzDecode checks, for any bytes at all, that Decode does not panic, and
// for the bytes it accepts:
//
//   - the value obeys the value rules it was decoded under;
//   - encoding/json reads the same bytes as the same value, so that nothing
//     is accepted here that is not JSON, or with another meaning;
//   - Canonical writes the value, the bytes decode again to the same value,
//     and writing that gives the same bytes;
//   - Rules.Canonical accepts the bytes exactly when they are what Canonical
//     writes.
func FuzzDecode(f *testing.F) {
	for _, seed := range []string{
		`{}`,
		`{"account":"sarah-admin","admins_head":"sha256:5d0c0f3e8a41152c8789140a1960f46a8d13bbc8b2c66881b19cea9b17687fd8","approval_id":"apr-01jf3k9t7q2m8x4v6b0n5c1d2e","domain":"bunkhouse-approval-v1","epoch":1,"expires_at":1797514200,"issued_at":1797499800,"min_policy_serial":18,"org_id":"org-7f3k2m9xq4","reason":"debug OOM on inf-1","target":{"tag":"inference"},"uid":25042}`,
		`{"generation":1,"gid":40107,"group":"ml-research","name":"hf-token","org_id":"org-7f3k2m9xq4","readers":"group","tags":["gpu"]}`,
		`{"policy_serial":1,"prev":null}`,
		`{"accounts":[{"gecos":"Crème brûlée 😀","keys":[],"status":"active","uid":10043,"username":"batch-runner"}],"format":1}`,
		`{ "b" : [ true , false , 0 , 9007199254740991 ] , "a" : { "c" : "\u0041\/\"\\\ud83d\ude00" } }`,
		"{\n\t\"a\": 1,\r\n\t\"b\": [ ]\n}",
		`{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":1}}}}}}}}`,
		`{"a":[[[[[[[[]]]]]]]]}`,
		`{"a":1,"a":2}`,
		`{"a":1,"\u0061":2}`,
		`{"b":1,"a":2,"b":3}`,
		`{"0":0,"":0,"":0}`,
		`{"a":1.5}`, `{"a":1e3}`, `{"a":-1}`, `{"a":-0}`, `{"a":01}`, `{"a":9007199254740992}`, `{"a":null}`, `{"a":[null]}`,
		`{"a":"\n"}`, `{"a":"\u0000"}`, `{"a":"\ud83d"}`, `{"a":"\ude00"}`, `{"a":"\u2028"}`, `{"a":"\u0085"}`,
		`{"a":"\u202e"}`, `{"a":"\u2066"}`, "{\"a\":\"\u202a\u2069\"}", "{\"a\":\"\u200d\u202f\u2065\"}",
		"{\"a\":\"\xff\"}", "{\"a\":\"\xc0\xaf\"}", "{\"a\":\"\xed\xa0\x80\"}", "\xef\xbb\xbf{}",
		`{"a":"x}`, `{"a":tru}`, `{"a":1,}`, `[1]`, `{}x`, "{}\n", ` {}`, ``,
		// Large enough for the first pass to count, with what it skips.
		`{"a":[0,1,2,3,4,5,6,7,8,9,"]","[",",","\"",{},[],16,17,18,19]}`,
		`{"p":0,"o":0,"n":0,"m":0,"l":0,"k":0,"j":0,"i":0,"h":0,"g":0,"f":0,"e":0,"d":0,"c":0,"b":0,"a":0,"q":0,"r":0}`,
		`{"p":0,"o":0,"n":0,"m":0,"l":0,"k":0,"j":0,"i":0,"h":0,"g":0,"f":0,"e":0,"d":0,"c":0,"b":0,"a":0,"q":0,"h":0}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		accepted := make(map[string]signing.Object)
		for _, r := range fuzzRules {
			if v, ok := checkDecode(t, r.name, payload, r.rules); ok {
				accepted[r.name] = v
			}
		}
		// Each exception only lets more through, and changes nothing about
		// a payload that needed no exception.
		for _, pair := range [][2]string{{"strict", "snapshot"}, {"strict", "outer"}, {"snapshot", "widest"}, {"outer", "widest"}} {
			narrow, ok := accepted[pair[0]]
			if !ok {
				continue
			}
			if wide, ok := accepted[pair[1]]; !ok || !reflect.DeepEqual(narrow, wide) {
				t.Errorf("accepted under the %s rules as %#v, and under the %s rules: %v, %#v", pair[0], narrow, pair[1], ok, wide)
			}
		}
	})
}

// checkDecode decodes payload under rules and checks everything FuzzDecode
// promises about the result. It reports whether the payload was accepted.
func checkDecode(t *testing.T, name string, payload []byte, rules signing.Rules) (signing.Object, bool) {
	t.Helper()
	canonicalRules := rules
	canonicalRules.Canonical = true
	_, canonicalErr := signing.Decode(payload, canonicalRules)

	v, err := signing.Decode(payload, rules)
	if err != nil {
		if canonicalErr == nil {
			t.Errorf("%s: accepted with Rules.Canonical and refused without: %v", name, err)
		}
		return nil, false
	}

	if problem := breaksRules(v, rules, 1); problem != "" {
		t.Errorf("%s: Decode(%q) accepted a value that breaks the rules: %s", name, payload, problem)
	}

	// encoding/json is lenient where Decode is strict, so it must read
	// whatever Decode accepts, and read it as the same value. The reverse
	// does not hold.
	var theirs any
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&theirs); err != nil {
		t.Errorf("%s: Decode accepted %q, and encoding/json says: %v", name, payload, err)
	} else if ours := plain(v); !reflect.DeepEqual(ours, theirs) {
		t.Errorf("%s: Decode(%q) = %#v, and encoding/json reads %#v", name, payload, ours, theirs)
	}

	written, err := signing.Canonical(v)
	if err != nil {
		t.Fatalf("%s: Canonical refused what Decode(%q) returned: %v", name, payload, err)
	}
	if isCanonical, same := canonicalErr == nil, bytes.Equal(written, payload); isCanonical != same {
		t.Errorf("%s: Decode(%q) with Rules.Canonical: %v, and Canonical writes %q", name, payload, canonicalErr, written)
	}
	again, err := signing.Decode(written, canonicalRules)
	if err != nil {
		t.Fatalf("%s: the canonical bytes %q of %q do not decode: %v", name, written, payload, err)
	}
	if !reflect.DeepEqual(plain(again), plain(v)) {
		t.Errorf("%s: %q decodes to %#v, and its canonical bytes %q to %#v", name, payload, v, written, again)
	}
	rewritten, err := signing.Canonical(again)
	if err != nil || !bytes.Equal(rewritten, written) {
		t.Errorf("%s: Canonical of the canonical bytes %q = %q, %v", name, written, rewritten, err)
	}
	if signing.HashOf(rewritten) != signing.HashOf(written) {
		t.Errorf("%s: the hash of %q changed", name, written)
	}
	return v, true
}

// plain turns a value into what encoding/json makes of the same JSON when it
// decodes into an empty interface with UseNumber. Objects become maps, so the
// order of members does not count.
func plain(v signing.Value) any {
	switch v := v.(type) {
	case signing.Null:
		return nil
	case signing.Bool:
		return bool(v)
	case signing.Int:
		return json.Number(strconv.FormatInt(int64(v), 10))
	case signing.String:
		return string(v)
	case signing.Array:
		out := make([]any, len(v))
		for i, element := range v {
			out[i] = plain(element)
		}
		return out
	case signing.Object:
		out := make(map[string]any, len(v))
		for _, m := range v {
			out[m.Name] = plain(m.Value)
		}
		return out
	}
	panic("not a value")
}

// breaksRules is a second, plain statement of the value rules, for a value
// that has been decoded. It returns "" or what is wrong. depth is the depth
// of v if v is an object or an array.
func breaksRules(v signing.Value, rules signing.Rules, depth int) string {
	text := func(s string, asciiOnly bool) string {
		if !utf8.ValidString(s) {
			return "a string that is not UTF-8"
		}
		for _, r := range s {
			switch {
			case r < 0x20, 0x7f <= r && r <= 0x9f, r == 0x2028, r == 0x2029:
				return "a string with a control character or a separator"
			case strings.ContainsRune("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069", r):
				return "a string with a character that changes the direction of text"
			case asciiOnly && r > 0x7e:
				return "a string outside printable ASCII"
			}
		}
		return ""
	}
	switch v := v.(type) {
	case signing.Null:
		return "a null"
	case signing.Bool:
		return ""
	case signing.Int:
		if v < 0 || v > 1<<53-1 {
			return "an integer out of range"
		}
		return ""
	case signing.String:
		return text(string(v), !rules.Unicode)
	case signing.Array:
		if depth > 8 {
			return "nesting deeper than 8"
		}
		for _, element := range v {
			if problem := breaksRules(element, rules, depth+1); problem != "" {
				return problem
			}
		}
		return ""
	case signing.Object:
		if depth > 8 {
			return "nesting deeper than 8"
		}
		names := make(map[string]bool, len(v))
		for _, m := range v {
			if names[m.Name] {
				return "a member twice"
			}
			names[m.Name] = true
			if problem := text(m.Name, true); problem != "" {
				return "in a member name, " + problem
			}
			if _, isNull := m.Value.(signing.Null); isNull && depth == 1 && contains(rules.NullMembers, m.Name) {
				continue
			}
			if problem := breaksRules(m.Value, rules, depth+1); problem != "" {
				return problem
			}
		}
		return ""
	}
	return "something that is not a value"
}

func contains(list []string, s string) bool {
	for _, entry := range list {
		if entry == s {
			return true
		}
	}
	return false
}

// FuzzParseOuterEnvelope checks, for any bytes at all, that ParseOuterEnvelope
// does not panic, and that whatever it accepts is written back by Encode as a
// file that reads as the same envelope and is written the same again.
func FuzzParseOuterEnvelope(f *testing.F) {
	key := fingerprint(1)
	record := `{"payload":"e30=","signatures":[` + sigEntry("alder", key, "U1NI") + `,` + sigEntry("cedar", fingerprint(2), "") + `]}`
	for _, seed := range []string{
		`{"admins_chain":[` + record + `],"payload":"eyJmb3JtYXQiOjF9","signatures":[` + bundleSig("build-2026-12") + `]}`,
		`{"admins_chain":[` + record + `,` + record + `],"payload":"e30=","signatures":[` + bundleSig("a") + `,` + bundleSig("b") + `]}`,
		"{\n \"signatures\": [" + bundleSig("a") + "],\n \"payload\": \"\",\n \"admins_chain\": []\n}",
		`{"admins_chain":[],"payload":"e30=","signatures":[]}`,
		`{"admins_chain":[],"payload":"e30","signatures":[` + bundleSig("a") + `]}`,
		`{"admins_chain":[{"payload":"e30=","signatures":[` + sigEntry("cedar", key, "U1NI") + `,` + sigEntry("alder", key, "U1NI") + `]}],"payload":"e30=","signatures":[` + bundleSig("a") + `]}`,
		`{"admins_chain":[[],[],[]],"payload":"e30=","signatures":[` + bundleSig("b") + `,` + bundleSig("a") + `]}`,
		`{"payload":"e30=","signatures":[]}`,
		`{}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, file []byte) {
		envelope, err := signing.ParseOuterEnvelope(file)
		if err != nil {
			return
		}
		if n := len(envelope.Signatures); n < 1 || n > signing.MaxBundleSignatures {
			t.Errorf("accepted %d bundle signatures", n)
		}
		if n := len(envelope.AdminsChain); n < 1 || n > signing.MaxChainRecords {
			t.Errorf("accepted a chain of %d records", n)
		}
		for _, sig := range envelope.Signatures {
			if len(sig.Signature) != 64 {
				t.Errorf("accepted a bundle signature of %d bytes", len(sig.Signature))
			}
		}
		for _, record := range envelope.AdminsChain {
			if len(record.Payload) > signing.MaxAdminsRecord || len(record.Signatures) > signing.MaxAdminSignatures {
				t.Errorf("accepted a record with a payload of %d bytes and %d signatures", len(record.Payload), len(record.Signatures))
			}
		}
		written, err := envelope.Encode()
		if err != nil {
			t.Fatalf("Encode refused what ParseOuterEnvelope(%q) returned: %v", file, err)
		}
		again, err := signing.ParseOuterEnvelope(written)
		if err != nil || !reflect.DeepEqual(again, envelope) {
			t.Fatalf("%q reads as %#v\nand is written %q, which reads as %#v, %v", file, envelope, written, again, err)
		}
		if rewritten, err := again.Encode(); err != nil || !bytes.Equal(rewritten, written) {
			t.Errorf("%q is written again as %q, %v", written, rewritten, err)
		}
	})
}
