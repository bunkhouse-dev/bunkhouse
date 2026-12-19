package hujson

import (
	"strings"
	"testing"
)

func TestScan(t *testing.T) {
	in := "{\r\n  // a \"comment\"\r\n  \"a\": [1, true, /* x\n*/ \"s\\\"//\"],\n}"
	toks, err := Scan([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tok := range toks {
		got = append(got, in[tok.Start:tok.End])
	}
	want := []string{"{", "// a \"comment\"", `"a"`, ":", "[", "1", ",", "true", ",", "/* x\n*/", `"s\"//"`, "]", ",", "}"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if toks[1].Kind != LineComment || !toks[1].Comment() || toks[9].Kind != BlockComment || toks[10].Kind != String || toks[5].Kind != Literal || toks[0].Kind != Punct {
		t.Errorf("kinds: %+v", toks)
	}

	for _, bad := range []string{`{"a": "x}`, "{/* x", "{/x}", "{]", "[}", "{\"a\": [1}", "{"} {
		if _, err := Scan([]byte(bad)); err == nil {
			t.Errorf("Scan(%q): no error", bad)
		}
	}
}
