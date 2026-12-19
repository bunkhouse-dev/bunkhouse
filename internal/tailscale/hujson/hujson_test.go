package hujson

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStandardize(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"plain JSON", `{"a": [1, 2]}`, `{"a":[1,2]}`},
		{"line comment", "{\"a\": 1 // one\n}", `{"a":1}`},
		{"block comment", `{/* x */"a": /* y */ 1}`, `{"a":1}`},
		{"block comment over lines", "{\"a\": 1 /* x\ny */}", `{"a":1}`},
		{"trailing comma in object", `{"a": 1,}`, `{"a":1}`},
		{"trailing comma in array", `{"a": [1, 2,]}`, `{"a":[1,2]}`},
		{"trailing comma before a comment", "{\"a\": [1, // last\n],}", `{"a":[1]}`},
		{"slashes in a string", `{"a": "http://x/*y*/"}`, `{"a":"http://x/*y*/"}`},
		{"escaped quote in a string", `{"a": "q\"// not a comment", "b": 2,}`, `{"a":"q\"// not a comment","b":2}`},
		{"escaped backslash ends the string", `{"a": "x\\", "b": "//",}`, `{"a":"x\\","b":"//"}`},
		{"comment at the end with no newline", `{"a": 1} // end`, `{"a":1}`},
		{"a comma inside a string is kept", `{"a": ",]"}`, `{"a":",]"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Standardize([]byte(tt.in))
			if err != nil {
				t.Fatalf("Standardize: %v", err)
			}
			if !json.Valid(got) {
				t.Fatalf("not JSON: %q", got)
			}
			if c := compact(t, got); c != tt.want {
				t.Errorf("got %s, want %s", c, tt.want)
			}
		})
	}
}

// Comments and commas become spaces, so offsets and line numbers in the
// result are those of the input.
func TestStandardizeKeepsOffsets(t *testing.T) {
	in := "{\n  // c\n  \"a\": [1,],\n  /* b\n */ \"b\": 2,\n}"
	got, err := Standardize([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(in) {
		t.Fatalf("length %d, want %d", len(got), len(in))
	}
	if strings.Count(string(got), "\n") != strings.Count(in, "\n") {
		t.Errorf("lines changed: %q", got)
	}
}

func TestStandardizeRefuses(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"unterminated block comment", `{"a": 1 /* x`, "line 1: a /* comment is not closed"},
		{"unterminated string", "{\n\"a", "line 2: a string is not closed"},
		{"a lone slash", `{"a": 1 / 2}`, "line 1: a / that starts no comment"},
		{"a comma with nothing before it", `[,]`, "line 1: a comma with no value before it"},
		{"two commas", `[1,,]`, "line 1: a comma with no value before it"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Standardize([]byte(tt.in))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %v, want one with %q", err, tt.want)
			}
		})
	}
}

func TestUnmarshal(t *testing.T) {
	var v struct {
		SSH []struct {
			Action string `json:"action"`
		} `json:"ssh"`
	}
	in := "{\n  // the rules\n  \"ssh\": [\n    {\"action\": \"accept\",},\n  ],\n}\n"
	if err := Unmarshal([]byte(in), &v); err != nil {
		t.Fatal(err)
	}
	if len(v.SSH) != 1 || v.SSH[0].Action != "accept" {
		t.Errorf("got %+v", v)
	}

	err := Unmarshal([]byte("{\n  \"ssh\": [\n    {\"action\": accept}\n  ]\n}"), &v)
	if err == nil || !strings.HasPrefix(err.Error(), "line 3: ") {
		t.Errorf("error %v, want one at line 3", err)
	}
	err = Unmarshal([]byte("{\n  \"ssh\": {}\n}"), &v)
	if err == nil || !strings.HasPrefix(err.Error(), "line 2: ") {
		t.Errorf("error %v, want one at line 2", err)
	}
}

func FuzzStandardize(f *testing.F) {
	for _, s := range []string{`{"a": [1, 2,],}`, "{// c\n\"a\": /* d */ 1}", `"\"//"`, `[,]`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got, err := Standardize([]byte(in))
		if err != nil {
			return
		}
		if len(got) != len(in) {
			t.Fatalf("length %d, want %d", len(got), len(in))
		}
		// Standard JSON goes through unchanged.
		if json.Valid([]byte(in)) && string(got) != in {
			t.Fatalf("valid JSON changed: %q to %q", in, got)
		}
	})
}

func compact(t *testing.T, b []byte) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// An empty text is an error, not a panic: the decoder reports it at
// offset 0, before the first byte.
func TestUnmarshalEmpty(t *testing.T) {
	var v any
	if err := Unmarshal(nil, &v); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("got %v", err)
	}
}
