package load_test

import (
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/policy/load"
)

const (
	exampleRequestID   = "req-01jf3k9t7q2m8x4v6b0n5c1d2e"
	exampleRequestFile = "requests/" + exampleRequestID + ".yaml"

	// exampleRequest is C1's example of a request, in its fixed form.
	exampleRequest = `schema: 1
person: "ana"
tag: "inference"
start: "2026-12-18T14:00:00Z"
for: "4h"
reason: "debug OOM on inf-1"
asked_at: "2026-12-18T13:55:00Z"
`
)

// C1, "requests/": a request file has its fixed form and its keys, and is
// read as it is. Nothing else about it is checked: the person, the tag and
// the host need not exist.
func TestRequests(t *testing.T) {
	m := example(t)
	m.WriteString(exampleRequestFile, exampleRequest)
	p, findings := load.Load(m)
	expect(t, findings)
	want := load.Request{Pos: load.Pos{File: exampleRequestFile}, ID: exampleRequestID, Person: "ana", Tag: "inference",
		Start: time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC), For: 4 * 3600, Reason: "debug OOM on inf-1",
		AskedAt: time.Date(2026, 12, 18, 13, 55, 0, 0, time.UTC)}
	if len(p.Requests) != 1 || p.Requests[0] != want {
		t.Errorf("requests %+v, want %+v", p.Requests, want)
	}
	if got := string(load.RenderRequest(want)); got != exampleRequest {
		t.Errorf("RenderRequest:\n%s\nwant\n%s", got, exampleRequest)
	}

	// A host for a target, no start, and the longest time allowed.
	host := "schema: 1\nperson: \"ana\"\nhost: \"inf-1\"\nfor: \"7d\"\nreason: \"r\"\nasked_at: \"2026-12-18T13:55:00Z\"\n"
	m = example(t)
	m.WriteString(exampleRequestFile, host)
	p, findings = load.Load(m)
	expect(t, findings)
	if len(p.Requests) != 1 || p.Requests[0].Host != "inf-1" || !p.Requests[0].Start.IsZero() || p.Requests[0].For != 604800 {
		t.Errorf("requests %+v", p.Requests)
	}

	line := func(n int) string { return exampleRequestFile + ":" + string(rune('0'+n)) + " blocking 1" }
	for _, c := range []struct {
		name, file, content string
		want                []string
	}{
		{"more than 7 days", exampleRequestFile, strings.Replace(exampleRequest, `"4h"`, `"8d"`, 1), []string{line(5)}},
		{"7 days and a minute", exampleRequestFile, strings.Replace(exampleRequest, `"4h"`, `"10081m"`, 1), []string{line(5)}},
		{"both a tag and a host", exampleRequestFile, strings.Replace(exampleRequest, "tag: \"inference\"\n", "tag: \"inference\"\nhost: \"inf-1\"\n", 1), []string{line(1)}},
		{"neither a tag nor a host", exampleRequestFile, strings.Replace(exampleRequest, "tag: \"inference\"\n", "", 1), []string{line(1)}},
		{"an empty reason", exampleRequestFile, strings.Replace(exampleRequest, `"debug OOM on inf-1"`, `""`, 1), []string{line(6)}},
		{"a reason of 201 characters", exampleRequestFile, strings.Replace(exampleRequest, `"debug OOM on inf-1"`, `"`+strings.Repeat("r", 201)+`"`, 1), []string{line(6)}},
		{"an admin account for a person", exampleRequestFile, strings.Replace(exampleRequest, `"ana"`, `"ana-admin"`, 1), []string{line(2)}},
		{"no asked_at", exampleRequestFile, strings.Replace(exampleRequest, "asked_at: \"2026-12-18T13:55:00Z\"\n", "", 1), []string{exampleRequestFile + ":1 blocking 1"}},
		{"a key C1 does not give", exampleRequestFile, exampleRequest + "approved: true\n", []string{line(8)}},
		{"not in its fixed form", exampleRequestFile, strings.Replace(exampleRequest, `"4h"`, `"240m"`, 1), []string{line(5)}},
		{"unquoted", exampleRequestFile, strings.Replace(exampleRequest, `person: "ana"`, `person: ana`, 1), []string{line(2)}},
		{"a name that is no request id", "requests/fix-the-disk.yaml", exampleRequest, []string{"requests/fix-the-disk.yaml:0 blocking 1"}},
		{"another file in requests/", "requests/README.md", "notes\n", []string{"requests/README.md:0 blocking 1"}},
	} {
		m := example(t)
		m.WriteString(c.file, c.content)
		_, findings := load.Load(m)
		t.Run(c.name, func(t *testing.T) { expect(t, findings, c.want...) })
	}
}
