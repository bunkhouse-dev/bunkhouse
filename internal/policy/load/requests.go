package load

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"time"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/signing"
)

// MaxRequestFor is the longest time a request may ask for, in seconds: the
// longest a ticket runs. C1, "requests/": for is "a duration of at most
// 7d", and C2: "expires_at is later than issued_at by at most 604800 (7
// days)".
const MaxRequestFor = signing.MaxTicketDuration

// MaxReason is the longest reason a request gives, as a ticket's: C2, Value
// rules, "1 to 200 printable ASCII characters".
const MaxReason = 200

// requestID is the form of a request's id. C1, "requests/":
// "^req-[0-9a-hjkmnp-tv-z]{26}$".
var requestID = regexp.MustCompile(`^req-[0-9a-hjkmnp-tv-z]{26}$`)

// ValidRequestID reports whether s has the form of a request's id.
func ValidRequestID(s string) bool { return requestID.MatchString(s) }

// RequestFile is the file of the request id.
func RequestFile(id string) string { return "requests/" + id + ".yaml" }

// Request is requests/<request_id>.yaml: a person's request for temporary
// access with their admin account. It grants nothing (C1, "requests/").
type Request struct {
	Pos

	// ID is the request's id, from the file's name.
	ID string

	// Person is the username whose admin account is asked for.
	Person string

	// Tag or Host names the target: one of them is set.
	Tag, Host string

	// Start is when the access is asked to start, or the zero time for
	// when it is approved.
	Start time.Time

	// For is how long, in seconds.
	For int64

	Reason string

	// AskedAt is when the request was made.
	AskedAt time.Time
}

// request reads requests/<request_id>.yaml. C1, "requests/": the keys and
// their values, and the file's fixed form, are check 1, and nothing else is
// checked: whether the person, the tag or the host exists is left to the
// admin who approves it. A file with a finding is returned as far as it
// was read.
func request(r *Report, path, id string, data []byte) Request {
	q := Request{Pos: Pos{File: path}, ID: id}
	f := &yamlFile{r: r, path: path}
	root := f.parse(data)
	if root == nil {
		return q
	}
	top, ok := f.fields(root, f.node(root), path, []string{"schema", "person", "for", "reason", "asked_at"}, []string{"tag", "host", "start"})
	if !ok {
		return q
	}
	if e, ok := top["person"]; ok {
		if v, ok := f.str(e.Value); ok {
			if err := names.Username(v.V); err != nil {
				f.block(1, v.Pos, "person is %s: %v", Quote(v.V), err)
			}
			q.Person = v.V
		}
	}
	_, hasTag := top["tag"]
	_, hasHost := top["host"]
	if hasTag == hasHost {
		f.block(1, f.node(root), "a request names its target with tag or host, exactly one of them")
	}
	for key, to := range map[string]*string{"tag": &q.Tag, "host": &q.Host} {
		if e, ok := top[key]; ok {
			if v, ok := f.str(e.Value); ok {
				if err := names.TagHostSecret(v.V); err != nil {
					f.block(1, v.Pos, "%s is %s: %v", key, Quote(v.V), err)
				}
				*to = v.V
			}
		}
	}
	if e, ok := top["start"]; ok {
		if t, ok := f.timestamp(e.Value); ok {
			q.Start = t.V
		}
	}
	if e, ok := top["for"]; ok {
		if d, ok := f.duration(e.Value); ok {
			if d.V > MaxRequestFor {
				f.block(1, d.Pos, "for is %d seconds: a request asks for at most 7d, the longest a ticket runs", d.V)
			}
			q.For = d.V
		}
	}
	if e, ok := top["reason"]; ok {
		if v, ok := f.str(e.Value); ok {
			if len(v.V) < 1 || len(v.V) > MaxReason {
				f.block(1, v.Pos, "reason has %d characters: it has 1 to %d", len(v.V), MaxReason)
			} else if strings.ContainsFunc(v.V, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
				f.block(1, v.Pos, "reason is printable ASCII, on one line")
			}
			q.Reason = v.V
		}
	}
	if e, ok := top["asked_at"]; ok {
		if t, ok := f.timestamp(e.Value); ok {
			q.AskedAt = t.V
		}
	}
	if !f.failed {
		fixedForm(f, data, RenderRequest(q))
	}
	return q
}

// ParseRequest reads one request file, path with data, alone: what a
// command reads from a branch it has not checked out. The findings are the
// file's.
func ParseRequest(path string, data []byte) (Request, []Finding) {
	r := &Report{}
	id := strings.TrimSuffix(strings.TrimPrefix(path, "requests/"), ".yaml")
	q := request(r, path, id, data)
	return q, r.Findings
}

// RenderRequest writes requests/<request_id>.yaml in its fixed form (C1,
// "Fixed form for YAML that tools own"): schema: 1, then person, tag or
// host, start when set, for, reason and asked_at, every value double-quoted.
// for is written in the largest unit that holds it whole: 4h, not 240m.
func RenderRequest(q Request) []byte {
	var b bytes.Buffer
	b.WriteString("schema: 1\n")
	fmt.Fprintf(&b, "person: %s\n", fixedQuote(q.Person))
	if q.Tag != "" {
		fmt.Fprintf(&b, "tag: %s\n", fixedQuote(q.Tag))
	} else {
		fmt.Fprintf(&b, "host: %s\n", fixedQuote(q.Host))
	}
	if !q.Start.IsZero() {
		fmt.Fprintf(&b, "start: %s\n", fixedQuote(q.Start.UTC().Format(time.RFC3339)))
	}
	fmt.Fprintf(&b, "for: %s\n", fixedQuote(DurationText(q.For)))
	fmt.Fprintf(&b, "reason: %s\n", fixedQuote(q.Reason))
	fmt.Fprintf(&b, "asked_at: %s\n", fixedQuote(q.AskedAt.UTC().Format(time.RFC3339)))
	return b.Bytes()
}

// DurationText writes seconds as C1 writes a duration, in the largest unit
// that holds it whole: 7d, 4h, 90m. A number of seconds that is not whole
// minutes is written in minutes, rounded down; C1 has no unit for seconds.
func DurationText(seconds int64) string {
	switch {
	case seconds%86400 == 0:
		return fmt.Sprintf("%dd", seconds/86400)
	case seconds%3600 == 0:
		return fmt.Sprintf("%dh", seconds/3600)
	}
	return fmt.Sprintf("%dm", seconds/60)
}
