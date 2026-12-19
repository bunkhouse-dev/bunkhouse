// Package signed reads and writes the signed files of the policy directory
// that the signing tools own, admins.chain.json, privileged.sig.json and each
// ticket under approvals/, in C1's "Fixed form for JSON that tools own".
//
// C2, "How these are stored in the policy directory":
//
//   - privileged.sig.json: {"snapshot": {...}, "signatures": [...]}
//   - approvals/<approval_id>.json: {"ticket": {...}, "signatures": [...]}
//   - admins.chain.json: {"records": [{"record": {...}, "signatures": [...]}, ...]}
//
// "The signature covers the RFC 8785 bytes of the inner object." So a file
// holds each payload as an object, laid out for reading, and the payload is
// the canonical bytes of that object (signing.Canonical).
//
// C1: "two-space indentation, one member or element per line, members in RFC
// 8785 order, strings escaped as RFC 8785 does, [] and {} for empty values, a
// final newline." Render writes that form. A file is read only if it is that
// form exactly: the reader parses it, renders what it parsed and requires the
// same bytes. That way two programs cannot read one file in two ways, and a
// file that a person edited by hand is refused rather than repaired, as check
// 1 asks ("Tool-owned files are in their fixed form").
//
// What a payload says is not checked here. The caller parses each payload
// with signing.ParseSnapshot, signing.ParseTicket or
// signing.ParseSignedRecord, which apply the value rules and the tables of
// C2.
//
// It is CLI-only, like everything under internal/policy.
package signed

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"bunkhouse.io/internal/signing"
)

// The names of the two files, from the root of the policy directory, and the
// directory that holds one file per ticket, approvals/<approval_id>.json.
const (
	ChainFile    = "admins.chain.json"
	SnapshotFile = "privileged.sig.json"
	TicketDir    = "approvals/"
)

// The most each file may hold for the tools to read it. C1 and C2 give no
// size for the files themselves. A snapshot payload is at most 4 MiB, and its
// file adds indentation and up to 32 signatures; MaxSnapshotFile is four times
// that payload. The chain is carried whole in bundle.json, whose limit is
// 64 MiB, so a larger chain file could never be built.
//
// A ticket payload is at most 4 KiB, but its 32 signatures may each hold an
// sshsig of 4,096 characters, so MaxTicketFile leaves room for them beside four
// times the payload.
const (
	MaxSnapshotFile = 4 * signing.MaxSnapshot
	MaxChainFile    = signing.MaxBundleFile
	MaxTicketFile   = 4*signing.MaxTicket + signing.MaxAdminSignatures*(signing.MaxSSHSig+256)
)

// ErrForm is wrapped by every error that says a file is not in its fixed
// form or does not have the members C2 gives it.
var ErrForm = errors.New("signed: the file is not in its fixed form")

// ReadSnapshot reads privileged.sig.json: the snapshot's payload, which is
// the canonical bytes of the snapshot object, and its signature entries.
func ReadSnapshot(data []byte) (signing.Envelope, error) {
	if len(data) > MaxSnapshotFile {
		return signing.Envelope{}, fmt.Errorf("%w: %s holds %d bytes, over the limit of %d", ErrForm, SnapshotFile, len(data), MaxSnapshotFile)
	}
	top, err := parseFixed(data)
	if err != nil {
		return signing.Envelope{}, fmt.Errorf("%s: %w", SnapshotFile, err)
	}
	e, err := envelopeOf(top, "snapshot", signing.MaxSnapshot)
	if err != nil {
		return signing.Envelope{}, fmt.Errorf("%w: %s: %v", ErrForm, SnapshotFile, err)
	}
	return e, nil
}

// ReadTicket reads one file of approvals/: the ticket's payload, which is the
// canonical bytes of the ticket object, and its signature entries. Whether
// the file's name is its approval_id is the caller's to check.
func ReadTicket(data []byte) (signing.Envelope, error) {
	if len(data) > MaxTicketFile {
		return signing.Envelope{}, fmt.Errorf("%w: a ticket file holds %d bytes, over the limit of %d", ErrForm, len(data), MaxTicketFile)
	}
	top, err := parseFixed(data)
	if err != nil {
		return signing.Envelope{}, fmt.Errorf("ticket: %w", err)
	}
	e, err := envelopeOf(top, "ticket", signing.MaxTicket)
	if err != nil {
		return signing.Envelope{}, fmt.Errorf("%w: ticket: %v", ErrForm, err)
	}
	return e, nil
}

// ReadChain reads admins.chain.json: the payload and signature entries of
// each record, from version 1 to the head, in the order of the file.
func ReadChain(data []byte) ([]signing.Envelope, error) {
	if len(data) > MaxChainFile {
		return nil, fmt.Errorf("%w: %s holds %d bytes, over the limit of %d", ErrForm, ChainFile, len(data), MaxChainFile)
	}
	top, err := parseFixed(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ChainFile, err)
	}
	if err := top.CheckMembers([]string{"records"}, nil); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrForm, ChainFile, err)
	}
	v, _ := top.Get("records")
	records, ok := v.(signing.Array)
	if !ok {
		return nil, fmt.Errorf("%w: %s: records is not an array", ErrForm, ChainFile)
	}
	if len(records) < 1 || len(records) > signing.MaxChainRecords {
		return nil, fmt.Errorf("%w: %s: records holds %d, and a chain holds 1 to %d", ErrForm, ChainFile, len(records), signing.MaxChainRecords)
	}
	out := make([]signing.Envelope, 0, len(records))
	for i, r := range records {
		obj, ok := r.(signing.Object)
		if !ok {
			return nil, fmt.Errorf("%w: %s: records[%d] is not an object", ErrForm, ChainFile, i)
		}
		e, err := envelopeOf(obj, "record", signing.MaxAdminsRecord)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: records[%d]: %v", ErrForm, ChainFile, i, err)
		}
		out = append(out, e)
	}
	return out, nil
}

// WriteSnapshot returns privileged.sig.json in its fixed form for the
// snapshot payload and signature entries of e.
func WriteSnapshot(e signing.Envelope) ([]byte, error) {
	obj, err := fileObject(e, "snapshot", signing.MaxSnapshot)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", SnapshotFile, err)
	}
	return Render(obj)
}

// WriteTicket returns the file of approvals/ in its fixed form for the
// ticket payload and signature entries of e.
func WriteTicket(e signing.Envelope) ([]byte, error) {
	obj, err := fileObject(e, "ticket", signing.MaxTicket)
	if err != nil {
		return nil, fmt.Errorf("ticket: %w", err)
	}
	return Render(obj)
}

// WriteChain returns admins.chain.json in its fixed form for the records of
// chain, in order.
func WriteChain(chain []signing.Envelope) ([]byte, error) {
	if len(chain) < 1 || len(chain) > signing.MaxChainRecords {
		return nil, fmt.Errorf("%s: a chain holds 1 to %d records, and this has %d", ChainFile, signing.MaxChainRecords, len(chain))
	}
	records := make(signing.Array, 0, len(chain))
	for i, e := range chain {
		obj, err := fileObject(e, "record", signing.MaxAdminsRecord)
		if err != nil {
			return nil, fmt.Errorf("%s: records[%d]: %w", ChainFile, i, err)
		}
		records = append(records, obj)
	}
	return Render(signing.Object{{Name: "records", Value: records}})
}

// envelopeOf reads one object of a file, {"<inner>": {...}, "signatures":
// [...]}, as an envelope. The payload is the canonical bytes of the inner
// object, and the signature entries must obey C2's "Admin signatures" as
// far as their form goes, which signing.ParseEnvelope checks.
func envelopeOf(obj signing.Object, inner string, maxPayload int) (signing.Envelope, error) {
	if err := obj.CheckMembers([]string{inner, "signatures"}, nil); err != nil {
		return signing.Envelope{}, err
	}
	v, _ := obj.Get(inner)
	if _, ok := v.(signing.Object); !ok {
		return signing.Envelope{}, fmt.Errorf("%s is not an object", inner)
	}
	payload, err := signing.Canonical(v)
	if err != nil {
		return signing.Envelope{}, fmt.Errorf("%s: %v", inner, err)
	}
	if len(payload) > maxPayload {
		return signing.Envelope{}, fmt.Errorf("%s: its payload holds %d bytes, over the limit of %d", inner, len(payload), maxPayload)
	}
	sigs, _ := obj.Get("signatures")
	return signing.ParseEnvelope(signing.Object{
		{Name: "payload", Value: signing.String(signing.EncodeBase64(payload))},
		{Name: "signatures", Value: sigs},
	}, maxPayload)
}

// fileObject is the other way: the object of a file for envelope e. The
// payload is decoded to the object it is the canonical bytes of, and must
// be exactly those bytes, so that what the file shows is what was signed.
func fileObject(e signing.Envelope, inner string, maxPayload int) (signing.Object, error) {
	env, err := e.Value(maxPayload)
	if err != nil {
		return nil, err
	}
	v, err := parseJSON(e.Payload)
	if err != nil {
		return nil, fmt.Errorf("the payload: %w", err)
	}
	obj, ok := v.(signing.Object)
	if !ok {
		return nil, errors.New("the payload is not an object")
	}
	again, err := signing.Canonical(obj)
	if err != nil {
		return nil, fmt.Errorf("the payload: %w", err)
	}
	if !bytes.Equal(again, e.Payload) {
		return nil, errors.New("the payload is not in canonical form, so the file could not show what was signed")
	}
	sigs, _ := env.Get("signatures")
	return signing.Object{{Name: inner, Value: obj}, {Name: "signatures", Value: sigs}}, nil
}

// Render writes v in C1's fixed form for JSON that tools own: two-space
// indentation, one member or element per line, members sorted by name,
// strings as RFC 8785 writes them, [] and {} for empty values, and a final
// newline. Every value must be one that signing.Canonical writes.
func Render(v signing.Value) ([]byte, error) {
	var b bytes.Buffer
	if err := render(&b, v, 0); err != nil {
		return nil, err
	}
	b.WriteByte('\n')
	return b.Bytes(), nil
}

func render(b *bytes.Buffer, v signing.Value, depth int) error {
	indent := func(d int) { b.WriteString(strings.Repeat("  ", d)) }
	switch v := v.(type) {
	case signing.Array:
		if len(v) == 0 {
			b.WriteString("[]")
			return nil
		}
		b.WriteString("[\n")
		for i, element := range v {
			indent(depth + 1)
			if err := render(b, element, depth+1); err != nil {
				return fmt.Errorf("element %d: %w", i, err)
			}
			if i < len(v)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		indent(depth)
		b.WriteByte(']')
		return nil
	case signing.Object:
		if len(v) == 0 {
			b.WriteString("{}")
			return nil
		}
		members := slices.Clone(v)
		slices.SortStableFunc(members, func(x, y signing.Member) int { return strings.Compare(x.Name, y.Name) })
		b.WriteString("{\n")
		for i, m := range members {
			if i > 0 && m.Name == members[i-1].Name {
				return fmt.Errorf("member %q appears twice", m.Name)
			}
			indent(depth + 1)
			name, err := signing.Canonical(signing.String(m.Name))
			if err != nil {
				return fmt.Errorf("the name of member %q: %w", m.Name, err)
			}
			b.Write(name)
			b.WriteString(": ")
			if err := render(b, m.Value, depth+1); err != nil {
				return fmt.Errorf("member %q: %w", m.Name, err)
			}
			if i < len(members)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		indent(depth)
		b.WriteByte('}')
		return nil
	}
	// A scalar is written as RFC 8785 writes it.
	text, err := signing.Canonical(v)
	if err != nil {
		return err
	}
	b.Write(text)
	return nil
}

// parseFixed parses a file and requires it to be in its fixed form: its
// bytes must be what Render writes for what was parsed, and it must be an
// object.
func parseFixed(data []byte) (signing.Object, error) {
	v, err := parseJSON(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrForm, err)
	}
	obj, ok := v.(signing.Object)
	if !ok {
		return nil, fmt.Errorf("%w: the file is not a JSON object", ErrForm)
	}
	again, err := Render(obj)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrForm, err)
	}
	if !bytes.Equal(again, data) {
		return nil, fmt.Errorf("%w: two-space indentation, one member or element per line, members sorted, a final newline; it differs from that form at line %d", ErrForm, firstDifference(data, again))
	}
	return obj, nil
}

// firstDifference returns the line, counting from 1, at which a and b first
// differ.
func firstDifference(a, b []byte) int {
	n := min(len(a), len(b))
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	return bytes.Count(a[:i], []byte{'\n'}) + 1
}

// maxNesting bounds how deep the reader goes. A payload nests at most
// signing.MaxDepth deep, and a file puts each payload two levels down.
const maxNesting = signing.MaxDepth + 2

// integer is the form of an integer in a payload: plain decimal, no sign, no
// leading zero, no fraction and no exponent.
var integer = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// parseJSON reads one JSON value into the values of package signing. Member
// order is kept and a name twice in one object is an error. Integers must
// be in plain decimal and at most signing.MaxInt; there are no floats. The
// form of the text is not checked here: parseFixed compares it with Render.
func parseJSON(data []byte) (signing.Value, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("something follows the value")
	}
	return v, nil
}

func parseValue(dec *json.Decoder, depth int) (signing.Value, error) {
	if depth >= maxNesting {
		return nil, fmt.Errorf("nested deeper than %d", maxNesting)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("not JSON: %v", err)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			var obj signing.Object
			seen := map[string]bool{}
			for dec.More() {
				nameTok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("not JSON: %v", err)
				}
				name, _ := nameTok.(string)
				if seen[name] {
					return nil, fmt.Errorf("member %q appears twice", name)
				}
				seen[name] = true
				v, err := parseValue(dec, depth+1)
				if err != nil {
					return nil, fmt.Errorf("member %q: %w", name, err)
				}
				obj = append(obj, signing.Member{Name: name, Value: v})
			}
			if _, err := dec.Token(); err != nil {
				return nil, fmt.Errorf("not JSON: %v", err)
			}
			if obj == nil {
				obj = signing.Object{}
			}
			return obj, nil
		case '[':
			arr := signing.Array{}
			for dec.More() {
				v, err := parseValue(dec, depth+1)
				if err != nil {
					return nil, fmt.Errorf("element %d: %w", len(arr), err)
				}
				arr = append(arr, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, fmt.Errorf("not JSON: %v", err)
			}
			return arr, nil
		}
		return nil, fmt.Errorf("not JSON: unexpected %q", t)
	case string:
		return signing.String(t), nil
	case json.Number:
		if !integer.MatchString(string(t)) {
			return nil, fmt.Errorf("%s is not an integer in plain decimal", t)
		}
		n, err := strconv.ParseInt(string(t), 10, 64)
		if err != nil || n > signing.MaxInt {
			return nil, fmt.Errorf("%s is over 2^53 - 1", t)
		}
		return signing.Int(n), nil
	case bool:
		return signing.Bool(t), nil
	case nil:
		return signing.Null{}, nil
	}
	return nil, fmt.Errorf("not JSON: unexpected %v", tok)
}
