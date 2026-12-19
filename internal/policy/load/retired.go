package load

import (
	"strings"
	"time"
)

// retiredIDs reads retired-ids. C1 gives the file by example, one entry per
// line:
//
//	uid 10042 sarah 2026-12-17
//	subid 1881800704 sarah 2026-12-17
//	gid 40107 ml-research 2026-12-17
//	host_key ed25519:mC5uQ0c2b2p4d1Jx... gpu-3 2026-12-16
//	age_recipient age1qy... gpu-3 2026-12-16
//	tag gpu protected 2026-12-16
//
// Each line is four fields with one space between them: the kind, the value,
// the name it is bound to (for a tag, its kind) and a date in the form
// 2026-12-17. C1 ignores blank lines and comments in the .pub and .age files
// and says nothing of them here, so here neither is allowed: the file is
// written by tools only. A field's own form is checked here; how the lines
// agree with each other and with the other files is checks 3 and 16.
func retiredIDs(r *Report, path string, data []byte) ([]RetiredLine, bool) {
	ls, ok := lines(r, path, data)
	if !ok {
		return nil, false
	}
	var out []RetiredLine
	ok = true
	for _, l := range ls {
		at := Pos{File: path, Line: l.n, Column: 1}
		fields := strings.Split(l.text, " ")
		if len(fields) != 4 || fields[0] == "" {
			r.Block(1, at, "a line of retired-ids is four fields with one space between them: kind, value, name and date")
			ok = false
			continue
		}
		line := RetiredLine{Pos: at, Kind: fields[0], Value: fields[1], Name: fields[2]}
		date, err := time.Parse("2006-01-02", fields[3])
		if err != nil || date.Format("2006-01-02") != fields[3] {
			r.Block(1, at, "the date %s is not a date written like 2026-12-17", Quote(fields[3]))
			ok = false
			continue
		}
		line.Date = date
		switch line.Kind {
		case "uid", "subid", "gid":
			id, good := retiredID(line.Value)
			if !good {
				r.Block(1, at, "the ID %s is not an integer: digits, with no sign and no leading zero, at most 2^53 - 1", Quote(line.Value))
				ok = false
				continue
			}
			line.ID = id
		case "host_key":
			if _, err := parseHostKey(line.Value); err != "" {
				r.Block(1, at, "%s", err)
				ok = false
				continue
			}
		case "age_recipient":
			if !ageRecipient.MatchString(line.Value) {
				r.Block(1, at, "%s is not an age recipient: a recipient is a classic X25519 recipient, age1 and 58 characters", Quote(line.Value))
				ok = false
				continue
			}
		case "tag":
			if line.Name != "protected" && line.Name != "delegated" {
				r.Block(1, at, "a tag line gives the tag's kind, protected or delegated, and this one gives %s", Quote(line.Name))
				ok = false
				continue
			}
		default:
			r.Block(1, at, "a line of kind %s: the kinds are uid, subid, gid, host_key, age_recipient and tag", Quote(line.Kind))
			ok = false
			continue
		}
		out = append(out, line)
	}
	return out, ok
}

// retiredID reads an ID in the Integer form of the YAML profile:
// ^(0|[1-9][0-9]*)$, at most 2^53 - 1.
func retiredID(s string) (int64, bool) {
	if s == "" || len(s) > 16 || (s[0] == '0' && len(s) > 1) {
		return 0, false
	}
	var v int64
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + int64(c-'0')
	}
	return v, v <= 1<<53-1
}
