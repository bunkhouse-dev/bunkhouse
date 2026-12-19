package load

import (
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/signing"
)

// maxAdminKeys is the most keys an admin key file holds. C1,
// "people/admin-keys/": "<username>.pub, in the same format as
// people/keys/<username>.pub, with 1 to 8 keys", and the table under
// "Limits": "Keys in people/admin-keys/<username>.pub: 1 to 8".
const maxAdminKeys = signing.MaxAdminAccountKeys

// adminKeyFile reads people/admin-keys/<username>.pub. It is read as a file
// of people/keys/ is (keyFile: comments and blank lines dropped, a key on
// two lines an error), and then holds 1 to 8 keys, a finding of check 15
// when it does not. A file with a finding is not returned, so that no admin
// account is derived from it.
func adminKeyFile(r *Report, path, user string, data []byte) (KeyFile, bool) {
	kf, ok := keyFile(r, path, user, data)
	if !ok {
		return kf, false
	}
	if n := len(kf.Keys); n < 1 || n > maxAdminKeys {
		r.Block(15, Pos{File: path}, "the file holds %d keys, and a file in people/admin-keys/ holds 1 to %d", n, maxAdminKeys)
		return kf, false
	}
	return kf, true
}

// ticketFile reads approvals/<approval_id>.json, whose name without .json is
// id. C1, check 14: "Every file in approvals/ parses and is in its fixed
// form. A ticket file's name is its approval_id." Each way the file breaks
// that is a blocking finding of check 14. The file is returned whatever
// happens, with its bytes, so that check 14 can compare it with the base.
//
// The file parses when it is in its fixed form (signed.ReadTicket) and its
// envelope is a well-formed ticket (signing.WellFormedTicket), as a host
// requires of every ticket in a bundle (C2, Approval ticket).
func ticketFile(r *Report, path, id string, data []byte) TicketFile {
	tf := TicketFile{Pos: Pos{File: path}, ID: id, Data: data}
	e, err := signed.ReadTicket(data)
	if err != nil {
		r.Block(14, tf.Pos, "the ticket file does not parse or is not in its fixed form: %s", Quote(err.Error()))
		return tf
	}
	tf.Envelope = e
	t, err := signing.WellFormedTicket(e)
	if err != nil {
		r.Block(14, tf.Pos, "the ticket does not obey its table in C2: %s", Quote(err.Error()))
		return tf
	}
	tf.Ticket = t
	if t.ApprovalID != id {
		r.Block(14, tf.Pos, "the file is named %s, and its ticket's approval_id is %s: a ticket file's name is its approval_id", Quote(id+".json"), Quote(t.ApprovalID))
	}
	return tf
}

// revoked reads approvals/revoked. C1, "approvals/": "one line per revoked
// ticket, holding its approval_id, sorted. The tool writes it". It is a line
// file that only a tool writes, so, as in retired-ids, a blank line or a
// comment is not allowed: every line is an approval id (check 1). The lines
// are sorted, and so strictly increasing, with no duplicates (check 10, which
// holds the file to the rules under "approvals/").
func revoked(r *Report, path string, data []byte) ([]Value[string], bool) {
	ls, ok := lines(r, path, data)
	if !ok {
		return nil, false
	}
	var out []Value[string]
	ok = true
	for _, l := range ls {
		at := Pos{File: path, Line: l.n, Column: 1}
		if err := signing.ValidApprovalID(l.text); err != nil {
			r.Block(1, at, "%s is not an approval id: each line of approvals/revoked is one approval id, apr- and 26 characters, with no blank lines or comments", Quote(l.text))
			ok = false
			continue
		}
		if n := len(out); n > 0 && l.text <= out[n-1].V {
			r.Block(10, at, "%s comes after %s on line %d: the lines of approvals/revoked are sorted, with no duplicates", Quote(l.text), Quote(out[n-1].V), out[n-1].Line)
			ok = false
			continue
		}
		out = append(out, Value[string]{Pos: at, V: l.text})
	}
	return out, ok
}
