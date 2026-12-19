package outer

import (
	"fmt"
	"strconv"
)

// Outcome is one of the three outcomes of a failure under "Reject, drop or
// skip" in C2.
type Outcome int

// The outcomes. C2: "Every failure has one of three outcomes."
const (
	// Reject: the bundle is rejected and nothing changes.
	Reject Outcome = iota + 1

	// Drop: the item is dropped and the rest of the bundle applies.
	Drop

	// Skip: the identity is skipped and the rest of the bundle applies.
	Skip
)

func (o Outcome) String() string {
	switch o {
	case Reject:
		return "reject"
	case Drop:
		return "drop"
	case Skip:
		return "skip"
	}
	return fmt.Sprintf("Outcome(%d)", int(o))
}

// Error is a failure of the outer payload, with its outcome and where in the
// payload it is.
//
// Every failure this package finds is a Reject. C2's table puts every broken
// rule of the outer table, every limit, every value rule, a malformed
// approvals element, tickets out of order, a sops value that is not base64 or
// is over its limit, and an admin_dotfiles entry that does not hash to its
// hash, under Reject. The drops and skips need what this package does not
// have, so their code returns them:
//
//   - Drop: a well-formed ticket that fails rule 1 or 2 of "Approval ticket"
//     needs the head; a secret that fails a delivery rule needs the host's key
//     and the snapshot; an admin account's dotfiles that lack the content of
//     one file need the snapshot's list.
//   - Skip: an entry that contradicts the host's bindings or clashes with a
//     local account or group (R9) needs the host's state.
type Error struct {
	Outcome Outcome

	// Path says where the failure is, such as "accounts[3].keys[1]", or ""
	// for the payload as a whole.
	Path string

	Err error
}

func (e *Error) Error() string {
	if e.Path == "" {
		return fmt.Sprintf("outer payload: %s: %v", e.Outcome, e.Err)
	}
	return fmt.Sprintf("outer payload: %s: %s: %v", e.Outcome, e.Path, e.Err)
}

func (e *Error) Unwrap() error { return e.Err }

// reject returns the Error that rejects the bundle for a failure at path.
func reject(path string, format string, args ...any) *Error {
	return &Error{Outcome: Reject, Path: path, Err: fmt.Errorf(format, args...)}
}

// rejectErr is reject for an error that already says what is wrong.
func rejectErr(path string, err error) *Error {
	return &Error{Outcome: Reject, Path: path, Err: err}
}

// quote returns s for an error message: quoted, so that bytes the payload's
// author chose cannot forge a log line, and cut short, so that a long string
// does not make a long message.
func quote(s string) string {
	const most = 64
	if len(s) > most {
		return strconv.QuoteToASCII(s[:most]) + "..."
	}
	return strconv.QuoteToASCII(s)
}
