// Package authkeys is the SSH key lookup behind bunkhouse-authorized-keys, the
// sshd AuthorizedKeysCommand for Bunkhouse accounts (C4, "The key lookup").
//
// sshd runs the lookup at least twice per login, so start-up time is the
// budget. This package may import the standard library, the packages below
// it and internal/version, and nothing else; internal/fence checks that.
// Within the standard library, import as little as will do, because a Go
// program initialises every package linked into it before main runs (spike
// S7).
//
// sshd reads every line on standard output as a candidate key and takes a
// non-zero exit to mean no keys. Failing closed is therefore printing nothing
// and exiting non-zero. The login name comes from sshd and is chosen by
// whoever is connecting, so it is checked before it is used.
package authkeys

import (
	"errors"
	"io"
	"time"

	"bunkhouse.io/internal/authkeys/internal/name"
	"bunkhouse.io/internal/authkeys/keyfile"
	"bunkhouse.io/internal/authkeys/rootfile"
	"bunkhouse.io/internal/authkeys/table"
)

// lookup is the key lookup with the things it reads from the host. The
// program uses system. Tests make their own, with files they own and a
// clock they set; nothing outside Go code can change any of these.
type lookup struct {
	keysDir   string
	tablePath string
	owner     uint32 // the UID every file must belong to
	now       func() time.Time
}

var system = lookup{
	keysDir:   keyfile.Dir,
	tablePath: table.Path,
	owner:     rootfile.RootUID,
	now:       time.Now,
}

// Main is the whole program. args is the command line after the program
// name, which sshd fills with the login name and the UID it resolved for it
// (%u %U). The accepted keys go to stdout, in one write, and the result is
// 0. Otherwise nothing is written anywhere and the result is 1.
//
// It is silent on failure, on stderr too: failing closed is no output on
// either stream and a non-zero exit, and sshd discards the command's stderr
// outside debug logging anyway. The reason a lookup failed is what keys
// returns; a way for an operator to ask for it belongs in `bunkhouse status`
// later, not here.
func Main(args []string, stdout io.Writer) int {
	return system.main(args, stdout)
}

func (l lookup) main(args []string, stdout io.Writer) int {
	out, err := l.keys(args)
	if err != nil {
		return 1
	}
	if _, err := stdout.Write(out); err != nil {
		return 1
	}
	return 0
}

// keys makes the six checks of C4, "The key lookup", in order, and returns
// the lines to print only if every one passes. Otherwise its error names the
// check that failed.
func (l lookup) keys(args []string) ([]byte, error) {
	// 1. "There are exactly two arguments. The first is an account name by
	// its pattern. The second is a number, with no sign and no leading
	// zero, from 10000 to 39999." The name is checked before it becomes
	// part of a path.
	if len(args) != 2 {
		return nil, errors.New("check 1: not exactly two arguments")
	}
	login := args[0]
	if !name.Account(login) {
		return nil, errors.New("check 1: the login name is not an account name")
	}
	uid, ok := keyfile.ParseUID(args[1])
	if !ok {
		return nil, errors.New("check 1: the UID is not a number from 10000 to 39999")
	}

	// 2. "The keys file for that name passes the rules for both kinds of
	// file."
	b, err := rootfile.Read(l.keysDir+"/"+login, keyfile.MaxSize, l.owner)
	if err != nil {
		return nil, errors.New("check 2: keys file: " + err.Error())
	}

	// 3. "The file has exactly the form above. Its account is the first
	// argument and its uid is the second."
	f, err := keyfile.Parse(b)
	if err != nil {
		return nil, errors.New("check 3: " + err.Error())
	}
	if f.Account != login || f.UID != uid {
		return nil, errors.New("check 3: the keys file is for another account or UID")
	}

	// 4. "The wall clock is earlier than the deadline." The deadline is a
	// whole second, so the clock is earlier exactly when its whole seconds
	// are.
	if l.now().Unix() >= f.Deadline {
		return nil, errors.New("check 4: the deadline has passed")
	}

	// 5. "Every key is of an allowed type, its base64 encodes back to
	// itself, and the type named inside its binary form is the type in
	// front." Each line printed is the key rendered from its parsed form:
	// "the type, one space and the base64, with no options and no comment".
	var out []byte
	for _, k := range f.Keys {
		rendered, err := keyfile.CheckKey(k)
		if err != nil {
			return nil, errors.New("check 5: " + err.Error())
		}
		out = append(out, rendered...)
		out = append(out, '\n')
	}

	// 6. "The table passes its checks. It has an account record with this
	// name and this UID, and the record's login is 1. Its group
	// bunkhouse-people has GID 40000 and lists the name."
	tb, err := rootfile.Read(l.tablePath, table.MaxSize, l.owner)
	if err != nil {
		return nil, errors.New("check 6: table: " + err.Error())
	}
	// table.Parse checks the whole table, and that it is exactly what the
	// writer makes of its content: about 19 ms for 10,000 accounts. Should
	// that become too slow for a lookup that sshd runs twice per login, the
	// cheaper check goes here: the header, size, checksum and structure
	// first, and the full writer-form check only for the records this
	// lookup touches.
	t, err := table.Parse(tb)
	if err != nil {
		return nil, errors.New("check 6: " + err.Error())
	}
	a, ok, err := t.AccountByName(login)
	switch {
	case err != nil:
		return nil, errors.New("check 6: " + err.Error())
	case !ok:
		return nil, errors.New("check 6: the table has no such account")
	case a.UID != uid:
		return nil, errors.New("check 6: the table gives the account another UID")
	case !a.Login:
		return nil, errors.New("check 6: the table gives the account no login on this host")
	}
	people, ok, err := t.GroupByName(table.PeopleGroup)
	switch {
	case err != nil:
		return nil, errors.New("check 6: " + err.Error())
	case !ok || people.GID != table.PeopleGID || !listed(people.Members, login):
		return nil, errors.New("check 6: the table's bunkhouse-people does not list the account")
	}
	return out, nil
}

// listed reports whether name is among the members, which are sorted.
func listed(members []string, name string) bool {
	lo, hi := 0, len(members)
	for lo < hi {
		mid := lo + (hi-lo)/2
		switch {
		case members[mid] == name:
			return true
		case members[mid] < name:
			lo = mid + 1
		default:
			hi = mid
		}
	}
	return false
}
