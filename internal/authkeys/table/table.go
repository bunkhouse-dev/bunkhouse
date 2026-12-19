// Package table writes and reads the table of C4, "The table": every account
// and group a host serves, in the binary form that the lookup module
// libnss_bunkhouse.so.2 and the key lookup read.
//
// Write is the agent's writer. Parse is the Go reader, which the key lookup
// uses. Parse refuses every file that Write would not have written from the
// same content, so whatever it accepts follows every rule of C4.
package table

import (
	"cmp"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"bunkhouse.io/internal/authkeys/internal/name"
)

// Path is where the table lives (C4, "Rules for both kinds of file").
const Path = "/var/lib/bunkhouse/nss/table"

// Dir is the directory that holds it, and Name its name there.
const (
	Dir  = "/var/lib/bunkhouse/nss"
	Name = "table"
)

// MaxSize is the largest table: 64 MiB.
const MaxSize = 64 << 20

// Version is the version of the layout this package writes and reads. C4,
// "Versions": "A reader accepts exactly the versions it was built for."
const Version = 1

// The built-in group that every host serves (C1, "Names and IDs").
const (
	PeopleGroup = "bunkhouse-people"
	PeopleGID   = 40000
)

// The ranges of IDs the table may hold (C1, "Names and IDs"). An account's
// UID is that of a person, a service account or an admin account. A GID is
// a private group's, which is its account's UID, or a built-in or managed
// group's.
const (
	minUID = 10000
	maxUID = 39999
	minGID = 10000
	maxGID = 59999
)

// Sizes in bytes, from "Layout".
const (
	headerSize  = 32
	accountSize = 4 * 9
	groupSize   = 4 * 4
)

var magic = [8]byte{'B', 'H', 'N', 'S', 'S', 'T', 'B', 'L'}

// The values of an account record's login field.
const (
	loginYes = 1
	loginNo  = 2
)

// Account is an account record.
type Account struct {
	Name  string
	UID   uint32
	GID   uint32 // the primary group
	Gecos string // the display name
	Home  string
	Shell string
	// Login is true when the account may have accepted keys on this host:
	// login 1. A locked entry, and an account with no login on this host,
	// have login 2.
	Login bool
	// Groups holds the GID of every group that lists the account as a
	// member, in increasing order. Write works it out from the groups; it
	// refuses an account whose Groups is not empty and differs.
	Groups []uint32
}

// Group is a group record.
type Group struct {
	Name    string
	GID     uint32
	Members []string // account names; Write sorts them
}

// Write returns the table that holds accounts and groups, in the one form C4
// allows for that content ("The same content gives the same bytes"). It sorts
// the records and the members itself, and refuses content that breaks any
// rule of "What the writer guarantees" or that a reader would refuse.
func Write(accounts []Account, groups []Group) ([]byte, error) {
	accounts = slices.Clone(accounts)
	slices.SortFunc(accounts, func(a, b Account) int { return strings.Compare(a.Name, b.Name) })
	groups = slices.Clone(groups)
	for i := range groups {
		groups[i].Members = slices.Clone(groups[i].Members)
		slices.Sort(groups[i].Members)
	}
	slices.SortFunc(groups, func(a, b Group) int { return strings.Compare(a.Name, b.Name) })

	lists, err := validate(accounts, groups)
	if err != nil {
		return nil, err
	}
	return encode(accounts, groups, lists)
}

// validate checks content that is already sorted, and returns each
// account's list of groups as the memberships give it.
func validate(accounts []Account, groups []Group) ([][]uint32, error) {
	byName := make(map[string]int, len(accounts))
	uids := make(map[uint32]bool, len(accounts))
	for i, a := range accounts {
		switch {
		case !name.Account(a.Name):
			return nil, errors.New("table: account name " + quote(a.Name) + " does not follow its pattern")
		case i > 0 && accounts[i-1].Name >= a.Name:
			return nil, errors.New("table: two accounts named " + quote(a.Name))
		case a.UID < minUID || a.UID > maxUID:
			return nil, errors.New("table: account " + a.Name + " has UID " + itoa(a.UID) + ", outside 10000-39999")
		case uids[a.UID]:
			return nil, errors.New("table: two accounts with UID " + itoa(a.UID))
		case a.GID < minGID || a.GID > maxGID:
			return nil, errors.New("table: account " + a.Name + " has primary GID " + itoa(a.GID) + ", outside 10000-59999")
		case !gecos(a.Gecos):
			return nil, errors.New("table: account " + a.Name + " has a display name that breaks the gecos rule of C2")
		case !path(a.Home):
			return nil, errors.New("table: account " + a.Name + " has a home that is not an absolute path in printable ASCII with no ':'")
		case !path(a.Shell):
			return nil, errors.New("table: account " + a.Name + " has a shell that is not an absolute path in printable ASCII with no ':'")
		}
		byName[a.Name] = i
		uids[a.UID] = true
	}

	lists := make([][]uint32, len(accounts))
	gids := make(map[uint32]bool, len(groups))
	people := -1
	for i, g := range groups {
		switch {
		case !name.Group(g.Name):
			return nil, errors.New("table: group name " + quote(g.Name) + " does not follow its pattern")
		case i > 0 && groups[i-1].Name >= g.Name:
			return nil, errors.New("table: two groups named " + quote(g.Name))
		case g.GID < minGID || g.GID > maxGID:
			return nil, errors.New("table: group " + g.Name + " has GID " + itoa(g.GID) + ", outside 10000-59999")
		case gids[g.GID]:
			return nil, errors.New("table: two groups with GID " + itoa(g.GID))
		case (g.Name == PeopleGroup) != (g.GID == PeopleGID):
			return nil, errors.New("table: " + PeopleGroup + " must have GID 40000, and no other group may")
		}
		gids[g.GID] = true
		if g.Name == PeopleGroup {
			people = i
		}
		if a, ok := byName[g.Name]; ok && accounts[a].GID == g.GID && len(g.Members) > 0 {
			return nil, errors.New("table: " + g.Name + " is a private group and lists members")
		}
		for j, m := range g.Members {
			if j > 0 && g.Members[j-1] >= m {
				return nil, errors.New("table: group " + g.Name + " lists " + quote(m) + " twice")
			}
			a, ok := byName[m]
			if !ok {
				return nil, errors.New("table: group " + g.Name + " lists " + quote(m) + ", which is not an account in the table")
			}
			lists[a] = append(lists[a], g.GID)
		}
	}

	// C1, "Names and IDs": bunkhouse-people "holds every Bunkhouse account on
	// that host".
	if len(accounts) > 0 && (people < 0 || len(groups[people].Members) != len(accounts)) {
		return nil, errors.New("table: " + PeopleGroup + " does not list every account")
	}

	for i, a := range accounts {
		slices.Sort(lists[i])
		if len(a.Groups) > 0 && !slices.Equal(a.Groups, lists[i]) {
			return nil, errors.New("table: account " + a.Name + " has a list of groups that differs from the groups that list it")
		}
	}
	return lists, nil
}

// encode lays out validated content as "Layout" and "What the writer
// guarantees" give it.
func encode(accounts []Account, groups []Group, lists [][]uint32) ([]byte, error) {
	// "The pool holds each distinct string once, in the order in which the
	// records first use it: for each account record in turn its name,
	// display name, home and shell, and then for each group record its
	// name."
	var pool []byte
	offset := make(map[string]uint32)
	intern := func(s string) uint32 {
		if o, ok := offset[s]; ok {
			return o
		}
		o := uint32(len(pool))
		pool = append(pool, s...)
		pool = append(pool, 0)
		offset[s] = o
		return o
	}
	type accountStrings struct{ name, gecos, home, shell uint32 }
	as := make([]accountStrings, len(accounts))
	for i, a := range accounts {
		as[i] = accountStrings{intern(a.Name), intern(a.Gecos), intern(a.Home), intern(a.Shell)}
	}
	gs := make([]uint32, len(groups))
	for i, g := range groups {
		gs[i] = intern(g.Name)
	}
	// "String pool: the rest, at least 1". With no strings it is one zero
	// byte.
	if len(pool) == 0 {
		pool = []byte{0}
	}

	// "The lists section holds each account's list in the order of the
	// account records, and then each group's list in the order of the group
	// records. An empty list has both of its numbers zero."
	var entries []uint32
	place := func(n int) (at, count uint32) {
		if n == 0 {
			return 0, 0
		}
		return uint32(len(entries)), uint32(n)
	}

	size := uint64(headerSize) + uint64(accountSize+4)*uint64(len(accounts)) + uint64(groupSize+4)*uint64(len(groups))
	for _, l := range lists {
		size += 4 * uint64(len(l))
	}
	for _, g := range groups {
		size += 4 * uint64(len(g.Members))
	}
	size += uint64(len(pool))
	if size > MaxSize {
		return nil, errors.New("table: " + strconv.FormatUint(size, 10) + " bytes, larger than the limit of 64 MiB")
	}

	out := make([]byte, headerSize, size)
	le := binary.LittleEndian
	for i, a := range accounts {
		login := uint32(loginNo)
		if a.Login {
			login = loginYes
		}
		at, count := place(len(lists[i]))
		entries = append(entries, lists[i]...)
		for _, v := range [9]uint32{as[i].name, a.UID, a.GID, as[i].gecos, as[i].home, as[i].shell, login, at, count} {
			out = le.AppendUint32(out, v)
		}
	}
	for _, i := range order(len(accounts), func(i int) uint32 { return accounts[i].UID }) {
		out = le.AppendUint32(out, uint32(i))
	}
	for i, g := range groups {
		at, count := place(len(g.Members))
		for _, m := range g.Members {
			entries = append(entries, offset[m])
		}
		for _, v := range [4]uint32{gs[i], g.GID, at, count} {
			out = le.AppendUint32(out, v)
		}
	}
	for _, i := range order(len(groups), func(i int) uint32 { return groups[i].GID }) {
		out = le.AppendUint32(out, uint32(i))
	}
	for _, e := range entries {
		out = le.AppendUint32(out, e)
	}
	out = append(out, pool...)

	copy(out[0:8], magic[:])
	le.PutUint32(out[8:], Version)
	le.PutUint32(out[12:], uint32(len(out)))
	le.PutUint32(out[20:], uint32(len(accounts)))
	le.PutUint32(out[24:], uint32(len(groups)))
	le.PutUint32(out[28:], uint32(len(entries)))
	le.PutUint32(out[16:], crc32.ChecksumIEEE(out)) // the checksum field is still zero
	return out, nil
}

// order returns 0..n-1 sorted by key.
func order(n int, key func(int) uint32) []int {
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	slices.SortFunc(idx, func(a, b int) int { return cmp.Compare(key(a), key(b)) })
	return idx
}

// gecos reports whether s follows the gecos rule of C2, "Value rules": "1 to
// 128 bytes of UTF-8 with no ':', no control character (U+0000 to U+001F,
// U+007F to U+009F), neither of the separators U+2028 and U+2029, and no
// character that changes the direction of text (U+202A to U+202E, U+2066 to
// U+2069)".
func gecos(s string) bool {
	if len(s) < 1 || len(s) > 128 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		switch {
		case r == ':',
			r <= 0x1f,
			0x7f <= r && r <= 0x9f,
			r == 0x2028 || r == 0x2029,
			0x202a <= r && r <= 0x202e,
			0x2066 <= r && r <= 0x2069:
			return false
		}
	}
	return true
}

// path reports whether s is "an absolute path in printable ASCII with no
// ':'" (C4, "What the writer guarantees").
func path(s string) bool {
	if len(s) == 0 || s[0] != '/' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e || s[i] == ':' {
			return false
		}
	}
	return true
}

func itoa(n uint32) string { return strconv.FormatUint(uint64(n), 10) }

// quote returns s quoted and cut short, for an error message.
func quote(s string) string {
	const most = 64
	if len(s) > most {
		return strconv.QuoteToASCII(s[:most]) + "..."
	}
	return strconv.QuoteToASCII(s)
}
