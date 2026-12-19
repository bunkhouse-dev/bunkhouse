package table

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"slices"
	"strings"
	"testing"
)

func TestReadWorkedExample(t *testing.T) {
	tab, err := Parse(example(t))
	if err != nil {
		t.Fatal(err)
	}
	wantSarah := Account{
		Name: "sarah", UID: 10042, GID: 10042, Gecos: "Sarah Chen",
		Home: "/home/sarah", Shell: "/bin/bash", Login: true, Groups: []uint32{40000, 40107},
	}
	for _, lookup := range []func() (Account, bool, error){
		func() (Account, bool, error) { return tab.AccountByName("sarah") },
		func() (Account, bool, error) { return tab.AccountByUID(10042) },
	} {
		a, ok, err := lookup()
		if err != nil || !ok || !equalAccount(a, wantSarah) {
			t.Errorf("account lookup = %+v, %v, %v", a, ok, err)
		}
	}
	for _, missing := range []func() (Account, bool, error){
		func() (Account, bool, error) { return tab.AccountByName("sara") },
		func() (Account, bool, error) { return tab.AccountByName("sarah2") },
		func() (Account, bool, error) { return tab.AccountByName("") },
		func() (Account, bool, error) { return tab.AccountByUID(10043) },
		func() (Account, bool, error) { return tab.AccountByUID(0) },
	} {
		if a, ok, err := missing(); ok || err != nil {
			t.Errorf("lookup of a missing account = %+v, %v, %v", a, ok, err)
		}
	}
	g, ok, err := tab.GroupByGID(40107)
	if err != nil || !ok || g.Name != "ml-research" || !slices.Equal(g.Members, []string{"sarah"}) {
		t.Errorf("GroupByGID(40107) = %+v, %v, %v", g, ok, err)
	}
	g, ok, err = tab.GroupByName("sarah")
	if err != nil || !ok || g.GID != 10042 || len(g.Members) != 0 {
		t.Errorf("GroupByName(sarah) = %+v, %v, %v", g, ok, err)
	}
	if _, ok, err := tab.GroupByName("nobody"); ok || err != nil {
		t.Errorf("GroupByName(nobody) = %v, %v", ok, err)
	}
	if _, ok, err := tab.GroupByGID(40001); ok || err != nil {
		t.Errorf("GroupByGID(40001) = %v, %v", ok, err)
	}
	gids, ok, err := tab.GroupsOf("sarah")
	if err != nil || !ok || !slices.Equal(gids, []uint32{40000, 40107}) {
		t.Errorf("GroupsOf(sarah) = %v, %v, %v", gids, ok, err)
	}
	groups, err := tab.Groups()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, g := range groups {
		names = append(names, g.Name)
	}
	if !slices.Equal(names, []string{"bunkhouse-people", "ml-research", "sarah"}) {
		t.Errorf("Groups in order %v", names)
	}
}

func equalAccount(a, b Account) bool {
	return a.Name == b.Name && a.UID == b.UID && a.GID == b.GID && a.Gecos == b.Gecos &&
		a.Home == b.Home && a.Shell == b.Shell && a.Login == b.Login && slices.Equal(a.Groups, b.Groups)
}

func TestEmptyTable(t *testing.T) {
	b, err := Write(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != headerSize+1 {
		t.Errorf("an empty table is %d bytes, want the header and a pool of one zero byte", len(b))
	}
	tab, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := tab.AccountByName("sarah"); ok || err != nil {
		t.Errorf("AccountByName in an empty table = %v, %v", ok, err)
	}
	if _, ok, err := tab.GroupByGID(40000); ok || err != nil {
		t.Errorf("GroupByGID in an empty table = %v, %v", ok, err)
	}
}

// bigContent is a table of n people, each with a private group, in
// bunkhouse-people, and spread over a few managed groups; every third has no
// login; one is an admin account.
func bigContent(n int) ([]Account, []Group) {
	var accounts []Account
	people := Group{Name: PeopleGroup, GID: PeopleGID}
	managed := []Group{{Name: "ml-research", GID: 40107}, {Name: "gpu", GID: 40100}, {Name: "empty", GID: 40200}}
	groups := []Group{}
	for i := range n {
		name := fmt.Sprintf("u%03d", (i*7919)%n) // not in order of UID
		uid := uint32(10000 + i)
		accounts = append(accounts, Account{
			Name: name, UID: uid, GID: uid, Gecos: "Person " + name,
			Home: "/home/" + name, Shell: "/bin/bash", Login: i%3 != 0,
		})
		groups = append(groups, Group{Name: name, GID: uid})
		people.Members = append(people.Members, name)
		managed[i%2].Members = append(managed[i%2].Members, name)
	}
	accounts = append(accounts, Account{
		Name: "u000-admin", UID: 25000, GID: 25000, Gecos: "Person u000 (admin)",
		Home: "/home/u000-admin", Shell: "/usr/sbin/nologin", Login: true,
	})
	groups = append(groups, Group{Name: "u000-admin", GID: 25000})
	people.Members = append(people.Members, "u000-admin")
	return accounts, append(append(groups, people), managed...)
}

func TestRoundTrip(t *testing.T) {
	accounts, groups := bigContent(50)
	b, err := Write(accounts, groups)
	if err != nil {
		t.Fatal(err)
	}
	// Writing again from the records in another order gives the same bytes.
	slices.Reverse(accounts)
	slices.Reverse(groups)
	again, err := Write(accounts, groups)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, again) {
		t.Error("the same content in another order gives other bytes")
	}

	tab, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	all, err := tab.Accounts()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != len(accounts) {
		t.Fatalf("Accounts returned %d, want %d", len(all), len(accounts))
	}
	for i, a := range all {
		if i > 0 && all[i-1].Name >= a.Name {
			t.Errorf("Accounts not in order of name at %d", i)
		}
		byName, ok, err := tab.AccountByName(a.Name)
		if err != nil || !ok || !equalAccount(byName, a) {
			t.Errorf("AccountByName(%s) = %+v, %v, %v", a.Name, byName, ok, err)
		}
		byUID, ok, err := tab.AccountByUID(a.UID)
		if err != nil || !ok || !equalAccount(byUID, a) {
			t.Errorf("AccountByUID(%d) = %+v, %v, %v", a.UID, byUID, ok, err)
		}
		if !slices.Contains(a.Groups, PeopleGID) {
			t.Errorf("%s is not in %s", a.Name, PeopleGroup)
		}
	}
	allGroups, err := tab.Groups()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range allGroups {
		byGID, ok, err := tab.GroupByGID(g.GID)
		if err != nil || !ok || byGID.Name != g.Name || !slices.Equal(byGID.Members, g.Members) {
			t.Errorf("GroupByGID(%d) = %+v, %v, %v", g.GID, byGID, ok, err)
		}
		byName, ok, err := tab.GroupByName(g.Name)
		if err != nil || !ok || byName.GID != g.GID {
			t.Errorf("GroupByName(%s) = %+v, %v, %v", g.Name, byName, ok, err)
		}
	}
}

// fix sets the size and checksum in the header of b to what its bytes give,
// so that a test can change one thing and have only that refused.
func fix(b []byte) []byte {
	binary.LittleEndian.PutUint32(b[12:], uint32(len(b)))
	binary.LittleEndian.PutUint32(b[16:], 0)
	binary.LittleEndian.PutUint32(b[16:], crc32.ChecksumIEEE(b))
	return b
}

func put(b []byte, off int, v uint32) []byte {
	binary.LittleEndian.PutUint32(b[off:], v)
	return b
}

// twoAccounts is a good table with two accounts, for the faults that need
// more than one record.
func twoAccounts(t testing.TB) []byte {
	a, g := exampleContent()
	a = append(a, Account{Name: "tim", UID: 10050, GID: 10050, Gecos: "Tim", Home: "/home/tim", Shell: "/bin/sh"})
	g[2].Members = append(g[2].Members, "tim")
	g = append(g, Group{Name: "tim", GID: 10050})
	b, err := Write(a, g)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// One test for each rule of C4 a reader checks, each by changing one thing
// in a good file. Offsets are those of the worked example: the account
// record at 0x20, the UID index at 0x44, the group records at 0x48, the GID
// index at 0x78, the lists at 0x84 and the pool at 0x94.
func TestParseRefuses(t *testing.T) {
	tests := []struct {
		name   string
		change func(b []byte) []byte
		want   string
	}{
		{"cut short by one byte", func(b []byte) []byte { return b[:len(b)-1] }, "another size"},
		{"cut short and the size fixed", func(b []byte) []byte { return fix(b[:len(b)-1]) }, ""},
		{"cut to the header", func(b []byte) []byte { return fix(b[:headerSize]) }, "no room"},
		{"shorter than a header", func(b []byte) []byte { return b[:31] }, "shorter than its header"},
		{"empty", func(b []byte) []byte { return nil }, "shorter than its header"},
		{"one byte added", func(b []byte) []byte { return fix(append(b, 0)) }, "laid out"},
		{"wrong magic", func(b []byte) []byte { b[0] = 'b'; return fix(b) }, "not a table"},
		{"version 2", func(b []byte) []byte { return fix(put(b, 8, 2)) }, "version 2"},
		{"version 0", func(b []byte) []byte { return fix(put(b, 8, 0)) }, "version 0"},
		{"wrong checksum", func(b []byte) []byte { b[0x94] = 'S'; return b }, "checksum"},
		{"wrong checksum field", func(b []byte) []byte { b[16]++; return b }, "checksum"},
		{"a size field that is off by one", func(b []byte) []byte { return put(b, 12, 217) }, "another size"},
		{"counts that leave no room for the pool", func(b []byte) []byte { return fix(put(b, 28, 40)) }, "no room"},
		{"counts that would wrap around in 32 bits", func(b []byte) []byte { return fix(put(b, 20, 0x6666667)) }, "no room"},
		{"huge counts", func(b []byte) []byte { return fix(put(put(put(b, 20, ^uint32(0)), 24, ^uint32(0)), 28, ^uint32(0))) }, "no room"},
		{"one list entry fewer than the lists hold", func(b []byte) []byte { return fix(put(b, 28, 3)) }, ""},
		{"a group fewer", func(b []byte) []byte { return fix(put(b, 24, 2)) }, ""},
		{"a UID index entry out of range", func(b []byte) []byte { return fix(put(b, 0x44, 1)) }, "UID index names a record"},
		{"a GID index entry out of range", func(b []byte) []byte { return fix(put(b, 0x78, 3)) }, "GID index names a record"},
		{"a GID index out of order", func(b []byte) []byte { return fix(put(put(b, 0x78, 0), 0x7c, 2)) }, "GID index is not in increasing order"},
		{"an account list past its section", func(b []byte) []byte { return fix(put(b, 0x40, 5)) }, "runs past the lists section"},
		{"an account list that starts past its section", func(b []byte) []byte { return fix(put(b, 0x3c, 3)) }, "runs past the lists section"},
		{"a group list past its section", func(b []byte) []byte { return fix(put(b, 0x54, 4)) }, "runs past the lists section"},
		{"a list position that wraps around", func(b []byte) []byte { return fix(put(b, 0x3c, ^uint32(0))) }, "runs past the lists section"},
		{"an account name offset outside the pool", func(b []byte) []byte { return fix(put(b, 0x20, 68)) }, "outside the pool"},
		{"a member offset outside the pool", func(b []byte) []byte { return fix(put(b, 0x8c, 0xffffffff)) }, "outside the pool"},
		{"a pool that does not end in zero", func(b []byte) []byte { b[len(b)-1] = 'h'; return fix(b) }, "does not end in a zero byte"},
		{"login 0", func(b []byte) []byte { return fix(put(b, 0x38, 0)) }, "login 0"},
		{"login 3", func(b []byte) []byte { return fix(put(b, 0x38, 3)) }, "login 3"},
		{"an account name offset into the middle of a string", func(b []byte) []byte { return fix(put(b, 0x20, 1)) }, ""},
		{"a member that is not an account", func(b []byte) []byte { return fix(put(b, 0x90, 0x06)) }, ""},
		{"an account's list that disagrees with the groups", func(b []byte) []byte { return fix(put(b, 0x88, 40108)) }, ""},
		{"groups out of order", func(b []byte) []byte {
			// Swap the first two group records and the GID index with them.
			// Their names are then used in another order than the pool's.
			r := slices.Clone(b[0x48:0x58])
			copy(b[0x48:], b[0x58:0x68])
			copy(b[0x58:], r)
			return fix(put(put(b, 0x7c, 1), 0x80, 0))
		}, "string pool is not laid out"},
		{"a home that is not absolute", func(b []byte) []byte { b[0x94+17] = 'h'; return fix(b) }, "home"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := tt.change(example(t))
			tab, err := Parse(b)
			if err == nil {
				t.Fatalf("Parse accepted it: %+v", tab)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Parse error %q, want one about %q", err, tt.want)
			}
		})
	}
}

// The faults that need two accounts. In this table the account records are
// at 0x20 (sarah) and 0x44 (tim), the UID index at 0x68.
func TestParseRefusesTwoAccounts(t *testing.T) {
	if _, err := Parse(twoAccounts(t)); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		change func(b []byte) []byte
		want   string
	}{
		{"accounts out of order", func(b []byte) []byte {
			r := slices.Clone(b[0x20:0x44])
			copy(b[0x20:], b[0x44:0x68])
			copy(b[0x44:], r)
			return fix(put(put(b, 0x68, 1), 0x6c, 0))
		}, "string pool is not laid out"},
		{"a duplicate UID", func(b []byte) []byte { return fix(put(b, 0x44+4, 10042)) }, "UID index is not in increasing order"},
		{"a UID index out of order", func(b []byte) []byte { return fix(put(put(b, 0x68, 1), 0x6c, 0)) }, "UID index is not in increasing order"},
		{"a UID index that names one record twice", func(b []byte) []byte { return fix(put(b, 0x6c, 0)) }, "UID index is not in increasing order"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(tt.change(twoAccounts(t)))
			if err == nil {
				t.Fatal("Parse accepted it")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Parse error %q, want one about %q", err, tt.want)
			}
		})
	}
}

func TestParseRefusesTooLarge(t *testing.T) {
	b := make([]byte, MaxSize+1)
	if _, err := Parse(b); err == nil || !strings.Contains(err.Error(), "64 MiB") {
		t.Errorf("Parse of MaxSize+1 bytes: %v", err)
	}
}
