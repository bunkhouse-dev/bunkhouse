package outer

import (
	"bytes"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/signing"
)

// largeOrganisation builds the outer payload of an organisation of 10,000
// people: the largest a team would plausibly run Bunkhouse for.
//
//   - 10,000 accounts, each with 2 keys of a mix of the four login types, a
//     gecos and a shell; 3 in 10 with a personal dotfiles repository. The first
//     4,094 have a sub-ID block, because C1's pool has no more (see
//     "Sub-ID blocks" in C1).
//   - 500 groups of 200 members: each person in 10 groups.
//   - 50 tags, half of them delegated: 1,000 logins each, so each person logs
//     in to 5; 200 sudo entries on each delegated tag; 2 local groups of 500.
//   - 200 secrets of 2 KiB, 50 tickets, a snapshot of 256 KiB, 30 dotfiles of
//     4 KiB and 100 admin dotfiles of 2 KiB.
func largeOrganisation(t testing.TB) *Payload {
	const people = 10000
	p := &Payload{
		OrgID:      "org-7f3k2m9xq4",
		Epoch:      1,
		Serial:     4812,
		IssuedAt:   1797500100,
		SourceID:   "a1381420c5e7",
		AdminsHead: signing.HashOf([]byte("head")),
	}
	signatures := func(n int) []signing.AdminSignature {
		var out []signing.AdminSignature
		for i := range n {
			fingerprint := signing.HashOf([]byte{byte(i)})
			out = append(out, signing.AdminSignature{
				Admin:  fmt.Sprintf("admin%d", i),
				Key:    "SHA256:" + signing.EncodeBase64(fingerprint[:])[:43],
				SSHSig: bytes.Repeat([]byte{byte(i)}, 300),
			})
		}
		return out
	}
	p.Privileged = signing.Envelope{Payload: bytes.Repeat([]byte("x"), 256<<10), Signatures: signatures(2)}
	ticket := `{"account":"sarah-admin","admins_head":"sha256:5d0c0f3e8a41152c8789140a1960f46a8d13bbc8b2c66881b19cea9b17687fd8","approval_id":"apr-%026d","domain":"bunkhouse-approval-v1","epoch":1,"expires_at":1797514200,"issued_at":1797499800,"min_policy_serial":18,"org_id":"org-7f3k2m9xq4","reason":"debug OOM on inf-1","target":{"tag":"inference"},"uid":25042}`
	for i := range 50 {
		p.Approvals = append(p.Approvals, signing.Envelope{Payload: fmt.Appendf(nil, ticket, i), Signatures: signatures(1)})
	}

	names := make([]string, people)
	for i := range people {
		names[i] = fmt.Sprintf("user%05d", i)
		var keys []string
		switch i % 4 {
		case 0:
			keys = []string{genEd25519SK(i), genEd25519(i)}
		case 1:
			keys = []string{genECDSA(t, i), genECDSASK(t, i)}
		case 2:
			keys = []string{genECDSASK(t, i), genEd25519SK(i)}
		case 3:
			keys = []string{genECDSA(t, i), genEd25519(i)}
		}
		a := Account{
			Username: names[i],
			UID:      minUID + int64(i),
			Gecos:    fmt.Sprintf("Firstname Lastname-%05d", i),
			Shell:    "/bin/bash",
			Status:   Active,
			Keys:     keys,
		}
		if i < 4094 {
			a.SubIDStart = subIDBase + subIDBlock*int64(i)
		}
		if i%10 < 3 {
			a.Dotfiles = &Repo{URL: "https://git.example.com/" + names[i] + "/dotfiles", Method: MethodChezmoi}
		}
		p.Accounts = append(p.Accounts, a)
	}
	every := func(n, offset int) []string {
		var out []string
		for i := offset % n; i < people; i += n {
			out = append(out, names[i])
		}
		return out
	}
	for g := range 500 {
		p.Groups = append(p.Groups, Group{Name: fmt.Sprintf("group%03d", g), GID: minGID + int64(g), Members: every(50, g)})
	}
	for i := range 50 {
		tag := Tag{
			Name:  fmt.Sprintf("tag%02d", i),
			Login: every(10, i),
			LocalGroups: []LocalGroup{
				{Group: "docker", Members: every(20, i)},
				{Group: "render", Members: every(20, i+1)},
			},
		}
		if i%2 == 0 {
			tag.Delegated = &Delegated{Sudo: every(50, i), Addons: []string{AddonPostgresRoles}}
		}
		p.Tags = append(p.Tags, tag)
	}
	for i := range 200 {
		p.Secrets = append(p.Secrets, Secret{Name: fmt.Sprintf("secret%03d", i), SOPS: bytes.Repeat([]byte{byte(i)}, 2<<10)})
	}
	for i := range 30 {
		p.Dotfiles = append(p.Dotfiles, Dotfile{Path: fmt.Sprintf(".config/f%02d", i), Mode: ModeFile, Content: bytes.Repeat([]byte{byte(i)}, 4<<10)})
	}
	var admin []AdminDotfile
	for i := range 100 {
		content := bytes.Repeat([]byte{byte(i), byte(i >> 8)}, 1<<10)
		admin = append(admin, AdminDotfile{Hash: signing.HashOf(content), Content: content})
	}
	slices.SortFunc(admin, func(a, b AdminDotfile) int { return bytes.Compare(a.Hash[:], b.Hash[:]) })
	p.AdminDotfiles = admin
	return p
}

// countValues counts the values of a payload as C2, Limits, counts them.
func countValues(v signing.Value) int {
	n := 1
	switch v := v.(type) {
	case signing.Array:
		for _, e := range v {
			n += countValues(e)
		}
	case signing.Object:
		for _, m := range v {
			n += countValues(m.Value)
		}
	}
	return n
}

// The payload of a 10,000-person organisation is within every limit and
// round-trips.
func TestLargeOrganisation(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a payload of several MiB")
	}
	b, err := Build(largeOrganisation(t))
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signing.Decode(b, rules)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d bytes, %d values", len(b), countValues(obj))
}

// TestMeasureLargeOrganisation measures the peak memory of Parse on the
// payload of largeOrganisation. It runs only when BUNKHOUSE_OUTER_MEASURE
// names a file: with BUNKHOUSE_OUTER_MEASURE_WRITE=1 it writes the payload
// there, and otherwise it reads the payload from there and parses it, so that
// building the payload does not count towards the peak.
func TestMeasureLargeOrganisation(t *testing.T) {
	path := os.Getenv("BUNKHOUSE_OUTER_MEASURE")
	if path == "" {
		t.Skip("set BUNKHOUSE_OUTER_MEASURE to measure")
	}
	if os.Getenv("BUNKHOUSE_OUTER_MEASURE_WRITE") != "" {
		b, err := Build(largeOrganisation(t))
		if err != nil {
			t.Fatal(err)
		}
		obj, err := signing.Decode(b, rules)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %d bytes, %d values", len(b), countValues(obj))
		return
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	debug.FreeOSMemory()
	// Writing 5 to clear_refs resets the peak resident size of this process.
	if err := os.WriteFile("/proc/self/clear_refs", []byte("5"), 0); err != nil {
		t.Fatal(err)
	}
	before := status(t)
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	start := time.Now()
	p, err := Parse(b)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&m1)
	after := status(t)
	runtime.KeepAlive(p)
	t.Logf("payload %d bytes; parse %v", len(b), elapsed)
	t.Logf("resident before %d KiB, peak during %d KiB: %d KiB more", before["VmRSS"], after["VmHWM"], after["VmHWM"]-before["VmRSS"])
	t.Logf("allocated %d KiB in %d allocations; heap in use after %d KiB", (m1.TotalAlloc-m0.TotalAlloc)>>10, m1.Mallocs-m0.Mallocs, m1.HeapInuse>>10)
}

// status reads the memory lines of /proc/self/status, in KiB.
func status(t *testing.T) map[string]int64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for line := range strings.SplitSeq(string(b), "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok || !strings.HasPrefix(name, "Vm") {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(rest), " kB"), 10, 64)
		if err == nil {
			out[name] = n
		}
	}
	return out
}
