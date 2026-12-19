package signing_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// Each test below is one rule of "Admins chain" or "Pinning" in C2, or one of
// their examples. A failing chain is the chain that passes with one thing
// changed.

// headClock is a clock at which no head of the tests is dated ahead.
const headClock = created5

// checkErr fails unless err is want, or nil when want is nil, and checks the
// message of an error.
func checkErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if want == nil {
		if err != nil {
			t.Errorf("%s: got %v, want no error", what, err)
		}
		return
	}
	if !errors.Is(err, want) {
		t.Errorf("%s: got %v, want %v", what, err, want)
	}
	if err != nil {
		checkMessage(t, err)
	}
}

// walkBoth walks a chain as a tool does and as a host pinned at version 1
// with no retired keys does, and wants the same outcome from both.
func walkBoth(t *testing.T, b built, want error) {
	t.Helper()
	records, err := signing.ToolWalk(b.envelopes, headClock)
	checkErr(t, "ToolWalk", err, want)
	if (err == nil) != (records != nil) {
		t.Errorf("ToolWalk: records %v with the error %v", records, err)
	}
	head, _, err := signing.HostWalk(b.envelopes, pinOf(b.records[0]), signing.RetiredKeys{}, headClock)
	checkErr(t, "HostWalk", err, want)
	if (err == nil) != (head != nil) {
		t.Errorf("HostWalk: head %v with the error %v", head, err)
	}
}

// The chain that passes, through both walks. Each walk returns its head as
// it parsed it, and ToolWalk every record.
func TestChainPasses(t *testing.T) {
	for _, versions := range []int{1, 2, 3, 4, 5} {
		b := build(t, chainSpec{versions: versions})
		records, err := signing.ToolWalk(b.envelopes, headClock)
		if err != nil {
			t.Fatalf("%d versions: ToolWalk: %v", versions, err)
		}
		if len(records) != versions {
			t.Fatalf("ToolWalk returned %d records of %d", len(records), versions)
		}
		for i, r := range records {
			if describe(r.AdminsRecord) != describe(b.records[i]) || string(r.Payload) != string(b.envelopes[i].Payload) || len(r.Signatures) != len(b.envelopes[i].Signatures) {
				t.Errorf("ToolWalk: version %d differs from what was built", i+1)
			}
		}
		head, retired, err := signing.HostWalk(b.envelopes, pinOf(b.records[0]), signing.RetiredKeys{}, headClock)
		if err != nil {
			t.Fatalf("%d versions: HostWalk: %v", versions, err)
		}
		if head.Hash != b.records[versions-1].Hash {
			t.Errorf("HostWalk: the head is version %d", head.Version)
		}
		// Version 3 leaves build-2026-09 out, and version 4 build-2026-12.
		want := map[int][]string{1: nil, 2: nil, 3: {"build-2026-09"}, 4: {"build-2026-09", "build-2026-12"}, 5: {"build-2026-09", "build-2026-12"}}[versions]
		if got := retired.IDs(); !slices.Equal(got, want) || len(retired.Keys()) != len(want) {
			t.Errorf("%d versions: retired ids %q and %d keys, want %q", versions, got, len(retired.Keys()), want)
		}
	}
}

// Limits: "Records in admins_chain: 1 to 1,024".
func TestChainLength(t *testing.T) {
	b := build(t, chainSpec{})
	for _, n := range []int{0, signing.MaxChainRecords + 1} {
		chain := make([]signing.Envelope, n)
		_, err := signing.ToolWalk(chain, headClock)
		checkErr(t, "ToolWalk", err, signing.ErrChainLength)
		_, _, err = signing.HostWalk(chain, pinOf(b.records[0]), signing.RetiredKeys{}, headClock)
		checkErr(t, "HostWalk", err, signing.ErrChainLength)
	}
	// 1,024 records are within the limit: the host finds its pinned record
	// at the end of them, and ignores what is before it.
	chain := append(make([]signing.Envelope, signing.MaxChainRecords-1), b.envelopes[2])
	if _, _, err := signing.HostWalk(chain, pinOf(b.records[2]), signing.RetiredKeys{}, headClock); err != nil {
		t.Errorf("1,024 records: %v", err)
	}
}

// "Version 1 is signed by quorum.admins of its own admins."
func TestChainGenesis(t *testing.T) {
	stranger := newPerson(t, "sam", "sk-ssh-ed25519@openssh.com")
	for _, c := range []struct {
		name string
		spec chainSpec
	}{
		{"version 1 unsigned", chainSpec{signers: func(v int, usual []person) []person {
			if v == 1 {
				return nil
			}
			return usual
		}}},
		{"version 1 signed by someone it does not list", chainSpec{signers: func(v int, usual []person) []person {
			if v == 1 {
				return []person{stranger}
			}
			return usual
		}}},
		{"version 1 with a quorum.admins of 2, signed by one", chainSpec{
			edit: func(v int, r *signing.AdminsRecord) {
				if v == 1 {
					r.Admins = []signing.Admin{priya(t).Entry(), tim(t).Entry()}
					r.Quorum.Admins = 2
				}
			},
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := signing.ToolWalk(build(t, c.spec).envelopes, headClock)
			checkErr(t, "ToolWalk", err, signing.ErrGenesis)
		})
	}

	// A chain that starts after version 1 has no genesis.
	b := build(t, chainSpec{})
	_, err := signing.ToolWalk(b.envelopes[1:], headClock)
	checkErr(t, "ToolWalk from version 2", err, signing.ErrGenesis)

	// A host trusts its pinned record by its hash, and does not check who
	// signed it: "Records before it are ignored."
	unsigned := build(t, chainSpec{signers: func(v int, usual []person) []person {
		if v == 1 {
			return nil
		}
		return usual
	}})
	if _, _, err := signing.HostWalk(unsigned.envelopes, pinOf(unsigned.records[0]), signing.RetiredKeys{}, headClock); err != nil {
		t.Errorf("HostWalk pinned at an unsigned version 1: %v", err)
	}
}

// Link rule 1: "R passes as an admin-signed object under P's admins and P's
// quorum.admins."
func TestChainLinkSignatures(t *testing.T) {
	stranger := newPerson(t, "sam", "sk-ssh-ed25519@openssh.com")
	for _, c := range []struct {
		name    string
		signers func(v int, usual []person) []person
		why     error
	}{
		// Version 3 is judged by version 2, whose quorum.admins is 2.
		{"version 3 signed by tim alone", func(v int, usual []person) []person {
			if v == 3 {
				return []person{tim(t)}
			}
			return usual
		}, signing.ErrQuorum},
		// Version 2 is judged by version 1, which does not list priya.
		{"version 2 signed by priya, whom it adds", func(v int, usual []person) []person {
			if v == 2 {
				return []person{priya(t)}
			}
			return usual
		}, signing.ErrQuorum},
		{"version 2 signed by a stranger", func(v int, usual []person) []person {
			if v == 2 {
				return []person{stranger}
			}
			return usual
		}, signing.ErrQuorum},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := build(t, chainSpec{signers: c.signers})
			walkBoth(t, b, signing.ErrLinkSignatures)
			_, err := signing.ToolWalk(b.envelopes, headClock)
			checkErr(t, "the reason", err, c.why)
		})
	}

	// A malformed list of entries rejects the record.
	b := build(t, chainSpec{})
	b.envelopes[2].Signatures = slices.Clone(b.envelopes[2].Signatures)
	slices.Reverse(b.envelopes[2].Signatures)
	walkBoth(t, b, signing.ErrLinkSignatures)
	_, err := signing.ToolWalk(b.envelopes, headClock)
	checkErr(t, "the reason", err, signing.ErrSignatureList)
}

// editVersion returns a spec that changes one version of the chain.
func editVersion(version int, edit func(r *signing.AdminsRecord)) chainSpec {
	return chainSpec{
		versions: max(3, version),
		edit: func(v int, r *signing.AdminsRecord) {
			if v == version {
				edit(r)
			}
		},
	}
}

// Link rule 2: "org_id equals P's, version is P's plus one, and prev is the
// hash of P."
func TestChainLinkOrgVersionPrev(t *testing.T) {
	walkBoth(t, build(t, editVersion(2, func(r *signing.AdminsRecord) { r.OrgID = "org-0000000000" })), signing.ErrLinkOrgID)
	walkBoth(t, build(t, editVersion(3, func(r *signing.AdminsRecord) { r.Version = 4 })), signing.ErrLinkVersion)
	walkBoth(t, build(t, editVersion(3, func(r *signing.AdminsRecord) { r.Version = 2 })), signing.ErrLinkVersion)
	walkBoth(t, build(t, editVersion(3, func(r *signing.AdminsRecord) { r.Prev[0] ^= 1 })), signing.ErrLinkPrev)
	// prev names version 1, which is in the chain, but not the record
	// before.
	b := build(t, chainSpec{})
	walkBoth(t, build(t, editVersion(3, func(r *signing.AdminsRecord) { r.Prev = b.records[0].Hash })), signing.ErrLinkPrev)
}

// Link rule 3: "epoch is P's or P's plus one. created_at is not earlier than
// P's."
func TestChainLinkEpochAndCreatedAt(t *testing.T) {
	walkBoth(t, build(t, editVersion(3, func(r *signing.AdminsRecord) { r.Epoch = 2 })), nil)
	walkBoth(t, build(t, editVersion(3, func(r *signing.AdminsRecord) { r.Epoch = 3 })), signing.ErrLinkEpoch)
	// Version 3's epoch goes back from version 2's.
	walkBoth(t, build(t, editVersion(2, func(r *signing.AdminsRecord) { r.Epoch = 2 })).withVersion3Epoch(t, 1), signing.ErrLinkEpoch)

	walkBoth(t, build(t, editVersion(3, func(r *signing.AdminsRecord) { r.CreatedAt = created2 })), nil)
	walkBoth(t, build(t, editVersion(3, func(r *signing.AdminsRecord) { r.CreatedAt = created2 - 1 })), signing.ErrLinkCreatedAt)
}

// withVersion3Epoch rebuilds version 3 of b with another epoch, signed as
// usual.
func (b built) withVersion3Epoch(t testing.TB, epoch int64) built {
	t.Helper()
	r := third(t, b.records[1])
	r.Epoch = epoch
	payload, err := r.Payload()
	if err != nil {
		t.Fatal(err)
	}
	b.envelopes = slices.Clone(b.envelopes)
	b.envelopes[2] = signing.Envelope{Payload: payload, Signatures: signedBy(t, payload, signing.AdminsDomain, priya(t), tim(t))}
	return b
}

// Link rule 4: "A bundle key that is in both P and R, by id or by ed25519,
// has the same id, ed25519 and not_after in both."
func TestChainLinkBundleKeys(t *testing.T) {
	other := bundleKeyFrom("another key", "build-2026-12", expiry12)
	for _, c := range []struct {
		name string
		edit func(r *signing.AdminsRecord)
		want error
	}{
		{"the same key, id and not_after", func(r *signing.AdminsRecord) {}, nil},
		{"a later not_after", func(r *signing.AdminsRecord) { r.BundleKeys[0].NotAfter++ }, signing.ErrLinkBundleKey},
		{"an earlier not_after", func(r *signing.AdminsRecord) { r.BundleKeys[0].NotAfter-- }, signing.ErrLinkBundleKey},
		{"the same id with another key", func(r *signing.AdminsRecord) { r.BundleKeys[0] = other }, signing.ErrLinkBundleKey},
		{"the same key under another id", func(r *signing.AdminsRecord) { r.BundleKeys[0].ID = "build-2026-12b" }, signing.ErrLinkBundleKey},
		{"a new key beside it", func(r *signing.AdminsRecord) {
			r.BundleKeys = append(r.BundleKeys, bundleKey("build-2027-01", expiry12))
		}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			walkBoth(t, build(t, editVersion(3, c.edit)), c.want)
		})
	}
}

// Link rule 5: "R obeys the table above." A record that breaks its table
// fails the walk with the error of the rule it breaks.
func TestChainLinkTable(t *testing.T) {
	b := build(t, chainSpec{})
	b.envelopes[2].Payload = []byte(strings.Replace(string(b.envelopes[2].Payload), `"epoch":1`, `"epoch":0`, 1))
	walkBoth(t, b, signing.ErrEpoch)

	// The pinned record too, though only a host that stored a pin from a
	// broken record would meet one.
	b = build(t, chainSpec{})
	broken := signing.Envelope{Payload: []byte(`{}`)}
	b.envelopes[0] = broken
	_, _, err := signing.HostWalk(b.envelopes, signing.Pin{OrgID: orgID, Version: 1, Hash: signing.HashOf(broken.Payload)}, signing.RetiredKeys{}, headClock)
	checkErr(t, "HostWalk", err, signing.ErrMembers)
}

// "Bundle keys are never reused", and its example: "version 3 lists
// build-2026-12, which expires on 1 March. Version 4 leaves it out. Version 5
// lists the same ed25519 value again under the name build-2027-03, expiring
// on 1 June. Link rule 4 alone would pass this, because it compares only
// neighbours. Version 5 fails bunkhouse check, and it fails on every host
// that walked version 4."
//
// In this chain build-2027-03 is version 4's new key, so version 5 lists the
// old value under build-2027-06.
func TestChainRetiredKeyListedAgain(t *testing.T) {
	old := bundleKey("build-2026-12", expiry12)
	again := map[string]func(r *signing.AdminsRecord){
		"under a new id": func(r *signing.AdminsRecord) {
			r.BundleKeys = append(r.BundleKeys, signing.BundleKey{ID: "build-2027-06", Key: old.Key, NotAfter: created5 + 7776000})
		},
		"under the same id": func(r *signing.AdminsRecord) {
			r.BundleKeys = append([]signing.BundleKey{old}, r.BundleKeys...)
		},
		"the same id with a new key": func(r *signing.AdminsRecord) {
			r.BundleKeys = append([]signing.BundleKey{bundleKeyFrom("new key", "build-2026-12", expiry12)}, r.BundleKeys...)
		},
	}
	for name, edit := range again {
		t.Run(name, func(t *testing.T) {
			b := build(t, editVersion(5, edit))
			// Link rule 4 alone passes version 5.
			v4 := &signing.SignedRecord{AdminsRecord: b.records[3], Payload: b.envelopes[3].Payload}
			v5 := &signing.SignedRecord{AdminsRecord: b.records[4], Payload: b.envelopes[4].Payload, Signatures: b.envelopes[4].Signatures}
			if err := signing.CheckLink(v4, v5); err != nil {
				t.Fatalf("link rule 4 refuses version 5: %v", err)
			}
			// bunkhouse check, over the whole chain.
			_, err := signing.ToolWalk(b.envelopes, headClock)
			checkErr(t, "ToolWalk", err, signing.ErrRetiredKey)

			// A host pinned at version 3 or earlier walks version 4.
			for pinned := 1; pinned <= 3; pinned++ {
				_, _, err := signing.HostWalk(b.envelopes, pinOf(b.records[pinned-1]), signing.RetiredKeys{}, headClock)
				checkErr(t, "HostWalk", err, signing.ErrRetiredKey)
			}

			// A host that walked version 4 in an earlier bundle, and is
			// now pinned there, remembers what it saw retired.
			_, retired, err := signing.HostWalk(b.envelopes[:4], pinOf(b.records[2]), signing.RetiredKeys{}, headClock)
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = signing.HostWalk(b.envelopes, pinOf(b.records[3]), retired, headClock)
			checkErr(t, "HostWalk pinned at version 4 after walking it", err, signing.ErrRetiredKey)

			// "A host that was pinned at version 4 or later is not
			// covered (L12)": one enrolled at version 4 knows nothing
			// of build-2026-12.
			_, _, err = signing.HostWalk(b.envelopes, pinOf(b.records[3]), signing.RetiredKeys{}, headClock)
			checkErr(t, "HostWalk enrolled at version 4", err, nil)
		})
	}
}

// RetiredKeys as a host stores and loads it: by id and by Ed25519 key, each
// matched on its own. The set a host passes in is not changed.
func TestChainRetiredKeysSet(t *testing.T) {
	b := build(t, chainSpec{versions: 4})
	old := bundleKey("build-2026-12", expiry12)
	for name, set := range map[string]func(s *signing.RetiredKeys){
		"by id":  func(s *signing.RetiredKeys) { s.AddID(old.ID) },
		"by key": func(s *signing.RetiredKeys) { s.AddKey(old.Key) },
	} {
		var retired signing.RetiredKeys
		set(&retired)
		before := len(retired.IDs()) + len(retired.Keys())
		_, _, err := signing.HostWalk(b.envelopes, pinOf(b.records[1]), retired, headClock)
		checkErr(t, name, err, signing.ErrRetiredKey)
		// A walk that starts past version 3 meets no record that lists
		// build-2026-12.
		_, out, err := signing.HostWalk(b.envelopes[3:], pinOf(b.records[3]), retired, headClock)
		checkErr(t, name+", pinned past it", err, nil)
		if len(retired.IDs())+len(retired.Keys()) != before || len(out.IDs())+len(out.Keys()) != before {
			t.Errorf("%s: the set changed", name)
		}
	}
	// The pinned record itself is checked: "from its pinned record to the
	// head".
	var retired signing.RetiredKeys
	retired.AddID("build-2027-03")
	_, _, err := signing.HostWalk(b.envelopes, pinOf(b.records[3]), retired, headClock)
	checkErr(t, "the pinned record", err, signing.ErrRetiredKey)
}

// "A signing key stays with one name. Over the whole chain, a signing key that
// has appeared under one admin name never appears under another. bunkhouse
// sign and bunkhouse check enforce this from version 1."
func TestChainKeyStaysWithOneName(t *testing.T) {
	tm := tim(t)
	moved := editVersion(3, func(r *signing.AdminsRecord) {
		// Tim's second key moves to priya.
		p := priya(t).Entry()
		p.Keys = append(p.Keys, tm.Keys[1].Public())
		slices.SortFunc(p.Keys, func(a, b *sshsig.PublicKey) int { return strings.Compare(a.String(), b.String()) })
		r.Admins = []signing.Admin{p, {Name: "tim", Keys: tm.Entry().Keys[:1]}}
	})
	b := build(t, moved)
	_, err := signing.ToolWalk(b.envelopes, headClock)
	checkErr(t, "ToolWalk", err, signing.ErrKeyMoved)

	// "Over the whole chain": a key that version 3 leaves out and version 4
	// lists under priya has moved all the same.
	gone := chainSpec{versions: 4, edit: func(v int, r *signing.AdminsRecord) {
		switch v {
		case 3:
			r.Admins = []signing.Admin{priya(t).Entry(), {Name: "tim", Keys: tm.Entry().Keys[:1]}}
		case 4:
			p := priya(t).Entry()
			p.Keys = append(p.Keys, tm.Keys[1].Public())
			slices.SortFunc(p.Keys, func(a, b *sshsig.PublicKey) int { return strings.Compare(a.String(), b.String()) })
			r.Admins = []signing.Admin{p, {Name: "tim", Keys: tm.Entry().Keys[:1]}}
		}
	}}
	_, err = signing.ToolWalk(build(t, gone).envelopes, headClock)
	checkErr(t, "ToolWalk, after a gap", err, signing.ErrKeyMoved)

	// A key that leaves and comes back under its own name has not moved.
	back := chainSpec{versions: 4, edit: func(v int, r *signing.AdminsRecord) {
		if v == 3 {
			r.Admins = []signing.Admin{priya(t).Entry(), {Name: "tim", Keys: tm.Entry().Keys[:1]}}
		}
	}}
	_, err = signing.ToolWalk(build(t, back).envelopes, headClock)
	checkErr(t, "ToolWalk, back under its own name", err, nil)

	// C2 gives this rule to the tools. A host checks the link rules, the
	// retired keys and the date of the head, and so accepts the chain.
	_, _, err = signing.HostWalk(b.envelopes, pinOf(b.records[0]), signing.RetiredKeys{}, headClock)
	checkErr(t, "HostWalk", err, nil)
}

// "A record cannot be dated ahead. ... A host rejects a chain whose head has
// created_at more than 300 seconds ahead of its wall clock, and bunkhouse
// check does the same with its own clock."
func TestChainDatedAhead(t *testing.T) {
	b := build(t, chainSpec{})
	for clock, want := range map[int64]error{
		created3 - 300: nil,
		created3 - 301: signing.ErrDatedAhead,
		created3:       nil,
	} {
		_, err := signing.ToolWalk(b.envelopes, clock)
		checkErr(t, "ToolWalk", err, want)
		_, _, err = signing.HostWalk(b.envelopes, pinOf(b.records[0]), signing.RetiredKeys{}, clock)
		checkErr(t, "HostWalk", err, want)
		// The head is the pinned record: it is checked all the same.
		_, _, err = signing.HostWalk(b.envelopes, pinOf(b.records[2]), signing.RetiredKeys{}, clock)
		checkErr(t, "HostWalk at the head", err, want)
	}
	// Only the head: version 3 dated ahead fails although version 2 is not.
	_, err := signing.ToolWalk(b.envelopes[:2], created3-301)
	checkErr(t, "ToolWalk to version 2", err, nil)
}

// "Pinning. A host stores org_id and the hash and version of the head it last
// accepted. A bundle's chain must contain that record exactly once, and each
// record after it must pass the link rules in turn. Records before it are
// ignored. The host then pins the new head."
func TestChainPinning(t *testing.T) {
	b := build(t, chainSpec{})
	pin := pinOf(b.records[1])

	// Records before the pinned one are ignored, even broken ones.
	chain := slices.Clone(b.envelopes)
	chain[0] = signing.Envelope{Payload: []byte("not a record")}
	head, _, err := signing.HostWalk(chain, pin, signing.RetiredKeys{}, headClock)
	checkErr(t, "a broken record before the pinned one", err, nil)
	if head == nil || head.Version != 3 {
		t.Errorf("the head is %v, want version 3", head)
	}
	head, _, err = signing.HostWalk(b.envelopes[1:], pin, signing.RetiredKeys{}, headClock)
	checkErr(t, "the chain starts at the pinned record", err, nil)
	if head == nil || head.Version != 3 {
		t.Errorf("the head is %v, want version 3", head)
	}
	// A chain that ends at the pinned record: the head is the pin.
	head, _, err = signing.HostWalk(b.envelopes[:2], pin, signing.RetiredKeys{}, headClock)
	checkErr(t, "the chain ends at the pinned record", err, nil)
	if head == nil || head.Hash != pin.Hash {
		t.Errorf("the head is %v, want the pinned record", head)
	}

	for name, c := range map[string]struct {
		chain []signing.Envelope
		pin   signing.Pin
	}{
		"no pinned record":         {append(slices.Clone(b.envelopes[:1]), b.envelopes[2]), pin},
		"the pinned record twice":  {[]signing.Envelope{b.envelopes[0], b.envelopes[1], b.envelopes[1], b.envelopes[2]}, pin},
		"a pin of another org_id":  {b.envelopes, signing.Pin{OrgID: "org-0000000000", Version: 2, Hash: pin.Hash}},
		"a pin of another version": {b.envelopes, signing.Pin{OrgID: orgID, Version: 1, Hash: pin.Hash}},
		// Version 1's hash with version 2's number.
		"a pin of another hash": {b.envelopes, signing.Pin{OrgID: orgID, Version: 2, Hash: b.records[0].Hash}},
	} {
		_, _, err := signing.HostWalk(c.chain, c.pin, signing.RetiredKeys{}, headClock)
		checkErr(t, name, err, signing.ErrPinned)
	}
}

// The example under "Pinning": "a host pinned at version 1 that meets a chain
// ending at version 3 checks version 2 against version 1 and version 3
// against version 2, even if every bundle key in version 2 has expired."
func TestChainPinnedAtVersion1MeetsVersion3(t *testing.T) {
	b := build(t, chainSpec{})
	// Every bundle key of version 2 has expired by this clock, and version
	// 3 is not dated ahead of it.
	clock := int64(expiry12 + 1)
	for _, key := range b.records[1].BundleKeys {
		if key.NotAfter >= clock {
			t.Fatalf("%s has not expired", key.ID)
		}
	}
	head, _, err := signing.HostWalk(b.envelopes, pinOf(b.records[0]), signing.RetiredKeys{}, clock)
	if err != nil {
		t.Fatal(err)
	}
	if head.Hash != b.records[2].Hash {
		t.Errorf("the head is version %d", head.Version)
	}
	// And version 2 is checked against version 1: signed by priya alone,
	// whom version 1 does not list, it fails.
	bad := build(t, chainSpec{signers: func(v int, usual []person) []person {
		if v == 2 {
			return []person{priya(t)}
		}
		return usual
	}})
	_, _, err = signing.HostWalk(bad.envelopes, pinOf(bad.records[0]), signing.RetiredKeys{}, clock)
	checkErr(t, "version 2 signed by priya", err, signing.ErrLinkSignatures)
}
