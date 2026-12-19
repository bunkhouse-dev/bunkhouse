package secrets

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/sopsfile"
)

// State is what a secret command works from: the snapshot in hand, the
// accepted one it was checked against, and the working copy's files.
//
// C1, "How bunkhouse secret writes" and "Expected recipients": recipients and
// scopes come from the verified snapshot only; the members of a reader group
// and their laptop keys come from the working copy, which is unsigned.
type State struct {
	// OrgID is the organisation's org_id.
	OrgID string

	// Snapshot is the snapshot in hand: the accepted policy's, or one
	// signed on top of it (author.Accepted.InHand).
	Snapshot *signing.Snapshot

	// Base is the accepted policy's verified snapshot. It equals Snapshot
	// when the working copy changes nothing signed.
	Base *signing.Snapshot

	// Policy is the working copy, loaded.
	Policy *load.Policy
}

// ErrUnsigned is an entry in secrets/access.yaml that differs from the
// entry in the snapshot in hand.
var ErrUnsigned = errors.New("its entry changed and is not signed")

// unsignedError is ErrUnsigned for one secret, in one sentence that says
// what to do.
type unsignedError struct{ name string }

func (e unsignedError) Error() string {
	return e.name + "'s entry changed and is not signed: run bunkhouse sign, or ask an admin"
}

func (e unsignedError) Is(target error) bool { return target == ErrUnsigned }

// Signed returns the secret's entry in the snapshot in hand and its scope.
// C1: "It writes the scope that it computes from the secret's entry in the
// verified snapshot. The entry in secrets/access.yaml must equal that
// entry. If the entry was changed and not yet signed, the tool stops and
// says to sign first."
func (st *State) Signed(name string) (signing.SnapshotSecret, signing.Hash, error) {
	written, err := st.written(name)
	if err != nil {
		return signing.SnapshotSecret{}, signing.Hash{}, err
	}
	sec, ok := Find(st.Snapshot, name)
	if !ok || !sameSecret(sec, written) {
		return signing.SnapshotSecret{}, signing.Hash{}, unsignedError{name}
	}
	scope, err := signing.SecretScope(st.OrgID, sec)
	if err != nil {
		return signing.SnapshotSecret{}, signing.Hash{}, err
	}
	return sec, scope, nil
}

// written is the secret's entry as secrets/access.yaml in the working copy
// gives it, in the snapshot's terms.
func (st *State) written(name string) (signing.SnapshotSecret, error) {
	e := st.Entry(name)
	if e == nil {
		return signing.SnapshotSecret{}, st.noSecret(name)
	}
	if e.Removed {
		return signing.SnapshotSecret{}, fmt.Errorf("the secret %s was removed: it has no value and no file", name)
	}
	gids := map[string]int64{}
	for _, g := range st.Policy.Groups {
		gids[g.Name] = g.GID.V
	}
	s := signing.SnapshotSecret{Name: name, Generation: e.Generation.V, Readers: signing.ReadersRoot, Restart: signing.RestartManual}
	for _, m := range e.Machines {
		s.Tags = append(s.Tags, m.Name)
	}
	slices.Sort(s.Tags)
	if g := e.ReaderGroup; g != nil {
		gid, ok := gids[g.Name]
		if !ok {
			return s, fmt.Errorf("%s: the secret %s is read by %s, which groups.yaml does not have", e.Pos, name, g)
		}
		s.Readers, s.Group, s.GID = signing.ReadersGroup, g.Name, gid
		s.EnvVar, s.HomeLink = e.EnvVar.V, e.HomeLink.V
	}
	for _, u := range e.Services {
		s.Services = append(s.Services, u.V)
	}
	slices.Sort(s.Services)
	if e.Restart.V != "" {
		s.Restart = signing.Restart(e.Restart.V)
	}
	return s, nil
}

// Entry is the secret's entry in the working copy's secrets/access.yaml, or
// nil.
func (st *State) Entry(name string) *load.SecretEntry {
	if st.Policy.SecretAccess == nil {
		return nil
	}
	for i, e := range st.Policy.SecretAccess.Secrets {
		if e.Name == name {
			return &st.Policy.SecretAccess.Secrets[i]
		}
	}
	return nil
}

func (st *State) noSecret(name string) error {
	if st.Policy.SecretAccess == nil && st.Policy.Has("secrets/access.yaml") {
		return errors.New("secrets/access.yaml does not load: bunkhouse check says what to fix")
	}
	var known []string
	if st.Policy.SecretAccess != nil {
		for _, e := range st.Policy.SecretAccess.Secrets {
			known = append(known, e.Name)
		}
	}
	msg := fmt.Sprintf("there is no secret %s in secrets/access.yaml here", name)
	if m := edit.Closest(name, known); m != "" {
		return fmt.Errorf("%s; did you mean %s?", msg, m)
	}
	return fmt.Errorf("%s: bunkhouse secret list shows the secrets; if it is in a proposed change, run this on that change's branch", msg)
}

// Find returns the secret called name in s.
func Find(s *signing.Snapshot, name string) (signing.SnapshotSecret, bool) {
	if s == nil {
		return signing.SnapshotSecret{}, false
	}
	for _, sec := range s.Secrets {
		if sec.Name == name {
			return sec, true
		}
	}
	return signing.SnapshotSecret{}, false
}

// sameSecret reports whether two entries are equal, every member.
func sameSecret(a, b signing.SnapshotSecret) bool {
	return a.Name == b.Name && a.Generation == b.Generation && slices.Equal(a.Tags, b.Tags) &&
		a.Readers == b.Readers && a.Group == b.Group && a.GID == b.GID &&
		a.EnvVar == b.EnvVar && a.HomeLink == b.HomeLink &&
		slices.Equal(a.Services, b.Services) && a.Restart == b.Restart
}

// Recipients are a secret's expected recipients, with whose each one is.
type Recipients struct {
	// Hosts are the machines that get the secret, by name, each with its
	// recipient, sorted by name.
	Hosts []Host

	// Laptops are the laptop keys of the reader group's active members,
	// by person, sorted.
	Laptops []Laptop
}

// Host is a machine and its recipient.
type Host struct{ Name, Recipient string }

// Laptop is one laptop key of a person.
type Laptop struct{ Person, Recipient string }

// All returns every recipient, sorted.
func (r *Recipients) All() []string {
	var out []string
	for _, h := range r.Hosts {
		out = append(out, h.Recipient)
	}
	for _, l := range r.Laptops {
		out = append(out, l.Recipient)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// HostNames returns the machines' names.
func (r *Recipients) HostNames() []string {
	out := make([]string, len(r.Hosts))
	for i, h := range r.Hosts {
		out[i] = h.Name
	}
	return out
}

// Recipients returns the expected recipients of the secret under s, one of
// the verified snapshots of st (C1, "Expected recipients", carried out by
// derive.ExpectedRecipients), named, and refuses a retired one. C1: "A
// retired recipient is refused as well".
//
// A host recipient is retired once machines/enrolled.yaml stops listing it
// (C1, "retired-ids"), so a host that the snapshot still lists and the
// working copy has taken out is refused: its removal waits for a signature.
func (st *State) Recipients(s *signing.Snapshot, name string) (*Recipients, error) {
	hosts, laptops, err := derive.ExpectedRecipients(s, st.Policy, name)
	if err != nil {
		return nil, err
	}
	enrolled := map[string]bool{}
	for _, h := range st.Policy.Hosts {
		enrolled[h.AgeRecipient.V] = true
	}
	retired := map[string]string{}
	for _, l := range st.Policy.RetiredIDs {
		if l.Kind == "age_recipient" && !enrolled[l.Value] {
			retired[l.Value] = l.Name
		}
	}
	// PLAN, section 1.3: a machine of the working copy on one of the
	// secret's tags that the snapshot does not list yet is waiting for a
	// signature, and the file would leave it out.
	sec, _ := Find(s, name)
	signedHost := map[string]bool{}
	for _, h := range s.Hosts {
		signedHost[h.AgeRecipient] = true
	}
	for _, h := range st.Policy.Hosts {
		onTag := slices.ContainsFunc(h.Tags, func(r load.Ref) bool { return slices.Contains(sec.Tags, r.Name) })
		if onTag && !signedHost[h.AgeRecipient.V] {
			return nil, fmt.Errorf("%s is in machines/enrolled.yaml but not signed yet, so %s would not reach it: run bunkhouse sign, or ask an admin", h.Name, name)
		}
	}
	r := &Recipients{}
	for _, h := range s.Hosts {
		if !slices.Contains(hosts, h.AgeRecipient) {
			continue
		}
		if !enrolled[h.AgeRecipient] {
			return nil, fmt.Errorf("%s is no longer in machines/enrolled.yaml, and the signed snapshot still lists it: its age recipient is retired, so nothing is encrypted to it. Run bunkhouse sign, or ask an admin, then run this again", h.Name)
		}
		r.Hosts = append(r.Hosts, Host{Name: h.Name, Recipient: h.AgeRecipient})
	}
	slices.SortFunc(r.Hosts, func(a, b Host) int { return strings.Compare(a.Name, b.Name) })
	for _, f := range st.Policy.Recipients {
		for _, rc := range f.Recipients {
			if !slices.Contains(laptops, rc.V) {
				continue
			}
			if host, ok := retired[rc.V]; ok {
				return nil, fmt.Errorf("%s lists %s, which was the age recipient of the machine %s and is retired: take that line out", "people/keys/"+f.Username+".age", rc.V, host)
			}
			r.Laptops = append(r.Laptops, Laptop{Person: f.Username, Recipient: rc.V})
		}
	}
	slices.SortFunc(r.Laptops, func(a, b Laptop) int {
		if c := strings.Compare(a.Person, b.Person); c != 0 {
			return c
		}
		return strings.Compare(a.Recipient, b.Recipient)
	})
	return r, nil
}

// ErrNoRecipients is a secret that nobody could read.
var ErrNoRecipients = errors.New("nobody could read it")

// Seal writes the secret's file from nothing, for its expected recipients
// under the snapshot in hand and with the scope of its signed entry. C1,
// "How bunkhouse secret writes": "Every write builds the file from nothing
// ... It makes a fresh data key and fresh wrappings for the expected
// recipients, which it computes itself from the verified snapshot and the
// laptop keys."
func (st *State) Seal(name string, value []byte, now time.Time) ([]byte, *Recipients, error) {
	sec, scope, err := st.Signed(name)
	if err != nil {
		return nil, nil, err
	}
	r, err := st.Recipients(st.Snapshot, name)
	if err != nil {
		return nil, nil, err
	}
	all := r.All()
	if len(all) == 0 {
		return nil, nil, st.nobody(sec)
	}
	if most := sopsfile.MaxValue(len(all)); len(value) > most {
		return nil, nil, fmt.Errorf("the value of %s is %s; with %d recipients the largest value that fits a 1 MiB file is %s",
			name, size(len(value)), len(all), size(most))
	}
	data, err := sopsfile.Seal(sopsfile.Document{Scope: scope, Value: value}, all, now)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", name, err)
	}
	return data, r, nil
}

// nobody says why a secret has no recipients and what to do.
func (st *State) nobody(sec signing.SnapshotSecret) error {
	tags := strings.Join(sec.Tags, ", ")
	if sec.Readers == signing.ReadersGroup {
		return fmt.Errorf("%w: no machine has tag %s yet, and nobody in the group %s has a laptop key, so nobody could read %s: enroll a machine with that tag first, or a member runs bunkhouse secret key",
			ErrNoRecipients, tags, sec.Group, sec.Name)
	}
	return fmt.Errorf("%w: no machine has tag %s yet and %s is root-only, so nobody could read it: enroll a machine with that tag first",
		ErrNoRecipients, tags, sec.Name)
}

// ErrNobodyAway is a root-only secret, which nobody away from its machines
// can decrypt.
var ErrNobodyAway = errors.New("nobody away from its machines can read it")

// Open decrypts the secret's file with id, and makes the scope check
// against the secret's entry in one of the verified snapshots given. C1:
// "Before it re-encrypts a value that already exists, as a recipient sync
// does, and before get shows one, it decrypts the file and makes the scope
// check". When the scope changed in the change in hand, the file is checked
// against the accepted policy's entry, which it was written for (PLAN,
// unclear line 3); a planted file fails both.
func (st *State) Open(name string, data []byte, id sopsfile.Unwrapper, against ...*signing.Snapshot) ([]byte, error) {
	f, err := sopsfile.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("secrets/%s.sops.yaml: %w", name, err)
	}
	doc, err := sopsfile.Open(f, id)
	switch {
	case errors.Is(err, sopsfile.ErrNotMine):
		return nil, fmt.Errorf("%w: your laptop key is not among the recipients of secrets/%s.sops.yaml", sopsfile.ErrNotMine, name)
	case err != nil:
		return nil, fmt.Errorf("secrets/%s.sops.yaml: %w", name, err)
	}
	var scopes []signing.Hash
	for _, s := range against {
		sec, ok := Find(s, name)
		if !ok {
			continue
		}
		scope, err := signing.SecretScope(st.OrgID, sec)
		if err != nil {
			return nil, err
		}
		if doc.CheckScope(scope) == nil {
			return doc.Value, nil
		}
		scopes = append(scopes, scope)
	}
	clear(doc.Value)
	if len(scopes) == 0 {
		return nil, fmt.Errorf("the signed snapshot has no secret %s", name)
	}
	return nil, fmt.Errorf("%w: secrets/%s.sops.yaml was not written for %s's signed entry (it may be planted, or from before a change to the entry): it is refused, and the value has to be given again with bunkhouse secret set %s",
		sopsfile.ErrScope, name, name, name)
}

// size writes a number of bytes for a person.
func size(n int) string {
	if n < 10*1024 {
		return fmt.Sprintf("%d bytes", n)
	}
	return fmt.Sprintf("%d KiB", n/1024)
}
