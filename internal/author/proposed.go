package author

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/signing"
)

// proposed is a proposed change, loaded and checked.
type proposed struct {
	policy *load.Policy

	// outstanding are its follow-up 2 findings: what is still outstanding
	// for removed people, which sign shows.
	outstanding []load.Finding

	// retired is the content of retired-ids with the lines sign appends,
	// and nil when it appends none.
	retired []byte

	// base is the base's files, once againstBase has loaded them.
	base *load.Policy
}

// loadProposed loads a state and makes the checks sign makes before it
// signs anything. C1: "bunkhouse sign runs the blocking checks, except the
// ones its own output is about: that admins.yaml matches the last chain
// record (check 8), and that the snapshot equals the derivation and meets
// its quorum (check 9)." Those two are what sign writes; the checks package
// does not make them.
//
// With appendRetired, the state is loaded and checked with the lines that
// retiredLines gives appended to retired-ids, which sign writes with the
// signed files: "bunkhouse sign appends the line the first time it signs
// one" (C1, "retired-ids"), so check 16 is made on what sign writes.
func loadProposed(src source.Source, now time.Time, appendRetired bool) (*proposed, error) {
	p, findings := load.Load(src)
	pr := &proposed{}
	if lines := retiredLines(p, now); appendRetired && len(lines) > 0 {
		data, with, err := withRetired(src, lines)
		if err != nil {
			return nil, err
		}
		p, findings = load.Load(with)
		pr.retired = data
	}
	pr.policy = p
	findings = append(findings, check.All(p, now)...)
	load.Sort(findings)
	var blocking []string
	for _, f := range findings {
		switch {
		case f.Severity == load.Blocking:
			blocking = append(blocking, "  "+f.String())
		case f.Severity == load.FollowUp && f.Check == 2:
			pr.outstanding = append(pr.outstanding, f)
		}
	}
	if len(blocking) > 0 {
		return nil, fmt.Errorf("the change fails the blocking checks, so nothing was signed:\n%s", strings.Join(blocking, "\n"))
	}
	return pr, nil
}

// againstBase makes the comparisons with the base that keep a name, an ID,
// a host key or an age recipient from being bound twice, a secret entry
// from going and a generation from going down (check.AgainstBase). They
// are blocking checks, which sign runs (C1, "bunkhouse sign runs the
// blocking checks"). It keeps the base's files for describe.
func (pr *proposed) againstBase(baseSrc source.Source) error {
	base, baseFindings := load.Load(baseSrc)
	pr.base = base
	findings := check.AgainstBase(base, baseFindings, pr.policy)
	load.Sort(findings)
	var blocking []string
	for _, f := range findings {
		if f.Severity == load.Blocking {
			blocking = append(blocking, "  "+f.String())
		}
	}
	if len(blocking) > 0 {
		return fmt.Errorf("%w, so nothing was signed:\n%s", errBaseRule, strings.Join(blocking, "\n"))
	}
	return nil
}

// files gives c what describe shows of the files beyond the snapshots: the
// admin dotfiles of the change and of the base, for their content diff, and
// the members of each group, for the readers of a secret.
func (pr *proposed) files(c *change) {
	c.adminFiles = pr.policy.AdminDotfiles
	if pr.base != nil {
		c.baseAdminFiles = pr.base.AdminDotfiles
	}
	c.members = func(group string) []string { return groupMembers(pr.policy, group) }
}

// groupMembers returns the active accounts that group holds, people and
// service accounts, directly or through other groups, sorted.
func groupMembers(p *load.Policy, group string) []string {
	groups := map[string]*load.Group{}
	for i := range p.Groups {
		groups[p.Groups[i].Name] = &p.Groups[i]
	}
	active := map[string]bool{}
	for _, a := range p.Accounts() {
		active[a.Username] = a.Active()
	}
	seen, walked := map[string]bool{}, map[string]bool{}
	var out []string
	var walk func(name string)
	walk = func(name string) {
		g := groups[name]
		if g == nil || walked[name] {
			return
		}
		walked[name] = true
		for _, m := range g.Members {
			switch {
			case m.Prefix == "group":
				walk(m.Name)
			case active[m.Name] && !seen[m.Name]:
				seen[m.Name] = true
				out = append(out, m.Name)
			}
		}
	}
	walk(group)
	slices.Sort(out)
	return out
}

// errBaseRule is wrapped by the comparisons with the base that sign makes
// on the signed sources.
var errBaseRule = errors.New("the change breaks a rule against the base")

// compareSnapshots makes the comparisons with the base that C1 asks of the
// signed sources and that are not about sign's own output. Check 6: "Against
// the base: no tag's kind has changed, and no host entry has moved to tags
// of the other kind."
func compareSnapshots(base, next *signing.Snapshot) error {
	kinds := map[string]signing.TagKind{}
	for _, t := range base.Tags {
		kinds[t.Name] = t.Kind
	}
	nextKinds := map[string]signing.TagKind{}
	for _, t := range next.Tags {
		nextKinds[t.Name] = t.Kind
		if k, ok := kinds[t.Name]; ok && k != t.Kind {
			return fmt.Errorf("%w: the tag %s was %s at the base and is %s now; a tag's kind never changes (check 6)", errBaseRule, t.Name, k, t.Kind)
		}
	}
	for _, h := range next.Hosts {
		for _, old := range base.Hosts {
			if old.Name != h.Name || len(old.Tags) == 0 || len(h.Tags) == 0 {
				continue
			}
			was, is := kinds[old.Tags[0]], nextKinds[h.Tags[0]]
			if was != is {
				return fmt.Errorf("%w: the host %s had %s tags at the base and has %s tags now; a host never moves to tags of the other kind (check 6)", errBaseRule, h.Name, was, is)
			}
		}
	}
	return nil
}

// checkNewRecord applies to a record r that follows the head of records the
// rules of C2's "Admins chain" that bunkhouse sign enforces, all but its
// signatures, which may still wait for co-signers: the link rules against
// the head, "Bundle keys are never reused" and "A signing key stays with one
// name" over the whole chain, from version 1, and "A record cannot be dated
// ahead" against the tool's clock.
func checkNewRecord(records []*signing.SignedRecord, r *signing.SignedRecord, now int64) error {
	head := records[len(records)-1]
	if err := signing.CheckLink(head, r); err != nil && !errors.Is(err, signing.ErrQuorum) {
		return err
	}
	var retired signing.RetiredKeys
	var names signing.KeyNames
	for i, rec := range records {
		if i > 0 {
			retired.Retire(records[i-1].AdminsRecord, rec.AdminsRecord)
		}
		if err := names.Check(rec.AdminsRecord); err != nil {
			return err
		}
	}
	retired.Retire(head.AdminsRecord, r.AdminsRecord)
	if err := retired.Check(r.AdminsRecord); err != nil {
		return err
	}
	if err := names.Check(r.AdminsRecord); err != nil {
		return err
	}
	return signing.CheckNotAhead(r.AdminsRecord, now)
}
