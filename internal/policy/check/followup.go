package check

import (
	"fmt"
	"strings"
	"time"

	"bunkhouse.io/internal/policy/load"
)

// Outstanding is follow-up 2: "For each removed person, what is still
// outstanding: their admin account, each standing entry, each unexpired
// ticket, and their entry in admins.yaml". C1, "Suspended and revoked", asks
// for "one follow-up finding" per person, so the items are listed in one
// message at the person's entry. The tickets listed are "every ticket in
// approvals/ that names their admin account, has not expired and is not
// revoked", with now the clock of the machine that runs the check. A ticket
// is revoked when its approval_id is a line of approvals/revoked.
func Outstanding(p *load.Policy, now time.Time) []load.Finding {
	var r report
	ix := newIndex(p)
	revoked := map[string]bool{}
	for _, l := range p.Revoked {
		revoked[l.V] = true
	}
	for _, person := range p.People {
		if person.Status != "removed" {
			continue
		}
		account := person.Username + adminSuffix
		var left []string
		if ix.adminKeys[person.Username] {
			left = append(left, fmt.Sprintf("the admin account %s, in people/admin-keys/%s.pub", account, person.Username))
		}
		for _, t := range p.Tags {
			for _, ref := range t.StandingAdmins {
				if ref.Name == person.Username {
					left = append(left, fmt.Sprintf("the standing_admins entry in %s", ref.Pos))
				}
			}
		}
		for _, tf := range p.Tickets {
			if t := tf.Ticket; t != nil && t.Account == account && !expired(t, now) && !revoked[tf.ID] {
				left = append(left, fmt.Sprintf("the ticket %s in %s, which expires at %s", tf.ID, tf.File, time.Unix(t.ExpiresAt, 0).UTC().Format(time.RFC3339)))
			}
		}
		if a := p.Admins; a != nil {
			for _, admin := range a.Admins {
				if admin.Name == person.Username {
					left = append(left, fmt.Sprintf("the admin %s in admins.yaml, at %s", load.Quote(admin.Name), admin.Pos))
				}
			}
		}
		if len(left) > 0 {
			r.followUp(2, person.Pos, "%s is removed and still has privileged access to take away: %s", load.Quote(person.Username), strings.Join(left, "; "))
		}
	}
	return r.Findings
}

// AdminNames is follow-up 6: "An admin name in admins.yaml that matches no
// active person."
func AdminNames(p *load.Policy) []load.Finding {
	var r report
	if p.Admins == nil {
		return nil
	}
	ix := newIndex(p)
	for _, admin := range p.Admins.Admins {
		if person := ix.people[admin.Name]; person == nil || !person.Active() {
			r.followUp(6, admin.Pos, "the admin name %s matches no active person: by convention it is the admin's username, and the list of what is outstanding for a removed person relies on that", load.Quote(admin.Name))
		}
	}
	return r.Findings
}

// expiryWarning is how long before its not_after a bundle key is reported.
const expiryWarning = 21 * 24 * time.Hour

// BundleKeyExpiry is follow-up 5: "A bundle key within 21 days of its
// not_after. If nobody signs a replacement in time, every host stops
// accepting bundles." A key whose not_after has passed is reported too.
func BundleKeyExpiry(p *load.Policy, now time.Time) []load.Finding {
	var r report
	if p.Admins == nil {
		return nil
	}
	for _, k := range p.Admins.BundleKeys {
		end := k.NotAfter
		switch {
		case end.Line == 0:
		case !now.Before(end.V):
			r.followUp(5, end.Pos, "the bundle key %s passed its not_after at %s: hosts accept no bundle signed with it; sign a replacement (bunkhouse bundle-key replace makes one)", load.Quote(k.Name), end.V.Format(time.RFC3339))
		case end.V.Sub(now) <= expiryWarning:
			r.followUp(5, end.Pos, "the bundle key %s reaches its not_after at %s, within 21 days: if nobody signs a replacement in time, every host stops accepting bundles (bunkhouse bundle-key replace makes one)", load.Quote(k.Name), end.V.Format(time.RFC3339))
		}
	}
	return r.Findings
}
