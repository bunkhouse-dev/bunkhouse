package author

import (
	"crypto/ed25519"
	"fmt"
	"slices"
	"strings"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// revokedFile is approvals/revoked: one revoked approval id per line,
// sorted (C1, "approvals/").
const revokedFile = signed.TicketDir + "revoked"

// ticketFile is the path of a ticket's file: approvals/<approval_id>.json.
func ticketFile(id string) string { return signed.TicketDir + id + ".json" }

// affectedTickets lists, in plain words, the live tickets of p that the
// change from base to next affects. C2, "A ticket follows the account and
// the tag": "Before it asks for a touch, bunkhouse sign lists the live
// tickets that a change to an account's keys or to a tag's hosts affects.
// An admin who does not want the ticket to follow the change revokes it in
// the same change." And: "When a key file is deleted, bunkhouse sign lists
// the account's live tickets".
//
// A ticket is live when it verifies under baseHead (rules 1 and 2, with
// baseHead's org_id as the pinned one), has not expired at now, and base
// does not revoke it. record, when not nil, is the admins record the change
// adds: it ends every such ticket. Otherwise a ticket is affected when this
// change revokes it, when its account's keys change or the account leaves or
// comes back, when the set of hosts of its tag changes, or when the host it
// names changes its tags, leaves or comes back.
func affectedTickets(p *load.Policy, baseHead, record *signing.SignedRecord, base, next *signing.Snapshot, now int64) []string {
	var out []string
	for _, tf := range p.Tickets {
		t := tf.Ticket
		if t == nil || t.ExpiresAt <= now || slices.Contains(base.RevokedApprovals, t.ApprovalID) {
			continue
		}
		if signing.VerifyTicket(t, tf.Envelope, baseHead, baseHead.OrgID) != nil {
			continue
		}
		what := t.ApprovalID + " (" + ticketWords(t, base) + ")"
		if record != nil {
			out = append(out, fmt.Sprintf("%s ends: it is signed under admins record version %d, and this change signs version %d", what, baseHead.Version, record.Version))
			continue
		}
		if slices.Contains(next.RevokedApprovals, t.ApprovalID) {
			out = append(out, what+" is revoked by this change")
			continue
		}
		for _, why := range ticketChanges(t, base, next) {
			out = append(out, what+": "+why)
		}
	}
	return out
}

// ticketChanges says how the change from base to next changes what t
// covers: its account's keys, and its target's hosts.
func ticketChanges(t *signing.Ticket, base, next *signing.Snapshot) []string {
	var out []string
	was, is := accountNamed(base, t.Account), accountNamed(next, t.Account)
	switch {
	case was != nil && is == nil:
		out = append(out, fmt.Sprintf("%s leaves the snapshot (its key file is deleted): no host honours the ticket while the account is out, and the ticket follows the account if it comes back before %s", t.Account, timestamp(t.ExpiresAt)))
	case was == nil && is != nil:
		out = append(out, fmt.Sprintf("%s comes back with the same name and UID, and the ticket follows it with %s", t.Account, keyList(is.Keys)))
	case was != nil && is != nil && !slices.EqualFunc(was.Keys, is.Keys, func(a, b *sshsig.PublicKey) bool { return a.String() == b.String() }):
		out = append(out, fmt.Sprintf("the keys of %s change, and the ticket covers the new ones: %s", t.Account, keyList(is.Keys)))
	}
	if t.Target.Tag != "" {
		before, after := hostsWithTag(base, t.Target.Tag), hostsWithTag(next, t.Target.Tag)
		if !slices.Equal(before, after) {
			out = append(out, fmt.Sprintf("the hosts of tag %s change from %s to %s, and the ticket covers every host that carries the tag", t.Target.Tag, hostNames(before), hostNames(after)))
		}
		return out
	}
	before, after := hostWithKey(base, t.Target.HostKey), hostWithKey(next, t.Target.HostKey)
	switch {
	case before != nil && after == nil:
		out = append(out, fmt.Sprintf("the host %s leaves the signed host list", before.Name))
	case before == nil && after != nil:
		out = append(out, fmt.Sprintf("the host %s with the ticket's host key comes into the signed host list", after.Name))
	case before != nil && after != nil && !slices.Equal(before.Tags, after.Tags):
		out = append(out, fmt.Sprintf("the host %s changes its tags from %s to %s", after.Name, strings.Join(before.Tags, ", "), strings.Join(after.Tags, ", ")))
	}
	return out
}

// ticketWords says what a ticket grants, in plain words, with s the
// snapshot it is read against: the account, the target and the time.
func ticketWords(t *signing.Ticket, s *signing.Snapshot) string {
	return fmt.Sprintf("%s (uid %d) on %s, from %s to %s", t.Account, t.UID, targetWords(t.Target, s), timestamp(t.IssuedAt), timestamp(t.ExpiresAt))
}

// targetWords names a ticket's target: a tag, or a host by its key, with
// the host's name when s lists it.
func targetWords(target signing.TicketTarget, s *signing.Snapshot) string {
	if target.Tag != "" {
		return "tag " + target.Tag
	}
	if h := hostWithKey(s, target.HostKey); h != nil {
		return fmt.Sprintf("host %s (host key %s)", h.Name, hostKey(target.HostKey))
	}
	return "the host with host key " + hostKey(target.HostKey)
}

// accountNamed is the admin account of s called name, or nil.
func accountNamed(s *signing.Snapshot, name string) *signing.AdminAccount {
	for i := range s.AdminAccounts {
		if s.AdminAccounts[i].Name == name {
			return &s.AdminAccounts[i]
		}
	}
	return nil
}

// hostsWithTag are the names of the hosts of s that carry tag, sorted.
func hostsWithTag(s *signing.Snapshot, tag string) []string {
	var out []string
	for _, h := range s.Hosts {
		if slices.Contains(h.Tags, tag) {
			out = append(out, h.Name)
		}
	}
	slices.Sort(out)
	return out
}

// hostWithKey is the host of s whose host key is key, or nil.
func hostWithKey(s *signing.Snapshot, key ed25519.PublicKey) *signing.SnapshotHost {
	for i := range s.Hosts {
		if s.Hosts[i].HostKey.Equal(key) {
			return &s.Hosts[i]
		}
	}
	return nil
}

// hostNames writes a list of host names, or "no host".
func hostNames(names []string) string {
	if len(names) == 0 {
		return "no host"
	}
	return strings.Join(names, ", ")
}
