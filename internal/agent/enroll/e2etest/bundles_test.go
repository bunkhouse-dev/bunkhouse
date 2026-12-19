// Package e2etest publishes the bundles of the container test of enrollment
// (packaging/install/container-test.sh). It is a test so that it can use the
// test organisation of verifytest, whose keys protect nothing; the script
// builds it with `go test -c` and runs it inside each container.
//
// It does nothing unless E2E_DIR is set. With E2E_DIR set it runs one
// step, chosen with -test.run:
//
//   - TestBundles/first writes E2E_DIR/anchor and E2E_DIR/bundle.json, a
//     bundle whose snapshot lists one host, dev-1, which is not this one;
//   - TestBundles/listed replaces bundle.json with the next one, whose
//     snapshot also lists the host E2E_HOST_KEY with E2E_AGE_RECIPIENT on
//     the tag dev, and in which sarah's only key is E2E_SARAH_KEY. The tag
//     dev shares /srv/ml-research with ml-research (priya and sarah),
//     read-only for oncall (tim), and /mnt/nas/ml, which needs the mount
//     /mnt/nas. It limits each person's account to 2G, 1.5 CPUs and 512
//     tasks.
//   - TestBundles/folders: the same, numbered E2E_SERIAL, with three more
//     folders of ml-research for the running service to keep:
//     /data/ml-research, /scratch/ml-research and /shared/ml-research.
//
// The protected host is a second run of first, then of these, under the
// same organisation:
//
//   - TestBundles/protected: the snapshot after first's lists the host
//     E2E_HOST_KEY as inf-2 on the protected tag inference, which is not
//     admin-only and has no standing admin, and the admin account
//     sarah-admin, UID 25042, whose only key is E2E_SARAH_ADMIN_KEY. sarah,
//     whose only key is E2E_SARAH_KEY, may log in on inference.
//   - TestBundles/ticket: the same, numbered E2E_SERIAL, with a ticket for
//     sarah-admin on tag:inference from now to now + E2E_TICKET_SECONDS. It
//     writes the ticket to E2E_DIR/ticket.json and its expires_at to
//     E2E_DIR/ticket-expires.
//   - TestBundles/nfs: the bundle of the NFS test across two hosts, as
//     nfsPayload says.
//   - TestBundles/revoked: numbered E2E_SERIAL, the next snapshot, which
//     puts the approval_id of E2E_DIR/ticket.json in revoked_approvals. The
//     bundle still carries the ticket, which a host must not honour (C2,
//     "Drop": a ticket that is revoked "is simply not honoured").
//
// The organisation is made again from fixed seeds at each step, dated from
// E2E_DIR/base, which the first step writes, so every step signs under one
// admins chain and the anchor stays the same.
package e2etest

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/sopsfile/agex25519"
)

type org struct {
	*verifytest.Org
	s1, s2 verifytest.Snap
	base   int64
}

func newOrg(t *testing.T, dir string) org {
	b, err := os.ReadFile(filepath.Join(dir, "base"))
	if err != nil {
		t.Fatal(err)
	}
	base, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	// Each snapshot is signed an hour after the one before, so the third
	// is an hour before base.
	o := org{Org: verifytest.NewOrg(t, base-4*3600), base: base}
	o.s1 = o.FirstSnapshot(base - 3*3600)
	o.s2 = o.NextSnapshot(o.s1, func(s *signing.Snapshot) { verifytest.AddDelegatedHost(s, "dev-1", "dev") })
	return o
}

func write(t *testing.T, path string, b []byte) {
	t.Helper()
	tmp := path + ".new"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func TestBundles(t *testing.T) {
	dir := os.Getenv("E2E_DIR")
	if dir == "" {
		t.Skip("E2E_DIR is not set: this runs inside the container test only")
	}
	t.Run("first", func(t *testing.T) {
		now := time.Now().Unix()
		write(t, filepath.Join(dir, "base"), []byte(strconv.FormatInt(now-60, 10)+"\n"))
		o := newOrg(t, dir)
		anchor := signing.Anchor{OrgID: verifytest.OrgID, Version: 1, RecordHash: o.First().Hash, PolicySerial: 1, SnapshotHash: o.s1.Hash}
		write(t, filepath.Join(dir, "anchor"), []byte(anchor.String()+"\n"))
		p := o.DelegatedPayload(t, 7, o.s2, o.s1)
		p.IssuedAt = o.base
		write(t, filepath.Join(dir, "bundle.json"), o.Bundle(p))
	})
	t.Run("listed", func(t *testing.T) {
		write(t, filepath.Join(dir, "bundle.json"), newOrg(t, dir).listed(t, 8))
	})
	t.Run("folders", func(t *testing.T) {
		write(t, filepath.Join(dir, "bundle.json"), newOrg(t, dir).listed(t, serial(t),
			signing.SharedFolder{Path: "/data/ml-research", Group: "ml-research"},
			signing.SharedFolder{Path: "/scratch/ml-research", Group: "ml-research"},
			signing.SharedFolder{Path: "/shared/ml-research", Group: "ml-research"},
		))
	})
	t.Run("protected", func(t *testing.T) {
		o := newOrg(t, dir)
		s3 := o.protected(t)
		write(t, filepath.Join(dir, "bundle.json"), o.Bundle(o.protectedPayload(t, 8, nil, s3, o.s1, o.s2)))
	})
	t.Run("ticket", func(t *testing.T) {
		o := newOrg(t, dir)
		s3 := o.protected(t)
		seconds, err := strconv.ParseInt(os.Getenv("E2E_TICKET_SECONDS"), 10, 64)
		if err != nil || seconds <= 0 {
			t.Fatalf("E2E_TICKET_SECONDS: %q", os.Getenv("E2E_TICKET_SECONDS"))
		}
		now := time.Now().Unix()
		ticket := &signing.Ticket{
			Account:         adminName,
			UID:             adminUID,
			Target:          signing.TicketTarget{Tag: "inference"},
			MinPolicySerial: s3.PolicySerial,
			IssuedAt:        now,
			ExpiresAt:       now + seconds,
			Reason:          "container test",
		}
		e := o.SignTicket(ticket)
		file, err := signed.WriteTicket(e)
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, "ticket.json"), file)
		write(t, filepath.Join(dir, "ticket-expires"), []byte(strconv.FormatInt(ticket.ExpiresAt, 10)+"\n"))
		p := o.protectedPayload(t, serial(t), []signing.Envelope{e}, s3, o.s1, o.s2)
		write(t, filepath.Join(dir, "bundle.json"), o.Bundle(p))
	})
	t.Run("nfs", func(t *testing.T) {
		o := newOrg(t, dir)
		p := o.nfsPayload(t)
		// The payload as a host reads it, before it goes out.
		b, err := outer.Build(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := outer.Parse(b); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, "bundle.json"), o.Bundle(p))
	})
	t.Run("revoked", func(t *testing.T) {
		o := newOrg(t, dir)
		s3 := o.protected(t)
		b, err := os.ReadFile(filepath.Join(dir, "ticket.json"))
		if err != nil {
			t.Fatal(err)
		}
		e, err := signed.ReadTicket(b)
		if err != nil {
			t.Fatal(err)
		}
		ticket, err := signing.ParseTicket(e.Payload)
		if err != nil {
			t.Fatal(err)
		}
		s4 := o.NextSnapshot(s3, func(s *signing.Snapshot) { s.RevokedApprovals = []string{ticket.ApprovalID} })
		p := o.protectedPayload(t, serial(t), []signing.Envelope{e}, s4, o.s1, o.s2, s3)
		write(t, filepath.Join(dir, "bundle.json"), o.Bundle(p))
	})
}

// nfsPayload is the payload numbered E2E_SERIAL of the NFS test across two
// hosts (packaging/install/nfs-hosts-test.sh): the snapshot after first's
// lists E2E_HOST_KEY as files-01, the one host of the delegated tag files,
// and E2E_CLIENT_HOST_KEY as dev-2 on dev, each with its age recipient, a
// new one for files-01 when E2E_AGE_RECIPIENT is empty.
// priya and sarah log in on both; priya is in the 20 groups nfs01 to
// nfs20, GIDs 40301 to 40320. With E2E_NFS=on, files-01 exports
// /data/projects as projects to E2E_NETWORK, or with none to the tailnet
// addresses of its mounts, at E2E_SERVER_ADDRESS if set, with the
// shared folders /data/projects/deep for nfs20 and /data/projects/team for
// ml-research (priya and sarah), and dev mounts it at
// /shared/projects; with E2E_NFS=off neither tag has any of it. With
// E2E_HOMES=on, whatever E2E_NFS says, files-01 also exports /data/home as
// home, with homes, on the same terms, dev mounts it at /shared/home, and
// the team baseline has .bunkhouse-nfs-test.
func (o org) nfsPayload(t *testing.T) *outer.Payload {
	t.Helper()
	clientKey, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(os.Getenv("E2E_CLIENT_HOST_KEY"), "ed25519:"))
	if err != nil || len(clientKey) != ed25519.PublicKeySize {
		t.Fatalf("E2E_CLIENT_HOST_KEY: %v", err)
	}
	// A server that is never enrolled has no recipient: it gets a new one.
	serverRecipient := os.Getenv("E2E_AGE_RECIPIENT")
	if serverRecipient == "" {
		id, err := agex25519.Generate()
		if err != nil {
			t.Fatal(err)
		}
		serverRecipient = id.Recipient()
	}
	s3 := o.NextSnapshot(o.s2, func(s *signing.Snapshot) {
		s.Tags = append(s.Tags, signing.SnapshotTag{Name: "files", Kind: signing.Delegated})
		slices.SortFunc(s.Tags, func(a, b signing.SnapshotTag) int { return strings.Compare(a.Name, b.Name) })
		s.Hosts = append(s.Hosts,
			signing.SnapshotHost{Name: "files-01", HostKey: hostKey(t), AgeRecipient: serverRecipient, Tags: []string{"files"}, EnrolledAt: s.SignedAt},
			signing.SnapshotHost{Name: "dev-2", HostKey: clientKey, AgeRecipient: os.Getenv("E2E_CLIENT_AGE_RECIPIENT"), Tags: []string{"dev"}, EnrolledAt: s.SignedAt},
		)
		slices.SortFunc(s.Hosts, func(a, b signing.SnapshotHost) int { return strings.Compare(a.Name, b.Name) })
	})
	p := o.DelegatedPayload(t, serial(t), s3, o.s1, o.s2)
	p.IssuedAt = time.Now().Unix() - 5
	setSarahKey(t, p)
	for i := 1; i <= 20; i++ {
		p.Groups = append(p.Groups, outer.Group{Name: fmt.Sprintf("nfs%02d", i), GID: int64(40300 + i), Members: []string{"priya"}})
	}
	slices.SortFunc(p.Groups, func(a, b outer.Group) int { return strings.Compare(a.Name, b.Name) })
	dev := *p.Tags[0].Delegated
	files := outer.Tag{Name: "files", Login: []string{"priya", "sarah"}, Delegated: &outer.Delegated{Sudo: []string{}}}
	if os.Getenv("E2E_NFS") == "on" {
		export := signing.NFSExport{Name: "projects", Path: "/data/projects", Address: os.Getenv("E2E_SERVER_ADDRESS")}
		if n := os.Getenv("E2E_NETWORK"); n != "" {
			export.Network = []string{n}
		}
		files.Delegated.NFSExports = []signing.NFSExport{export}
		files.Delegated.SharedFolders = []signing.SharedFolder{{Path: "/data/projects/deep", Group: "nfs20"}, {Path: "/data/projects/team", Group: "ml-research"}}
		dev.NFSMounts = []signing.NFSMount{{From: "files", Export: "projects", Path: "/shared/projects"}}
	}
	if os.Getenv("E2E_HOMES") == "on" {
		home := signing.NFSExport{Name: "home", Path: "/data/home", Address: os.Getenv("E2E_SERVER_ADDRESS"), Homes: true}
		if n := os.Getenv("E2E_NETWORK"); n != "" {
			home.Network = []string{n}
		}
		files.Delegated.NFSExports = append(files.Delegated.NFSExports, home)
		dev.NFSMounts = append(dev.NFSMounts, signing.NFSMount{From: "files", Export: "home", Path: "/shared/home"})
		slices.SortFunc(files.Delegated.NFSExports, func(a, b signing.NFSExport) int { return strings.Compare(a.Name, b.Name) })
		slices.SortFunc(dev.NFSMounts, func(a, b signing.NFSMount) int { return strings.Compare(a.Path, b.Path) })
		p.Dotfiles = append(p.Dotfiles, outer.Dotfile{Path: ".bunkhouse-nfs-test", Mode: outer.ModeFile, Content: []byte("from the team baseline\n")})
		slices.SortFunc(p.Dotfiles, func(a, b outer.Dotfile) int { return strings.Compare(a.Path, b.Path) })
	}
	p.Tags[0].Delegated = &dev
	p.Tags = append(p.Tags, files)
	slices.SortFunc(p.Tags, func(a, b outer.Tag) int { return strings.Compare(a.Name, b.Name) })
	return p
}

// The admin account of the protected run: sarah's, whose UID is 10042 in
// C2's example, so 25042 (C2, Identity: the owner's UID plus 15000).
const (
	adminName = "sarah-admin"
	adminUID  = 25042
)

// protected returns the snapshot after first's for the protected run: it
// lists this host as inf-2 on the protected tag inference and has the admin
// account sarah-admin, added by this snapshot, with the one key
// E2E_SARAH_ADMIN_KEY.
func (o org) protected(t *testing.T) verifytest.Snap {
	t.Helper()
	key, err := sshsig.ParsePublicKey(keyLine(t, "E2E_SARAH_ADMIN_KEY"))
	if err != nil {
		t.Fatalf("E2E_SARAH_ADMIN_KEY: %v", err)
	}
	return o.NextSnapshot(o.s2, func(s *signing.Snapshot) {
		signingtest.AddProtectedTag(s, "inference", false, nil, nil)
		s.Hosts = append(s.Hosts, signing.SnapshotHost{
			Name: "inf-2", HostKey: hostKey(t), AgeRecipient: os.Getenv("E2E_AGE_RECIPIENT"), Tags: []string{"inference"}, EnrolledAt: s.SignedAt,
		})
		slices.SortFunc(s.Hosts, func(a, b signing.SnapshotHost) int { return strings.Compare(a.Name, b.Name) })
		signingtest.AddAdminAccount(s, "sarah", adminUID-15000, s.PolicySerial, key)
	})
}

// protectedPayload returns the payload numbered serial of a protected host
// that privileged lists, issued a few seconds ago: sarah, with her one key
// E2E_SARAH_KEY, may log in on inference, and the tickets are carried.
func (o org) protectedPayload(t *testing.T, serial int64, tickets []signing.Envelope, privileged verifytest.Snap, lineage ...verifytest.Snap) *outer.Payload {
	t.Helper()
	p := o.ProtectedPayload(t, serial, []string{"sarah"}, tickets, privileged, lineage...)
	p.IssuedAt = time.Now().Unix() - 5
	setSarahKey(t, p)
	return p
}

// serial is the bundle's serial number, from E2E_SERIAL.
func serial(t *testing.T) int64 {
	t.Helper()
	n, err := strconv.ParseInt(os.Getenv("E2E_SERIAL"), 10, 64)
	if err != nil || n <= 8 {
		t.Fatalf("E2E_SERIAL must be a number above 8: %q", os.Getenv("E2E_SERIAL"))
	}
	return n
}

// listed returns the bundle numbered serial, issued a few seconds ago, whose
// snapshot also lists the host E2E_HOST_KEY with E2E_AGE_RECIPIENT as dev-2
// on the tag dev, and in which sarah's only key is E2E_SARAH_KEY. The tag
// shares /srv/ml-research with ml-research, read-only for oncall,
// /mnt/nas/ml, which needs the mount /mnt/nas, and the folders more, and
// limits each person's account to 2G, 1.5 CPUs and 512 tasks.
func (o org) listed(t *testing.T, serial int64, more ...signing.SharedFolder) []byte {
	t.Helper()
	s3 := o.NextSnapshot(o.s2, func(s *signing.Snapshot) {
		s.Hosts = append(s.Hosts, signing.SnapshotHost{
			Name: "dev-2", HostKey: hostKey(t), AgeRecipient: os.Getenv("E2E_AGE_RECIPIENT"), Tags: []string{"dev"}, EnrolledAt: s.SignedAt,
		})
	})
	p := o.DelegatedPayload(t, serial, s3, o.s1, o.s2)
	p.IssuedAt = time.Now().Unix() - 5
	setSarahKey(t, p)
	d := *p.Tags[0].Delegated
	d.SharedFolders = append([]signing.SharedFolder{
		{Path: "/mnt/nas/ml", Group: "ml-research", NeedsMount: "/mnt/nas"},
		{Path: "/srv/ml-research", Group: "ml-research", ReadOnlyFor: "oncall"},
	}, more...)
	slices.SortFunc(d.SharedFolders, func(a, b signing.SharedFolder) int { return strings.Compare(a.Path, b.Path) })
	p.Tags[0].Delegated = &d
	// Per-person limits: 2G, 1.5 CPUs and 512 tasks.
	p.Tags[0].UserLimits = &outer.UserLimits{MemoryMax: 2 << 30, CPUQuota: 150, TasksMax: 512}
	return o.Bundle(p)
}

// hostKey is E2E_HOST_KEY, the host key enroll printed.
func hostKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(os.Getenv("E2E_HOST_KEY"), "ed25519:"))
	if err != nil || len(key) != ed25519.PublicKeySize {
		t.Fatalf("E2E_HOST_KEY: %v", err)
	}
	return key
}

// keyLine returns the SSH public key in the environment variable name
// without its comment.
func keyLine(t *testing.T, name string) string {
	t.Helper()
	fields := strings.Fields(os.Getenv(name))
	if len(fields) < 2 {
		t.Fatalf("%s is not an SSH public key", name)
	}
	return fields[0] + " " + fields[1]
}

// setSarahKey makes E2E_SARAH_KEY sarah's only key in p.
func setSarahKey(t *testing.T, p *outer.Payload) {
	t.Helper()
	i := slices.IndexFunc(p.Accounts, func(a outer.Account) bool { return a.Username == "sarah" })
	if i < 0 {
		t.Fatal("no sarah in the example")
	}
	p.Accounts[i].Keys = []string{keyLine(t, "E2E_SARAH_KEY")}
}
