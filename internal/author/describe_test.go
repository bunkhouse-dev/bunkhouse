package author

import (
	"crypto/ed25519"
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

// describeOf runs describe on c and returns what it wrote.
func describeOf(c change) string {
	var b strings.Builder
	describe(&b, c)
	return b.String()
}

// wantLines fails the test for each line of want that got does not hold.
func wantLines(t *testing.T, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("the description does not say %q:\n%s", w, got)
		}
	}
}

// C1: "Before it asks for a touch, the tool shows the difference in
// authority between the base's snapshot and what is about to be signed."
// Every kind of entry, gained, changed and lost, is in the list.
func TestDescribeEveryChange(t *testing.T) {
	key := func(keyType string) *sshsig.PublicKey { return sshsigtest.NewSoftKey(t, keyType, "ssh:").Public() }
	tomOld, tomNew, tomKept, sam := key(sshsig.KeyTypeEd25519), key(sshsig.KeyTypeEd25519), key(sshsig.KeyTypeEd25519SK), key(sshsig.KeyTypeEd25519)
	priya := key(sshsig.KeyTypeECDSASK)
	hostKey1, hostKey2 := ed25519.PublicKey(make([]byte, 32)), ed25519.PublicKey(append(make([]byte, 31), 1))
	acctOld, acctNew := key(sshsig.KeyTypeEd25519), key(sshsig.KeyTypeEd25519)

	baseRecord := &signing.AdminsRecord{
		OrgID: "org-7f3k2m9xq4", Version: 3, Epoch: 1,
		Quorum: signing.Quorum{Admins: 1, Privileged: 1, Approval: 1},
		TTL:    signing.TTL{Login: 7 * 86400, Privileged: 86400},
		Admins: []signing.Admin{{Name: "sam", Keys: []*sshsig.PublicKey{sam}}, {Name: "tim", Keys: []*sshsig.PublicKey{tomKept, tomOld}}},
		BundleKeys: []signing.BundleKey{
			{ID: "build-old", Key: hostKey1, NotAfter: 1800000000},
			{ID: "build-kept", Key: hostKey2, NotAfter: 1800000000},
		},
	}
	newRecord := &signing.AdminsRecord{
		OrgID: "org-7f3k2m9xq4", Version: 4, Epoch: 2,
		Quorum:              signing.Quorum{Admins: 2, Privileged: 1, Approval: 1},
		TTL:                 signing.TTL{Login: 86400, Privileged: 1800},
		RequireSecurityKeys: true,
		Admins:              []signing.Admin{{Name: "priya", Keys: []*sshsig.PublicKey{priya}}, {Name: "tim", Keys: []*sshsig.PublicKey{tomKept, tomNew}}},
		BundleKeys: []signing.BundleKey{
			{ID: "build-kept", Key: hostKey2, NotAfter: 1800000000},
			{ID: "build-new", Key: hostKey1, NotAfter: 1803859200},
		},
	}
	baseSnap := &signing.Snapshot{
		PolicySerial: 18, Hash: signing.HashOf([]byte("18")),
		Hosts: []signing.SnapshotHost{
			{Name: "gone-1", HostKey: hostKey1, AgeRecipient: "age1gone", Tags: []string{"dev"}, EnrolledAt: 1},
			{Name: "inf-1", HostKey: hostKey1, AgeRecipient: "age1old", Tags: []string{"dev"}, EnrolledAt: 1},
		},
		Tags: []signing.SnapshotTag{
			{Name: "dev", Kind: signing.Delegated},
			{Name: "gone", Kind: signing.Delegated},
			{Name: "gpu", Kind: signing.Protected, StandingAdmins: []string{"sam-admin"}, AllowedLocalGroups: []string{"render"}, Addons: []string{"nvidia"}},
		},
		AdminAccounts: []signing.AdminAccount{
			{Name: "sam-admin", UID: 25001, Since: 1, Keys: []*sshsig.PublicKey{acctOld}},
			{Name: "tim-admin", UID: 25000, Since: 1, Keys: []*sshsig.PublicKey{acctOld}},
		},
		Secrets: []signing.SnapshotSecret{
			{Name: "gone-token", Generation: 1, Tags: []string{"dev"}, Readers: signing.ReadersRoot},
			{Name: "hf-token", Generation: 1, Tags: []string{"dev"}, Readers: signing.ReadersRoot},
		},
		RevokedApprovals: []string{"apr-old"},
	}
	snap := &signing.Snapshot{
		PolicySerial: 19,
		Hosts: []signing.SnapshotHost{
			{Name: "inf-1", HostKey: hostKey2, AgeRecipient: "age1new", Tags: []string{"gpu"}, EnrolledAt: 2},
			{Name: "new-1", HostKey: hostKey2, AgeRecipient: "age1fresh", Tags: []string{"dev"}, EnrolledAt: 3},
		},
		Tags: []signing.SnapshotTag{
			{Name: "dev", Kind: signing.Protected, AdminOnly: true},
			{Name: "gpu", Kind: signing.Protected, StandingAdmins: []string{"tim-admin"}, AllowedLocalGroups: []string{"video"}, Addons: []string{"rocm"}},
			{Name: "lab", Kind: signing.Protected, AdminOnly: true, StandingAdmins: []string{"tim-admin"}, Addons: []string{"nvidia"}},
			{Name: "ops", Kind: signing.Protected, AllowedLocalGroups: []string{"docker"}},
			{Name: "web", Kind: signing.Protected},
		},
		AdminAccounts: []signing.AdminAccount{
			{Name: "priya-admin", UID: 25002, Since: 19, Keys: []*sshsig.PublicKey{acctNew}},
			{Name: "tim-admin", UID: 25003, Since: 19, Keys: []*sshsig.PublicKey{acctNew}, Dotfiles: []signing.SignedDotfile{{Path: ".bashrc", Mode: 420}}},
		},
		Secrets: []signing.SnapshotSecret{
			{Name: "db-pass", Generation: 1, Tags: []string{"ops"}, Readers: signing.ReadersRoot},
			{Name: "hf-token", Generation: 2, Tags: []string{"gpu"}, Readers: signing.ReadersGroup, Group: "ml", GID: 40100},
			{Name: "wandb", Generation: 1, Tags: []string{"gpu"}, Readers: signing.ReadersGroup, Group: "ml", GID: 40100},
		},
		RevokedApprovals: []string{"apr-new"},
	}
	got := describeOf(change{baseRecord: baseRecord, newRecord: newRecord, baseSnapshot: baseSnap, snapshot: snap,
		outstanding: []load.Finding{{Message: "sam is removed and still has the admin account sam-admin"}}})

	wantLines(t, got,
		"against the accepted policy (admins record version 3, snapshot 18)",
		"Admins (admins.yaml), signed as admins record version 4",
		"epoch 1 -> 2: hosts take this as the recovery from a poisoned serial",
		"+ priya becomes an admin and can sign policy, with the key "+priya.Fingerprint()+" (sk-ecdsa-sha2-nistp256@openssh.com, a security key)",
		"+ tim gains the signing key "+tomNew.Fingerprint()+" (ssh-ed25519, a key in a file or an agent)",
		"- tim loses the signing key "+tomOld.Fingerprint(),
		"- sam is no longer an admin and loses all signing authority",
		"quorums change from admins 1, privileged 1, approval 1",
		"hosts trust a bundle for 24h for logins and 30m for admin accounts and sudo",
		"every signing key must be a security key",
		"+ bundle key build-new (ed25519 "+signing.EncodeBase64(hostKey1)+") can sign bundles until 2027-03-01T00:00:00Z",
		"- bundle key build-old is retired and can never be listed again",
		"A key kept in a file or an agent signs for whatever can use it",

		"Snapshot 19, replacing 18",
		"+ host new-1 is in the signed host list, with tags dev, host key ed25519:"+signing.EncodeBase64(hostKey2)+" and age recipient age1fresh",
		"~ host inf-1: tags dev -> gpu",
		"~ host inf-1 gets another host key: ed25519:"+signing.EncodeBase64(hostKey1)+" -> ed25519:"+signing.EncodeBase64(hostKey2),
		"~ host inf-1 gets another age recipient: age1old -> age1new",
		"~ host inf-1: enrolled_at 1970-01-01T00:00:01Z -> 1970-01-01T00:00:02Z",
		"- host gone-1 leaves the signed host list",

		"~ tag dev: kind delegated -> protected",
		"~ tag dev: admin_only false -> true",
		"+ tag gpu: standing admin tim-admin: root at all times on its machines",
		"- tag gpu: standing admin sam-admin",
		"+ tag gpu: allowed local group video\n",
		"- tag gpu: allowed local group render",
		"+ tag gpu: add-on rocm",
		"- tag gpu: add-on nvidia",
		"+ tag lab (protected): admin only; standing admins tim-admin; add-ons nvidia\n",
		"+ tag ops (protected): allowed local groups docker\n",
		"+ tag web (protected)\n",
		"- tag gone (delegated) is removed, with everything it granted",

		"+ admin account priya-admin (uid 25002) is created, with the key "+acctNew.Fingerprint(),
		"; since 19\n",
		"~ admin account tim-admin: uid 25000 -> 25003",
		"~ admin account tim-admin is reinstated: since 1 -> 19, and every hold on it ends",
		"+ admin account tim-admin gains the key "+acctNew.Fingerprint(),
		"- admin account tim-admin loses the key "+acctOld.Fingerprint(),
		"+ admin account tim-admin: dotfile .bashrc (mode 644)",
		"- admin account sam-admin is revoked",

		"+ secret db-pass goes to tags ops (no machine has them yet), read by root only\n",
		"give its value once this is signed: bunkhouse secret set db-pass",
		"+ secret wandb goes to tags gpu (machines inf-1), read by group ml (gid 40100)\n",
		"~ secret hf-token: tags dev -> gpu",
		"~ secret hf-token: read by root only -> group ml (gid 40100)",
		"~ secret hf-token: generation 1 -> 2: no machine delivers a value written for the old one",
		"- secret hf-token: machine gone-1\n",
		"its scope changes, so machines refuse its current file: write it again once this is signed (bunkhouse secret set hf-token)",
		"- secret gone-token is no longer delivered: machines remove it (machines gone-1, inf-1)",

		"Admin dotfiles that changed:\n  people/admin-dotfiles/tim/.bashrc, new for tim-admin (mode 644):\n      content not at hand: none -> ",

		"+ revoked ticket apr-new\n",
		"- revoked ticket apr-old\n",

		"admins 2: distinct admins who must sign a change to admins.yaml",
		"on tag gpu: video",
		"on tag ops: docker",
		"Signing a group here accepts everything that group can do",
		"Still outstanding for removed people:\n  sam is removed and still has the admin account sam-admin\n",
		"none in approvals/; a new admins record ends every ticket signed under the one before it",
	)
	if strings.Contains(got, "Nothing changes") {
		t.Errorf("a change with entries says nothing changes:\n%s", got)
	}
}

// What the description says when nothing in the snapshot changes, and the
// smaller cases of the admins: a second admin, and security keys no longer
// required.
func TestDescribeQuiet(t *testing.T) {
	tim := sshsigtest.NewSoftKey(t, sshsig.KeyTypeEd25519SK, "ssh:").Public()
	priya := sshsigtest.NewSoftKey(t, sshsig.KeyTypeECDSASK, "ssh:").Public()
	one := &signing.AdminsRecord{
		Version: 1, Epoch: 1, Quorum: signing.Quorum{Admins: 1, Privileged: 1, Approval: 1},
		TTL: signing.TTL{Login: 30 * 86400, Privileged: 86400}, RequireSecurityKeys: true,
		Admins: []signing.Admin{{Name: "tim", Keys: []*sshsig.PublicKey{tim}}},
	}
	two := &signing.AdminsRecord{
		Version: 2, Epoch: 1, Quorum: one.Quorum, TTL: one.TTL,
		Admins: []signing.Admin{{Name: "priya", Keys: []*sshsig.PublicKey{priya}}, {Name: "tim", Keys: []*sshsig.PublicKey{tim}}},
	}
	snap := &signing.Snapshot{PolicySerial: 5, Tags: []signing.SnapshotTag{{Name: "dev", Kind: signing.Delegated}}}
	next := &signing.Snapshot{PolicySerial: 6, Tags: snap.Tags}

	// A bump: the same snapshot content under the same record.
	got := describeOf(change{baseRecord: one, baseSnapshot: snap, snapshot: next})
	wantLines(t, got,
		"Admins (admins.yaml): unchanged, still admins record version 1",
		"Nothing changes in authority: this is a bump.",
		"Every allowed local group:\n  none\n",
		"Still outstanding for removed people:\n  none\n",
		"Live tickets this change affects:\n  none\n",
	)

	// A second admin: the snapshot is signed again under the new record.
	got = describeOf(change{baseRecord: one, newRecord: two, baseSnapshot: snap, snapshot: next})
	wantLines(t, got,
		"+ priya becomes an admin",
		"changing the admins still takes one admin's signature: quorum.admins stays 1",
		"signing keys need no longer be security keys",
		"Nothing changes in what the snapshot grants; it is signed again under the new admins record.",
	)
	for _, not := range []string{"A key kept in a file", "quorums change", "hosts trust a bundle"} {
		if strings.Contains(got, not) {
			t.Errorf("the description says %q, and nothing calls for it:\n%s", not, got)
		}
	}
}

// C1's durations: "a whole number and one unit", the largest that divides.
func TestDuration(t *testing.T) {
	for seconds, want := range map[int64]string{300: "5m", 5400: "90m", 3600: "1h", 86400: "24h", 2 * 86400: "2d", 30 * 86400: "30d", 36 * 3600: "36h"} {
		if got := duration(seconds); got != want {
			t.Errorf("duration(%d) = %q, want %q", seconds, got, want)
		}
	}
}

// C1: before the touch, "the content diff of every admin dotfile that
// changed", as a unified diff against the base's bytes, and sizes and
// hashes for a file that is not text; and secret changes in words, with
// the members of the reader group.
func TestDescribeAdminDotfilesAndSecrets(t *testing.T) {
	file := func(path string, data string) load.FileEntry {
		return load.FileEntry{Path: path, Mode: load.ModeFile, Data: []byte(data)}
	}
	signed := func(f load.FileEntry) signing.SignedDotfile {
		return signing.SignedDotfile{Path: f.Path, Mode: f.Mode, Hash: signing.HashOf(f.Data)}
	}
	oldRC, newRC := file(".bashrc", "set -o vi\nalias ll='ls -l'\n"), file(".bashrc", "set -o vi\nalias ll='ls -la'\n")
	gone, added := file(".inputrc", "set bell-style none\n"), file(".vimrc", "set number\n")
	oldBin, newBin := file("bin/tool", "\x00\x01"), file("bin/tool", "\x00\x02\x03")
	newBin.Mode = load.ModeExecutable
	mode := file(".profile", "x\n")
	modeNew := mode
	modeNew.Mode = load.ModeExecutable

	record := &signing.AdminsRecord{Version: 1, Quorum: signing.Quorum{Admins: 1, Privileged: 1, Approval: 1}}
	base := &signing.Snapshot{
		PolicySerial: 4,
		Hosts:        []signing.SnapshotHost{{Name: "gpu-3", Tags: []string{"gpu"}}, {Name: "gpu-4", Tags: []string{"gpu"}}, {Name: "inf-1", Tags: []string{"inference"}}},
		AdminAccounts: []signing.AdminAccount{{Name: "tim-admin", Dotfiles: []signing.SignedDotfile{
			signed(oldRC), signed(gone), signed(mode), signed(oldBin)}}},
		Secrets: []signing.SnapshotSecret{{Name: "hf-token", Generation: 1, Tags: []string{"inference"}, Readers: signing.ReadersRoot}},
	}
	snap := &signing.Snapshot{
		PolicySerial: 5, Hosts: base.Hosts,
		AdminAccounts: []signing.AdminAccount{{Name: "tim-admin", Dotfiles: []signing.SignedDotfile{
			signed(newRC), signed(modeNew), signed(added), signed(newBin)}}},
		Secrets: []signing.SnapshotSecret{{Name: "hf-token", Generation: 1, Tags: []string{"gpu"}, Readers: signing.ReadersGroup, Group: "ml-research", GID: 40107,
			EnvVar: "HF_TOKEN", Services: []string{"train.service"}}},
	}
	got := describeOf(change{baseRecord: record, baseSnapshot: base, snapshot: snap,
		baseAdminFiles: map[string][]load.FileEntry{"tim": {oldRC, gone, mode, oldBin}},
		adminFiles:     map[string][]load.FileEntry{"tim": {newRC, modeNew, added, newBin}},
		members:        func(g string) []string { return map[string][]string{"ml-research": {"priya", "sarah"}}[g] },
	})
	wantLines(t, got,
		"~ admin account tim-admin: dotfile .bashrc changes\n",
		"+ admin account tim-admin: dotfile .vimrc (mode 644)\n",
		"- admin account tim-admin: dotfile .inputrc is removed\n",
		"Admin dotfiles that changed:\n",
		"  people/admin-dotfiles/tim/.bashrc, for tim-admin:\n"+
			"      --- people/admin-dotfiles/tim/.bashrc (accepted policy)\n"+
			"      +++ people/admin-dotfiles/tim/.bashrc (this change)\n"+
			"      @@ -1,2 +1,2 @@\n"+
			"       set -o vi\n"+
			"      -alias ll='ls -l'\n"+
			"      +alias ll='ls -la'\n",
		"  people/admin-dotfiles/tim/.inputrc, removed from tim-admin:\n"+
			"      --- people/admin-dotfiles/tim/.inputrc (accepted policy)\n"+
			"      +++ /dev/null\n",
		"  people/admin-dotfiles/tim/.profile, for tim-admin: mode 644 -> 755, content unchanged\n",
		"  people/admin-dotfiles/tim/.vimrc, new for tim-admin (mode 644):\n"+
			"      --- /dev/null\n"+
			"      +++ people/admin-dotfiles/tim/.vimrc (this change)\n"+
			"      @@ -0,0 +1 @@\n"+
			"      +set number\n",
		"  people/admin-dotfiles/tim/bin/tool, for tim-admin: mode 644 -> 755, and the content changes:\n"+
			"      not text: 2 bytes, "+signing.HashOf([]byte("\x00\x01")).String()+" -> 3 bytes, "+signing.HashOf([]byte("\x00\x02\x03")).String()+"\n",

		"~ secret hf-token: tags inference -> gpu\n",
		"+ secret hf-token: machine gpu-3\n",
		"+ secret hf-token: machine gpu-4\n",
		"- secret hf-token: machine inf-1\n",
		"~ secret hf-token: read by root only -> group ml-research (gid 40107): priya, sarah\n",
		"~ secret hf-token: environment variable none -> HF_TOKEN\n",
		"+ secret hf-token: service train.service\n",
		"its scope changes, so machines refuse its current file",
	)
}
