package setup

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/secrets"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/sopsfile"
)

const secretSyncUsage = `usage: bunkhouse secret sync [NAME...] [--via MACHINE] [options]

Encrypts secrets again for their recipients as the signed policy gives them
now: after a machine was added or taken out, a person joined or left a
reader group, or someone added a laptop key. With no NAME, every secret
whose file is not for its expected recipients. bunkhouse machine accept and
machine remove run it for you.

Each file is decrypted with this laptop's key and checked against its
signed entry first, and written again from nothing. A root-only secret,
which nobody away from its machines can read, is resealed on one of them:
over SSH as your admin account, with sudo, bunkhoused secret reseal writes
the new file (--via names the machine).

Options:
`

func (r *secretRun) sync(args []string) int {
	var via string
	fs := flag.NewFlagSet(r.env.Prog, flag.ContinueOnError)
	r.o.define(fs, false, false)
	fs.StringVar(&via, "via", "", "the machine a root-only secret is resealed on (default: each machine that gets it, in turn)")
	pos, code := parseMixed(r.env, fs, secretSyncUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	for _, n := range pos {
		if err := names.TagHostSecret(n); err != nil {
			return usageFail(r.env, "%q is not a secret's name: %v", n, err)
		}
	}
	if err := r.open(); err != nil {
		return r.fail(err)
	}
	failed := false
	v, err := r.valueChange("secret sync", "sync-secrets", "encrypt secrets again for their recipients", func(v *verified) ([]string, error) {
		list := pos
		if len(list) == 0 {
			for _, s := range v.st.Snapshot.Secrets {
				list = append(list, s.Name)
			}
		}
		var files []string
		for _, name := range list {
			o := r.syncOne(v, name, via, len(pos) > 0)
			if o.say != "" {
				r.ui.Say("%s", o.say)
			}
			failed = failed || o.failed
			if o.data == nil {
				continue
			}
			path := edit.SecretFile(name)
			err := writeIn(r.w.dir, path, o.data)
			clear(o.data)
			if err != nil {
				return files, err
			}
			files = append(files, path)
		}
		if len(files) == 0 {
			return nil, errNothing
		}
		return files, nil
	})
	switch {
	case errors.Is(err, errNothing):
		if !failed {
			r.ui.Say("Nothing to write.")
		}
	case err != nil:
		return r.fail(err)
	default:
		r.whatNext(v)
	}
	if failed {
		return cli.ExitFailure
	}
	return cli.ExitOK
}

// errNothing is a recipient sync that has nothing to write.
var errNothing = errors.New("nothing to write")

// syncOutcome is what a recipient sync of one secret came to.
type syncOutcome struct {
	// data is the new file, when there is one to write.
	data []byte

	// say is what to tell the person.
	say string

	// failed is a refusal: the run exits non-zero.
	failed bool
}

// syncOne works out the recipient sync of one secret: whether its file is
// for its expected recipients, and if not, the new file. C1, "How bunkhouse
// secret writes": "Before it re-encrypts a value that already exists, as a
// recipient sync does, ... it decrypts the file and makes the scope check";
// "A recipient sync needs someone who can decrypt."
//
// named is set when the person named the secret: a file that is up to date
// is then said to be so.
func (r *secretRun) syncOne(v *verified, name, via string, named bool) syncOutcome {
	st := v.st
	sec, ok := secrets.Find(st.Snapshot, name)
	if !ok {
		if _, _, err := st.Signed(name); err != nil {
			return syncOutcome{say: err.Error(), failed: true}
		}
		return syncOutcome{say: edit.NoSecret(st.Policy, name).Error(), failed: true}
	}
	if _, _, err := st.Signed(name); err != nil {
		return syncOutcome{say: err.Error(), failed: true}
	}
	rc, err := st.Recipients(st.Snapshot, name)
	if err != nil {
		return syncOutcome{say: err.Error(), failed: true}
	}
	want := rc.All()
	if len(want) == 0 {
		return syncOutcome{say: nobodyCouldRead(st.Describe(st.Snapshot, sec)).Error(), failed: true}
	}
	data, err := r.readSecretFile(name)
	if err != nil {
		return syncOutcome{say: err.Error(), failed: true}
	}
	if data == nil {
		return syncOutcome{say: fmt.Sprintf("%s has no file yet: give its value with bunkhouse secret set %s.", name, name)}
	}
	f, err := sopsfile.Parse(data)
	if err != nil {
		return syncOutcome{say: fmt.Sprintf("secrets/%s.sops.yaml: %v; bunkhouse secret set %s writes it again.", name, err, name), failed: true}
	}
	labelsOK := slices.Equal(f.Recipients(), want)
	upToDate := syncOutcome{}
	if named {
		upToDate.say = fmt.Sprintf("%s is up to date: its file is for %s.", name, recipientWords(rc))
	}
	if sec.Readers != signing.ReadersGroup {
		if labelsOK {
			return upToDate
		}
		return r.reseal(v, name, via, want)
	}
	id, err := r.laptopKey(st.OrgID)
	if err != nil {
		if labelsOK {
			return upToDate
		}
		return syncOutcome{say: fmt.Sprintf("%s needs encrypting again for %s, and you cannot decrypt it: %v. %s", name, recipientWords(rc), err, whoCan(st.Policy, f, name))}
	}
	value, err := st.Open(name, data, id, st.Snapshot)
	scopeNow := err == nil
	if errors.Is(err, sopsfile.ErrScope) {
		// Written for the accepted entry, before a change in hand
		// (PLAN, unclear line 3).
		value, err = st.Open(name, data, id, st.Base)
	}
	switch {
	case errors.Is(err, sopsfile.ErrNotMine):
		if labelsOK {
			return upToDate
		}
		return syncOutcome{say: fmt.Sprintf("%s needs encrypting again for %s, and your laptop key is not among its recipients. %s", name, recipientWords(rc), whoCan(st.Policy, f, name))}
	case err != nil:
		return syncOutcome{say: err.Error(), failed: true}
	}
	defer clear(value)
	if labelsOK && scopeNow {
		return upToDate
	}
	out, _, err := st.Seal(name, value, r.d.now())
	if err != nil {
		return syncOutcome{say: err.Error(), failed: true}
	}
	return syncOutcome{data: out, say: fmt.Sprintf("%s: encrypted again for %s.", name, recipientWords(rc))}
}

// whoCan says who can carry a secret's value over, from its file's labels.
func whoCan(p *load.Policy, f *sopsfile.File, name string) string {
	owner := map[string]string{}
	for _, rf := range p.Recipients {
		for _, rc := range rf.Recipients {
			owner[rc.V] = rf.Username
		}
	}
	var people []string
	for _, l := range f.Recipients() {
		if u := owner[l]; u != "" && !slices.Contains(people, u) {
			people = append(people, u)
		}
	}
	if len(people) == 0 {
		return fmt.Sprintf("No laptop key can read it: give its value again with bunkhouse secret set %s.", name)
	}
	return fmt.Sprintf("Someone whose laptop key can read it runs bunkhouse secret sync %s: %s; or give the value again with bunkhouse secret set %s.", name, strings.Join(people, ", "), name)
}

// reseal has a machine that delivers a root-only secret write its file for
// the expected recipients. C1, "Resealing on a host": the CLI "logs in there
// over SSH as the person's admin account and runs bunkhoused secret reseal
// NAME --snapshot HASH with sudo ... The CLI keeps the file only if it
// obeys the SOPS profile and its recipient labels are the expected
// recipients that the CLI computes itself. A host can do this only once it
// holds the snapshot the file is written for."
func (r *secretRun) reseal(v *verified, name, via string, want []string) syncOutcome {
	if !v.inHand.Accepted {
		return syncOutcome{say: fmt.Sprintf("%s is root-only, so it is resealed on one of its machines, and they hold the accepted policy (snapshot %d), not this change's: once this change is merged and built, run bunkhouse secret sync %s.",
			name, v.st.Base.PolicySerial, name)}
	}
	me := r.me(v.st.Policy, v.st.OrgID)
	if me == "" {
		return syncOutcome{say: fmt.Sprintf("%s is root-only and is resealed on one of its machines as your admin account: give --user, your username.", name), failed: true}
	}
	f, _ := sopsfile.Parse(mustData(r.readSecretFile(name)))
	var hosts []string
	for _, h := range v.st.Snapshot.Hosts {
		sec, _ := secrets.Find(v.st.Snapshot, name)
		if slices.ContainsFunc(h.Tags, func(t string) bool { return slices.Contains(sec.Tags, t) }) {
			hosts = append(hosts, h.Name)
		}
	}
	// The machines the file was written for first: a machine added since
	// cannot decrypt it.
	slices.SortStableFunc(hosts, func(a, b string) int {
		return boolOrder(holds(v.st.Snapshot, f, b), holds(v.st.Snapshot, f, a))
	})
	if via != "" {
		if !slices.Contains(hosts, via) {
			return syncOutcome{say: fmt.Sprintf("%s does not get %s: it goes to %s.", via, name, strings.Join(hosts, ", ")), failed: true}
		}
		hosts = []string{via}
	}
	var tried []string
	for _, h := range hosts {
		dest := me + "-admin@" + h
		args := []string{"sudo", "bunkhoused", "secret", "reseal", name, "--snapshot", v.st.Base.Hash.String()}
		var stderr strings.Builder
		out, err := r.sd.ssh(r.ctx, dest, args, &stderr)
		if err != nil {
			msg := fmt.Sprintf("%s: %v", h, err)
			if e := strings.TrimSpace(stderr.String()); e != "" {
				msg += ": " + e
			}
			tried = append(tried, msg)
			continue
		}
		nf, err := sopsfile.Parse(out)
		if err != nil {
			tried = append(tried, fmt.Sprintf("%s wrote a file outside the SOPS profile: %v", h, err))
			continue
		}
		if !slices.Equal(nf.Recipients(), want) {
			tried = append(tried, fmt.Sprintf("%s wrote a file for other recipients than the signed snapshot gives", h))
			continue
		}
		return syncOutcome{data: out, say: fmt.Sprintf("%s: resealed on %s for the machines %s.", name, h, strings.Join(hostNamesOf(v.st.Snapshot, want), ", "))}
	}
	return syncOutcome{say: fmt.Sprintf("%s is root-only and no machine resealed it (%s): give its value again with bunkhouse secret set %s.", name, strings.Join(tried, "; "), name), failed: true}
}

func mustData(b []byte, _ error) []byte { return b }

// holds reports whether the file f was written for the host called name.
func holds(s *signing.Snapshot, f *sopsfile.File, name string) bool {
	if f == nil {
		return false
	}
	for _, h := range s.Hosts {
		if h.Name == name {
			return slices.Contains(f.Recipients(), h.AgeRecipient)
		}
	}
	return false
}

func boolOrder(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// hostNamesOf names the hosts of s whose recipients are in list.
func hostNamesOf(s *signing.Snapshot, list []string) []string {
	var out []string
	for _, h := range s.Hosts {
		if slices.Contains(list, h.AgeRecipient) {
			out = append(out, h.Name)
		}
	}
	slices.Sort(out)
	return out
}

// secretsForMachine is the end of machine accept and machine remove, once
// the change is signed: in the same change, it encrypts again each secret
// on the machine's tags that this person can decrypt, and names the rest
// with the one command that fixes each. PLAN, section 1.3, "New and removed
// machines". On remove it also lists what the machine could read.
//
// A secret that cannot be synced here never fails the command: the machine
// change stands, and the person is told what is left.
func secretsForMachine(ctx context.Context, env *cli.Env, d deps, w *workspace, ui *prompter, ref, machine string, tags []string, removing bool) []string {
	tagNames := make([]string, len(tags))
	for i, t := range tags {
		tagNames[i] = strings.TrimPrefix(t, "tag:")
	}
	if !secretsOnTags(w.dir, tagNames) {
		return nil
	}
	r := &secretRun{ctx: ctx, env: env, d: d, sd: osSecretDeps(), ui: ui, w: w}
	v, err := r.verify(ref)
	if err != nil {
		ui.Say("The secrets on %s were not encrypted again: %v.", machine, err)
		return nil
	}
	on := func(s *signing.Snapshot) []string {
		var out []string
		for _, sec := range s.Secrets {
			if slices.ContainsFunc(sec.Tags, func(t string) bool { return slices.Contains(tagNames, t) }) {
				out = append(out, sec.Name)
			}
		}
		return out
	}
	list := on(v.st.Snapshot)
	could := on(v.st.Base)
	var files, synced []string
	for _, name := range list {
		o := r.syncOne(v, name, "", false)
		if o.data != nil {
			path := edit.SecretFile(name)
			if err := writeIn(w.dir, path, o.data); err != nil {
				ui.Say("%s was not encrypted again: %v.", name, err)
				continue
			}
			files = append(files, path)
			synced = append(synced, name)
			continue
		}
		if o.say != "" {
			ui.Say("%s", o.say)
		}
	}
	if len(synced) > 0 {
		verb := "for " + machine
		if removing {
			verb = "without " + machine
		}
		ui.Say("Encrypted again %s, in this change: %s.", verb, strings.Join(synced, ", "))
	}
	if removing && len(could) > 0 {
		ui.Say("%s could read %s. Rotate these if the machine is not trusted any more: bunkhouse secret rotate NAME.", machine, strings.Join(could, ", "))
	}
	return files
}

// secretsOnTags reports whether secrets/access.yaml in dir names a secret
// on one of the tags.
func secretsOnTags(dir string, tags []string) bool {
	src, err := dirsource.Open(dir)
	if err != nil {
		return false
	}
	defer src.Close()
	p, _ := load.Load(src)
	if p.SecretAccess == nil {
		return false
	}
	for _, e := range p.SecretAccess.Secrets {
		if slices.ContainsFunc(e.Machines, func(r load.Ref) bool { return slices.Contains(tags, r.Name) }) {
			return true
		}
	}
	return false
}

const secretKeyUsage = `usage: bunkhouse secret key [--user USERNAME] [options]

Makes this laptop's key for reading secrets, if it has none, and proposes
its public half in people/keys/USERNAME.age. The key is a file readable by
you alone, in your configuration directory; it is not a hardware key. The
secrets of your groups are encrypted for it once someone who can read them
runs bunkhouse secret sync.

Options:
`

// errListed is a recipient that people/keys/<username>.age lists already.
var errListed = errors.New("listed already")

func (r *secretRun) key(args []string) int {
	pos, code := r.parse(secretKeyUsage, args, false, false)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) > 0 {
		return usageFail(r.env, "unexpected argument %q", pos[0])
	}
	if err := r.open(); err != nil {
		return r.fail(err)
	}
	org, err := orgOf(r.w.dir)
	if err != nil {
		return r.fail(err)
	}
	src, err := dirsource.Open(r.w.dir)
	if err != nil {
		return r.fail(err)
	}
	p, _ := load.Load(src)
	src.Close()
	me := r.me(p, org)
	if me == "" || !slices.ContainsFunc(p.People, func(x load.Person) bool { return x.Username == me }) {
		return usageFail(r.env, "give --user: your username in people/people.yaml")
	}
	dir, err := r.d.configDir()
	if err != nil {
		return r.fail(err)
	}
	path := secrets.KeyFile(dir, org)
	id, made, err := secrets.MakeKey(path, r.d.now())
	if err != nil {
		return r.fail(err)
	}
	if made {
		r.ui.Say("Made your laptop key for reading secrets: %s, readable by you alone. It is a private key: keep it, and never put it in the policy directory.", path)
	} else {
		r.ui.Say("Your laptop key for reading secrets is %s.", path)
	}
	now := r.d.now().UTC().Truncate(time.Second)
	err = r.w.change(r.ctx, r.env, changeSpec{
		command: "secret key", slug: "age-key-" + me, writeOnly: r.o.writeOnly,
		make: func(src *dirsource.Dir) (*edit.Change, error) {
			c, err := edit.AddRecipient(src, now, me, id.Recipient())
			if err == nil && c == nil {
				err = errListed
			}
			return c, err
		},
	})
	switch {
	case errors.Is(err, errListed):
		r.ui.Say("%s lists its public half already: %s.", edit.RecipientsFile(me), id.Recipient())
	case err != nil:
		return r.fail(err)
	default:
		r.ui.Say("Proposed its public half in %s: %s.", edit.RecipientsFile(me), id.Recipient())
	}
	r.waitingFor(p, me)
	return cli.ExitOK
}

// waitingFor says which secrets the person will read with a new laptop key,
// and who can encrypt them for it.
func (r *secretRun) waitingFor(p *load.Policy, me string) {
	if p.SecretAccess == nil {
		return
	}
	withKey := map[string]bool{}
	for _, f := range p.Recipients {
		withKey[f.Username] = len(f.Recipients) > 0
	}
	any := false
	for _, e := range p.SecretAccess.Secrets {
		if e.Removed || e.ReaderGroup == nil {
			continue
		}
		members := secrets.Members(p, e.ReaderGroup.Name)
		if !slices.Contains(members, me) {
			continue
		}
		if !any {
			r.ui.Say("Once that is accepted, the secrets of your groups are encrypted for it when someone who can read them runs bunkhouse secret sync:")
			any = true
		}
		var can []string
		for _, m := range members {
			if m != me && withKey[m] {
				can = append(can, m)
			}
		}
		who := "nobody can yet: an admin gives the value again with bunkhouse secret set " + e.Name
		if len(can) > 0 {
			who = strings.Join(can, ", ") + " can"
		}
		r.ui.Say("  %s (%s)", e.Name, who)
	}
}
