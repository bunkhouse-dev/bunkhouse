package setup

import (
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/secrets"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/sopsfile"
)

const secretListUsage = `usage: bunkhouse secret list [--host MACHINE] [options]

Lists every secret: who reads it (root alone, or a group and its members),
the machines that get it, its variable or link, and the state of its file.
--host lists the secrets one machine gets.

On an enrolled machine, where there is no policy directory, it lists the
secrets you can read there: each one's path, whether you can read it and
why not, and its variable and link.

Options:
`

func (r *secretRun) list(args []string) int {
	var host string
	fs := flag.NewFlagSet(r.env.Prog, flag.ContinueOnError)
	r.o.define(fs, false, false)
	fs.StringVar(&host, "host", "", "list only the secrets this machine gets")
	pos, code := parseMixed(r.env, fs, secretListUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) > 0 {
		return usageFail(r.env, "unexpected argument %q", pos[0])
	}
	if err := r.open(); err != nil {
		if r.o.dir == "" && r.onMachine() {
			return r.listHere()
		}
		return r.fail(err)
	}
	v, err := r.verify("")
	if err != nil {
		return r.fail(err)
	}
	st := v.st
	if host != "" && !slices.ContainsFunc(st.Snapshot.Hosts, func(h signing.SnapshotHost) bool { return h.Name == host }) {
		return r.fail(fmt.Errorf("there is no machine %s in the signed snapshot", host))
	}
	var entries []load.SecretEntry
	if st.Policy.SecretAccess != nil {
		entries = slices.Clone(st.Policy.SecretAccess.Secrets)
	}
	slices.SortFunc(entries, func(a, b load.SecretEntry) int { return strings.Compare(a.Name, b.Name) })
	var mine string
	if id, err := r.laptopKey(st.OrgID); err == nil {
		mine = id.Recipient()
	}
	shown := 0
	for _, e := range entries {
		if e.Removed {
			if host == "" {
				r.ui.Say("%s: removed", e.Name)
			}
			continue
		}
		sec, _, signErr := st.Signed(e.Name)
		if signErr != nil {
			if sec, err = st.Proposed(e.Name); err != nil {
				r.ui.Say("%s: %v", e.Name, err)
				continue
			}
		}
		sm := st.Describe(st.Snapshot, sec)
		if host != "" && !slices.Contains(sm.Machines, host) {
			continue
		}
		shown++
		lines := sm.Lines()
		if signErr != nil {
			lines = append(lines, "Not signed: its entry changed; run bunkhouse sign, or ask an admin")
		} else {
			lines = append(lines, r.fileState(st, e.Name, mine)...)
		}
		r.say(e.Name+":", lines)
	}
	if shown == 0 {
		if host != "" {
			r.ui.Say("%s gets no secret.", host)
		} else {
			r.ui.Say("There are no secrets yet: bunkhouse secret add makes one.")
		}
	}
	return cli.ExitOK
}

// fileState says whether a secret's file is for its expected recipients,
// and whether this laptop's key is among them.
func (r *secretRun) fileState(st *secrets.State, name, mine string) []string {
	data, err := r.readSecretFile(name)
	if err != nil {
		return []string{"File: " + err.Error()}
	}
	if data == nil {
		return []string{fmt.Sprintf("File: none yet: bunkhouse secret set %s", name)}
	}
	f, err := sopsfile.Parse(data)
	if err != nil {
		return []string{fmt.Sprintf("File: outside the SOPS profile (%v): bunkhouse secret set %s writes it again", err, name)}
	}
	rc, err := st.Recipients(st.Snapshot, name)
	if err != nil {
		return []string{"File: " + err.Error()}
	}
	var out []string
	want, have := rc.All(), f.Recipients()
	if slices.Equal(want, have) {
		out = append(out, "File: written for its expected recipients")
	} else {
		who := recipientNames(st, rc)
		var parts []string
		if missing := minusStrings(want, have); len(missing) > 0 {
			parts = append(parts, "not yet for "+namesOf(who, missing))
		}
		if extra := minusStrings(have, want); len(extra) > 0 {
			parts = append(parts, "still for "+namesOf(who, extra))
		}
		out = append(out, fmt.Sprintf("File: its recipients lag (%s): bunkhouse secret sync %s", strings.Join(parts, "; "), name))
	}
	if mine != "" && slices.Contains(have, mine) {
		out = append(out, fmt.Sprintf("You: your laptop key can read it (bunkhouse secret get %s)", name))
	}
	return out
}

// recipientNames names each recipient the state knows: machines of the
// accepted and in-hand snapshots, and laptop keys by person.
func recipientNames(st *secrets.State, rc *secrets.Recipients) map[string]string {
	who := map[string]string{}
	for _, s := range []*signing.Snapshot{st.Base, st.Snapshot} {
		for _, h := range s.Hosts {
			who[h.AgeRecipient] = h.Name
		}
	}
	for _, f := range st.Policy.Recipients {
		for _, x := range f.Recipients {
			who[x.V] = f.Username + "'s laptop"
		}
	}
	for _, h := range rc.Hosts {
		who[h.Recipient] = h.Name
	}
	return who
}

func namesOf(who map[string]string, list []string) string {
	out := make([]string, len(list))
	for i, x := range list {
		if n := who[x]; n != "" {
			out[i] = n
		} else {
			out[i] = x
		}
	}
	return strings.Join(out, ", ")
}

func minusStrings(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

// onMachine reports whether this is an enrolled machine: the agent keeps
// the accounts' views there.
func (r *secretRun) onMachine() bool {
	info, err := os.Stat(r.sd.viewDir)
	return err == nil && info.IsDir()
}

// listHere lists the secrets of the account running the command on this
// machine, from the view the agent keeps of it (accountview). PLAN, section
// 1.3: "name, path, readable by me or not and why, variable, link".
func (r *secretRun) listHere() int {
	me := r.o.user
	if me == "" {
		me = r.d.getenv("USER")
	}
	if me == "" {
		me = r.d.getenv("LOGNAME")
	}
	if names.Username(me) != nil {
		return usageFail(r.env, "give --user: your username on this machine")
	}
	v, err := accountview.ReadIn(r.sd.viewDir, me, r.sd.viewOwner)
	if os.IsNotExist(err) {
		r.ui.Say("This machine has no secrets for %s: the account does not log in here, or the agent has not written its view yet.", me)
		return cli.ExitOK
	}
	if err != nil {
		return r.fail(err)
	}
	if len(v.Secrets) == 0 {
		r.ui.Say("No secret on this machine is for %s.", me)
		return cli.ExitOK
	}
	r.ui.Say("Secrets for %s on this machine (policy snapshot %d):", me, v.PolicySerial)
	for _, s := range v.Secrets {
		lines := []string{"Path: " + s.Path}
		if s.Readable {
			lines = append(lines, "You can read it.")
		} else {
			why := s.WhyNot
			if why == "" {
				why = "you are not in its reader group"
			}
			lines = append(lines, "You cannot read it: "+why)
		}
		if s.EnvVar != "" {
			lines = append(lines, fmt.Sprintf("Variable: %s, in login shells", s.EnvVar))
		}
		if s.HomeLink != "" {
			lines = append(lines, fmt.Sprintf("Link: ~/%s", s.HomeLink))
		}
		r.say(s.Name+":", lines)
	}
	return cli.ExitOK
}
