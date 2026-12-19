package setup

import (
	"context"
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
)

// Tag returns the bunkhouse tag command: make, change, show and remove a
// kind of machine, machines/<tag>.yaml, with no YAML to edit.
func Tag() cli.Command { return tagCommand(osDeps()) }

func tagCommand(d deps) cli.Command {
	return cli.Command{
		Name:    "tag",
		Summary: "Make, change, show or remove a kind of machine: who logs in, who has sudo, who is root.",
		Subcommands: []cli.Command{
			{Name: "add", Summary: "Make a tag, delegated or protected, sign it, and commit or propose the change.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return tagAdd(ctx, env, d, args)
			}},
			{Name: "set", Summary: "Change who logs in, who has sudo, the local groups, the per-person limits or the standing admins of a tag.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return tagSet(ctx, env, d, args)
			}},
			{Name: "show", Summary: "Show a tag: its kind, who logs in, who is root, its machines and secrets.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return tagShow(ctx, env, d, args)
			}},
			{Name: "list", Summary: "List the tags.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return tagList(ctx, env, d, args)
			}},
			{Name: "remove", Summary: "Remove a tag that no machine carries and nothing names.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return tagRemove(ctx, env, d, args)
			}},
		},
	}
}

// tagNoSignature is what tag set says when nothing it changed is signed.
const tagNoSignature = "No signature is needed: login, sudo, who is in each local group and per-person limits are not signed (C1, \"What needs an admin signature\")."

// signOpts are the options of a command that may sign.
type signOpts struct {
	key string
	yes bool
}

func (s *signOpts) define(fs *flag.FlagSet) {
	fs.StringVar(&s.key, "key", "", "your signing key, as ssh-keygen -f takes it (default: the one init used)")
	fs.BoolVar(&s.yes, "yes", false, "sign without asking")
}

const tagAddUsage = `usage: bunkhouse tag add NAME (--delegated | --protected) [options]

Makes the tag NAME, a kind of machine, and writes machines/NAME.yaml.
Machines are added with it (bunkhouse machine add --tags NAME) and keep
its kind for life, so the kind has no default: give --delegated or
--protected.

  delegated: sudo and local groups go to people's own accounts, and follow
  the policy and the directory. For a team's dev boxes and sandboxes.

  protected: nobody's own account gets sudo; root is reached only through
  admin accounts that admins signed. For shared and production machines.

People and groups are user:NAME and group:NAME. A tag's kind is signed, so
after showing what is about to be signed it signs the change as bunkhouse
sign does, then commits it, and pushes it or opens a pull request.
bunkhouse folder changes shared_folders; addons are written in the file
by hand.

Options:
`

func tagAdd(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var sg signOpts
	var delegated, protected, adminOnly bool
	var login, sudo, admins, allow, local multiFlag
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	sg.define(fs)
	fs.BoolVar(&delegated, "delegated", false, "sudo and local groups go to people's own accounts")
	fs.BoolVar(&protected, "protected", false, "root only through signed admin accounts")
	fs.BoolVar(&adminOnly, "admin-only", false, "protected: no normal account at all, only admin accounts")
	fs.Var(&login, "login", "who may log in, user:NAME or group:NAME; may be repeated")
	fs.Var(&sudo, "sudo", "delegated: who gets sudo, among those who log in; may be repeated")
	fs.Var(&local, "local-group", "NAME=REF: a local group on the machines, such as docker=group:engineering, and who joins it; may be repeated")
	fs.Var(&admins, "standing-admin", "protected: user:NAME, whose admin account is always active here; may be repeated")
	fs.Var(&allow, "allow-local-group", "protected: a local group that people may be added to here, signed; may be repeated")
	pos, code := parseMixed(env, fs, tagAddUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the tag's name, once")
	}
	if delegated == protected {
		return usageFail(env, "give the kind, --delegated or --protected: machines keep it for life, so it has no default")
	}
	n := edit.NewTag{Name: strings.TrimPrefix(pos[0], "tag:"), Kind: "protected", AdminOnly: adminOnly, Login: login, Sudo: sudo, StandingAdmins: admins, AllowedLocalGroups: allow}
	if delegated {
		n.Kind = "delegated"
	}
	for _, g := range local {
		grant, err := edit.ParseLocalGrant(g)
		if err != nil {
			return usageFail(env, "--local-group: %v", err)
		}
		n.LocalGroups = append(n.LocalGroups, grant)
	}
	return tagChange(ctx, env, d, o, sg, true, "tag add", "tag-add-"+n.Name, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.AddTag(src, now, n)
	})
}

const tagSetUsage = `usage: bunkhouse tag set NAME [options]

Changes the tag NAME in place: who logs in, who has sudo on a delegated
tag, who is in each local group, and on a protected tag the standing admins
and the local groups people may be added to. Each list changes in place
when it is written on one line, such as [user:sarah, group:ml-research];
every other line of machines/NAME.yaml stays as it was. A list in another
shape is left to you to change by hand.

Per-person limits cap what each person's own account may use on the
tag's machines, so one person's job cannot take a whole machine down:
--user-memory 64G, --user-cpus 16 (or 0.5) and --user-tasks 4096. Each sets
one limit and leaves the others; --no-user-limits takes them all out. A
machine with several tags takes the lowest of each. They never reach
service accounts, admin accounts or root.

login, sudo, local group members and per-person limits are not signed.
standing admins and allowed local groups are: a change to them is signed
in the same change, as bunkhouse sign does. The kind never changes: a
machine keeps it for life. For the other kind, make a new tag and enroll
the machines again.

Options:
`

func tagSet(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var sg signOpts
	var delegated, protected, noLimits bool
	var userMemory, userCPUs, userTasks string
	var addLogin, removeLogin, addSudo, removeSudo, addAdmin, removeAdmin, allow, disallow, addLocal, removeLocal multiFlag
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	sg.define(fs)
	fs.BoolVar(&delegated, "delegated", false, "refused unless the tag is delegated: the kind never changes")
	fs.BoolVar(&protected, "protected", false, "refused unless the tag is protected: the kind never changes")
	fs.Var(&addLogin, "add-login", "user:NAME or group:NAME who may log in; may be repeated")
	fs.Var(&removeLogin, "remove-login", "take user:NAME or group:NAME out of login; may be repeated")
	fs.Var(&addSudo, "add-sudo", "delegated: user:NAME or group:NAME who gets sudo; may be repeated")
	fs.Var(&removeSudo, "remove-sudo", "delegated: take one out of sudo; may be repeated")
	fs.Var(&addLocal, "add-local-group", "NAME=REF: add REF to the local group NAME; may be repeated")
	fs.Var(&removeLocal, "remove-local-group", "NAME=REF: take REF out of the local group NAME; may be repeated")
	fs.Var(&addAdmin, "add-standing-admin", "protected: user:NAME, signed; may be repeated")
	fs.Var(&removeAdmin, "remove-standing-admin", "protected: user:NAME, signed; may be repeated")
	fs.Var(&allow, "allow-local-group", "protected: a local group people may be added to, signed; may be repeated")
	fs.Var(&disallow, "disallow-local-group", "protected: take a local group off the allowed list, signed; may be repeated")
	fs.StringVar(&userMemory, "user-memory", "", "the memory each person's own account may use here, such as 64G")
	fs.StringVar(&userCPUs, "user-cpus", "", "the CPUs each person's own account may use here, such as 16 or 0.5")
	fs.StringVar(&userTasks, "user-tasks", "", "the processes and threads each person's own account may run here, such as 4096")
	fs.BoolVar(&noLimits, "no-user-limits", false, "take out every per-person limit of the tag")
	pos, code := parseMixed(env, fs, tagSetUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the tag's name, once")
	}
	if delegated && protected {
		return usageFail(env, "--delegated and --protected are two kinds; a tag has one")
	}
	t := edit.TagChange{AddLogin: addLogin, RemoveLogin: removeLogin, AddSudo: addSudo, RemoveSudo: removeSudo,
		AddStandingAdmins: addAdmin, RemoveStandingAdmins: removeAdmin, Allow: allow, Disallow: disallow,
		UserMemory: userMemory, UserCPUs: userCPUs, UserTasks: userTasks, NoUserLimits: noLimits}
	switch {
	case delegated:
		t.Kind = "delegated"
	case protected:
		t.Kind = "protected"
	}
	for _, list := range []struct {
		option string
		from   []string
		to     *[]edit.LocalGrant
	}{{"--add-local-group", addLocal, &t.AddLocal}, {"--remove-local-group", removeLocal, &t.RemoveLocal}} {
		for _, g := range list.from {
			grant, err := edit.ParseLocalGrant(g)
			if err != nil {
				return usageFail(env, "%s: %v", list.option, err)
			}
			*list.to = append(*list.to, grant)
		}
	}
	name := strings.TrimPrefix(pos[0], "tag:")
	return tagChange(ctx, env, d, o, sg, t.Signed(), "tag set", "tag-set-"+name, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.ChangeTag(src, now, name, t)
	})
}

const tagRemoveUsage = `usage: bunkhouse tag remove NAME [options]

Deletes machines/NAME.yaml, when no machine carries the tag and nothing
names it: no secret and no ticket. The tag's kind leaves the signed
snapshot, so the change is signed, as bunkhouse sign does, then committed,
and pushed or proposed. The name keeps its line in retired-ids, and comes
back only with the same kind.

Options:
`

func tagRemove(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var sg signOpts
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	sg.define(fs)
	pos, code := parseMixed(env, fs, tagRemoveUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the tag's name, once")
	}
	name := strings.TrimPrefix(pos[0], "tag:")
	return tagChange(ctx, env, d, o, sg, true, "tag remove", "tag-remove-"+name, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.RemoveTag(src, now, name)
	})
}

// tagChange makes one change to a tag's file and finishes the job. A change
// to a signed key is signed in the same change, by the path machine accept
// takes (signAfter); any other is checked and committed unsigned.
func tagChange(ctx context.Context, env *cli.Env, d deps, o common, sg signOpts, signs bool, command, slug string, fn func(*dirsource.Dir, time.Time) (*edit.Change, error)) int {
	return tagChangeSaying(ctx, env, d, o, sg, signs, tagNoSignature, command, slug, fn)
}

// tagChangeSaying is tagChange, saying unsigned when nothing it changed
// is signed.
func tagChangeSaying(ctx context.Context, env *cli.Env, d deps, o common, sg signOpts, signs bool, unsigned, command, slug string, fn func(*dirsource.Dir, time.Time) (*edit.Change, error)) int {
	ui := newPrompter(env, d)
	w, err := openWorkspace(ctx, d, ui, o.dir, o.org, o.writeOnly)
	if err != nil {
		return fail(env, err)
	}
	return signedChange(ctx, env, d, w, ui, sg, tagSigning{signs: signs, unsigned: unsigned, command: command, slug: slug, writeOnly: o.writeOnly, make: fn})
}

// tagSigning is one change to a tag's file, and how it is signed.
type tagSigning struct {
	// signs is whether the change touches a signed key, and unsigned what
	// is said when it does not.
	signs    bool
	unsigned string

	// propose lets a person who cannot sign propose the change, for an
	// admin to sign before it is merged; without it, signing is required.
	propose bool

	command, slug string
	writeOnly     bool
	make          func(*dirsource.Dir, time.Time) (*edit.Change, error)
}

// signedChange makes one change to a tag's file and finishes the job. A
// change to a signed key is signed in the same change, by the path
// machine accept takes (signAfter); any other is checked and committed
// unsigned. With propose, a change to a signed key made with a key that is
// no admin's is checked and committed unsigned too, and the person is told
// which admin signs it, as bunkhouse dotfiles push --admin does.
func signedChange(ctx context.Context, env *cli.Env, d deps, w *workspace, ui *prompter, sg signOpts, t tagSigning) int {
	now := d.now().UTC().Truncate(time.Second)
	spec := changeSpec{command: t.command, slug: t.slug, writeOnly: t.writeOnly}
	unsigned := func() error {
		spec.make = func(src *dirsource.Dir) (*edit.Change, error) {
			c, err := t.make(src, now)
			if err != nil {
				return nil, err
			}
			return c, edit.Check(src, c, now)
		}
		return w.change(ctx, env, spec)
	}
	if !t.signs {
		if err := unsigned(); err != nil {
			return fail(env, err)
		}
		ui.Say("%s", t.unsigned)
		return cli.ExitOK
	}
	key := sg.key
	if key == "" {
		k, cleanup, err := w.signKey()
		if err != nil {
			return fail(env, err)
		}
		defer cleanup()
		key = k
	}
	if t.propose {
		p, err := w.policy()
		if err != nil {
			return fail(env, err)
		}
		admin := ""
		if key != "" {
			line, _, err := readKeyArg(key)
			if err != nil {
				return fail(env, fmt.Errorf("the signing key %s: %v", key, err))
			}
			admin = adminOf(p, line)
		}
		switch {
		case admin == "" && sg.key != "":
			return fail(env, fmt.Errorf("the key %s is not an admin's key in admins.yaml, so it cannot sign: leave out --key, and an admin signs the change after you", key))
		case admin == "":
			if err := unsigned(); err != nil {
				return fail(env, err)
			}
			ui.Say("%s", whoSigns(w, p, t.writeOnly))
			return cli.ExitOK
		}
	}
	if key == "" {
		return fail(env, errNoKey)
	}
	signed := false
	spec.make = func(src *dirsource.Dir) (*edit.Change, error) {
		c, err := t.make(src, now)
		if err != nil {
			return nil, err
		}
		return c, edit.CheckBeforeSigning(src, c, now)
	}
	spec.after = signAfter(ctx, env, d, w, ui, key, sg.yes, &signed)
	if err := w.change(ctx, env, spec); err != nil {
		return fail(env, err)
	}
	if signed {
		ui.Say("The change is signed. Once it is accepted and built, machines with the tag apply it within minutes.")
	}
	return cli.ExitOK
}

// policy reads the policy directory of the working copy as it is.
func (w *workspace) policy() (*load.Policy, error) {
	src, err := dirsource.Open(w.dir)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	p, _ := load.Load(src)
	return p, nil
}

// whoSigns says who signs a change that was proposed unsigned, and where.
func whoSigns(w *workspace, p *load.Policy, writeOnly bool) string {
	if writeOnly {
		return "An admin's signature is needed: once the files are committed, an admin runs bunkhouse sign on them."
	}
	var admins []string
	if p.Admins != nil {
		for _, a := range p.Admins.Admins {
			admins = append(admins, a.Name)
		}
	}
	where := w.proposal
	if where == "" {
		where = w.target
	}
	if where == "" {
		return fmt.Sprintf("An admin signs it before it is merged: %s runs bunkhouse sign on the change.", oneOf(admins))
	}
	return fmt.Sprintf("An admin signs it before it is merged: %s runs bunkhouse sign on %s.", oneOf(admins), where)
}

// tagInfo is a tag as tag show and tag list give it.
type tagInfo struct {
	Name               string              `json:"name"`
	Kind               string              `json:"kind"`
	AdminOnly          bool                `json:"admin_only"`
	Login              []string            `json:"login"`
	Sudo               []string            `json:"sudo"`
	StandingAdmins     []string            `json:"standing_admins"`
	AllowedLocalGroups []string            `json:"allowed_local_groups"`
	LocalGroups        map[string][]string `json:"local_groups"`
	Addons             []string            `json:"addons"`
	SharedFolders      []folderInfo        `json:"shared_folders"`
	UserLimits         *limitsInfo         `json:"user_limits,omitempty"`
	Machines           []string            `json:"machines"`
	Secrets            []string            `json:"secrets"`
}

// limitsInfo is a tag's per-person limits, as the file writes them.
type limitsInfo struct {
	Memory string `json:"memory,omitempty"`
	CPUs   string `json:"cpus,omitempty"`
	Tasks  int64  `json:"tasks,omitempty"`
}

// folderInfo is one of a tag's shared folders.
type folderInfo struct {
	Path        string `json:"path"`
	Group       string `json:"group"`
	NeedsMount  string `json:"needs_mount,omitempty"`
	ReadOnlyFor string `json:"read_only_for,omitempty"`
}

func tagInfoOf(p *load.Policy, t load.Tag) tagInfo {
	refs := func(rs []load.Ref) []string {
		out := []string{}
		for _, r := range rs {
			out = append(out, r.String())
		}
		return out
	}
	values := func(vs []load.Value[string]) []string {
		out := []string{}
		for _, v := range vs {
			out = append(out, v.V)
		}
		return out
	}
	info := tagInfo{
		Name: t.Name, Kind: t.Kind, AdminOnly: t.AdminOnly,
		Login: refs(t.Login), Sudo: refs(t.Sudo), StandingAdmins: refs(t.StandingAdmins),
		AllowedLocalGroups: values(t.AllowedLocalGroups), LocalGroups: map[string][]string{},
		Addons: values(t.Addons), SharedFolders: []folderInfo{}, Machines: edit.TagMachines(p, t.Name), Secrets: []string{},
	}
	for _, lg := range t.LocalGroups {
		info.LocalGroups[lg.Name] = refs(lg.Members)
	}
	for _, sf := range t.SharedFolders {
		f := folderInfo{Path: sf.Path.V, Group: sf.Group.String(), NeedsMount: sf.NeedsMount.V}
		if sf.ReadOnlyFor != nil {
			f.ReadOnlyFor = sf.ReadOnlyFor.String()
		}
		info.SharedFolders = append(info.SharedFolders, f)
	}
	if u := t.UserLimits; !u.Empty() {
		info.UserLimits = &limitsInfo{Tasks: u.Tasks.V}
		if u.Memory.Line != 0 {
			info.UserLimits.Memory = names.FormatSize(u.Memory.V)
		}
		if u.CPUs.Line != 0 {
			info.UserLimits.CPUs = names.FormatCPUs(u.CPUs.V)
		}
	}
	if info.Machines == nil {
		info.Machines = []string{}
	}
	if p.SecretAccess != nil {
		for _, e := range p.SecretAccess.Secrets {
			if !e.Removed && slices.ContainsFunc(e.Machines, func(r load.Ref) bool { return r.Name == t.Name }) {
				info.Secrets = append(info.Secrets, e.Name)
			}
		}
	}
	slices.Sort(info.Secrets)
	return info
}

const tagShowUsage = `usage: bunkhouse tag show NAME [--json] [options]
       bunkhouse tag list [--json] [options]

show gives a tag's kind, who logs in, who has sudo, its local groups, its
standing admins, the machines that carry it and the secrets that go to it.
list gives every tag. Both read the policy directory as it is here.

Options:
`

func tagShow(ctx context.Context, env *cli.Env, d deps, args []string) int {
	dir, org, asJSON, pos, code := showFlagsUsage(env, tagShowUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the tag's name, once")
	}
	p, err := readPolicy(ctx, env, d, dir, org)
	if err != nil {
		return fail(env, err)
	}
	name := strings.TrimPrefix(pos[0], "tag:")
	i := slices.IndexFunc(p.Tags, func(t load.Tag) bool { return t.Name == name })
	if i < 0 {
		var known []string
		for _, t := range p.Tags {
			known = append(known, t.Name)
		}
		msg := fmt.Sprintf("there is no tag %s: no file machines/%s.yaml", load.Quote(name), name)
		if m := edit.Closest(name, known); m != "" {
			msg += fmt.Sprintf(" (did you mean %s?)", load.Quote(m))
		}
		return fail(env, fmt.Errorf("%s", msg))
	}
	info := tagInfoOf(p, p.Tags[i])
	if asJSON {
		return writeJSON(env, info)
	}
	writeTag(env, info)
	return cli.ExitOK
}

func tagList(ctx context.Context, env *cli.Env, d deps, args []string) int {
	dir, org, asJSON, pos, code := showFlagsUsage(env, tagShowUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) > 0 {
		return usageFail(env, "unexpected argument %q", pos[0])
	}
	p, err := readPolicy(ctx, env, d, dir, org)
	if err != nil {
		return fail(env, err)
	}
	infos := []tagInfo{}
	for _, t := range p.Tags {
		infos = append(infos, tagInfoOf(p, t))
	}
	slices.SortFunc(infos, func(a, b tagInfo) int { return strings.Compare(a.Name, b.Name) })
	if asJSON {
		return writeJSON(env, infos)
	}
	if len(infos) == 0 {
		fmt.Fprintln(env.Stdout, "No tags yet: bunkhouse tag add NAME --delegated or --protected makes one.")
		return cli.ExitOK
	}
	for _, info := range infos {
		kind := info.Kind
		if info.AdminOnly {
			kind += ", admin-only"
		}
		fmt.Fprintf(env.Stdout, "tag:%-20s %-22s %d machine(s)  log in: %s\n", info.Name, kind, len(info.Machines), orNone(info.Login))
	}
	return cli.ExitOK
}

// writeTag writes a tag for people to read.
func writeTag(env *cli.Env, info tagInfo) {
	line := func(label, value string) { fmt.Fprintf(env.Stdout, "  %-21s %s\n", label, value) }
	fmt.Fprintf(env.Stdout, "tag:%s, %s\n", info.Name, info.Kind)
	if info.AdminOnly {
		line("Admin only", "yes: no normal account at all")
	} else {
		line("Log in", orNone(info.Login))
	}
	switch info.Kind {
	case "delegated":
		line("sudo", orNone(info.Sudo))
	case "protected":
		line("Standing admins", orNone(info.StandingAdmins))
		if !info.AdminOnly {
			line("Allowed local groups", orNone(info.AllowedLocalGroups))
		}
	}
	if !info.AdminOnly {
		var local []string
		for _, g := range slices.Sorted(func(yield func(string) bool) {
			for k := range info.LocalGroups {
				if !yield(k) {
					return
				}
			}
		}) {
			local = append(local, g+": "+orNone(info.LocalGroups[g]))
		}
		line("Local groups", orNoneSep(local, "; "))
	}
	if len(info.Addons) > 0 {
		line("Add-ons", orNone(info.Addons))
	}
	if len(info.SharedFolders) > 0 {
		var folders []string
		for _, f := range info.SharedFolders {
			s := f.Path + ", " + f.Group
			if f.ReadOnlyFor != "" {
				s += ", read-only for " + f.ReadOnlyFor
			}
			folders = append(folders, s)
		}
		line("Shared folders", orNoneSep(folders, "; "))
	}
	if u := info.UserLimits; u != nil {
		var limits []string
		if u.Memory != "" {
			limits = append(limits, "memory "+u.Memory)
		}
		if u.CPUs != "" {
			limits = append(limits, u.CPUs+" CPUs")
		}
		if u.Tasks != 0 {
			limits = append(limits, fmt.Sprintf("%d tasks", u.Tasks))
		}
		line("Per-person limits", strings.Join(limits, ", "))
	}
	line("Machines", orNone(info.Machines))
	line("Secrets", orNone(info.Secrets))
}
