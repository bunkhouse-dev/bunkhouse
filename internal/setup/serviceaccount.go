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
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
)

// ServiceAccount returns the bunkhouse service-account command: add,
// remove, restore, show and list the accounts of
// people/service-accounts.yaml, and set their keys.
func ServiceAccount() cli.Command { return serviceAccountCommand(osDeps()) }

func serviceAccountCommand(d deps) cli.Command {
	return cli.Command{
		Name:    "service-account",
		Summary: "Add, remove, restore or show an account for a job or a tool, such as Ansible or a deploy.",
		Subcommands: []cli.Command{
			{Name: "add", Summary: "Add a service account, with its keys, and commit or propose the change.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return serviceAdd(ctx, env, d, args)
			}},
			{Name: "keys", Summary: "Replace a service account's SSH keys with the ones given.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return serviceKeys(ctx, env, d, args)
			}},
			{Name: "remove", Summary: "Remove a service account: it is locked everywhere.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return serviceStatus(ctx, env, d, args, false)
			}},
			{Name: "restore", Summary: "Make a removed service account active again.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return serviceStatus(ctx, env, d, args, true)
			}},
			{Name: "show", Summary: "Show a service account: its UID, keys and where it may log in.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return serviceShow(ctx, env, d, args)
			}},
			{Name: "list", Summary: "List the service accounts.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return serviceList(ctx, env, d, args)
			}},
		},
	}
}

// serviceNoSignature is what the service-account commands say about
// signing.
const serviceNoSignature = "No signature is needed: service accounts, their keys and their groups are not signed (C1, \"What needs an admin signature\")."

const serviceAddUsage = `usage: bunkhouse service-account add NAME "DISPLAY NAME" [--key FILE]... [options]

Adds a service account: an account for a job or a tool rather than a person,
such as Ansible, a deploy or a batch runner. Hosts treat it exactly like a
person. It takes the next UID from the sequence people take from, writes
people/service-accounts.yaml, appends its keys to people/keys/NAME.pub and
its IDs to retired-ids, and runs the checks. Then it commits the change, and
pushes it or opens a pull request. No signature is needed.

It gets a sub-ID block, for rootless containers, only with --subids: a
service account gets one when it is added or never. --group adds it to a
group of groups.yaml, or makes a new group with it as the member. It logs in
nowhere until a tag lets it: bunkhouse tag set TAG --add-login user:NAME.

Options:
`

func serviceAdd(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var keyFiles, groups multiFlag
	var subids bool
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	fs.Var(&keyFiles, "key", "a file of SSH public keys, one a line, that log in as the account; may be repeated")
	fs.Var(&groups, "group", "a group of groups.yaml to add the account to, made when it is new; may be repeated")
	fs.BoolVar(&subids, "subids", false, "give the account a sub-ID block, for rootless containers: only now, never later")
	pos, code := parseMixed(env, fs, serviceAddUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 2 {
		return usageFail(env, "give the account's name and its display name, such as: ansible \"Ansible\"")
	}
	var keys []string
	for _, f := range keyFiles {
		lines, err := readKeyFile(f)
		if err != nil {
			return fail(env, err)
		}
		keys = append(keys, lines...)
	}
	n := edit.NewServiceAccount{Username: pos[0], Name: pos[1], Keys: keys, Groups: groups, SubIDs: subids}
	return serviceChange(ctx, env, d, o, "service-account add", "service-account-add-"+n.Username, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.AddServiceAccount(src, now, n)
	})
}

const serviceKeysUsage = `usage: bunkhouse service-account keys NAME --key FILE... [options]

Makes the SSH keys of the service account NAME the keys in the files given:
in people/keys/NAME.pub it takes out each key line whose key is not given,
and appends the keys the file lacks. Comment lines and the lines of keys
that stay are left as they are. Then it commits the change, and pushes it or
opens a pull request. No signature is needed.

Options:
`

// errSameKeys is a keys file that holds the keys given already.
var errSameKeys = errors.New("same keys")

func serviceKeys(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var keyFiles multiFlag
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	fs.Var(&keyFiles, "key", "a file of SSH public keys, one a line; may be repeated")
	pos, code := parseMixed(env, fs, serviceKeysUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the account's name, once")
	}
	if len(keyFiles) == 0 {
		return usageFail(env, "give the account's keys with --key FILE; bunkhouse service-account remove locks it instead")
	}
	var keys []string
	for _, f := range keyFiles {
		lines, err := readKeyFile(f)
		if err != nil {
			return fail(env, err)
		}
		keys = append(keys, lines...)
	}
	name := pos[0]
	code = serviceChange(ctx, env, d, o, "service-account keys", "service-account-keys-"+name, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		c, err := edit.SetServiceAccountKeys(src, now, name, keys)
		if err == nil && c == nil {
			return nil, errSameKeys
		}
		return c, err
	})
	return code
}

const serviceStatusUsage = `usage: bunkhouse service-account remove|restore NAME [options]

remove sets the service account's status to removed: it is locked on every
machine with the next bundle, and its entry, UID and files stay. restore
makes it active again. Only the status changes in
people/service-accounts.yaml. It commits the change, and pushes it or opens
a pull request. No signature is needed.

Options:
`

func serviceStatus(ctx context.Context, env *cli.Env, d deps, args []string, active bool) int {
	var o common
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	pos, code := parseMixed(env, fs, serviceStatusUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the account's name, once")
	}
	verb := "remove"
	if active {
		verb = "restore"
	}
	name := pos[0]
	return serviceChange(ctx, env, d, o, "service-account "+verb, "service-account-"+verb+"-"+name, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.SetServiceAccountStatus(src, now, name, active)
	})
}

// serviceChange makes one unsigned change, checked, and finishes the job
// as person add does.
func serviceChange(ctx context.Context, env *cli.Env, d deps, o common, command, slug string, fn func(*dirsource.Dir, time.Time) (*edit.Change, error)) int {
	ui := newPrompter(env, d)
	w, err := openWorkspace(ctx, d, ui, o.dir, o.org, o.writeOnly)
	if err != nil {
		return fail(env, err)
	}
	now := d.now().UTC().Truncate(time.Second)
	err = w.change(ctx, env, changeSpec{
		command: command, slug: slug, writeOnly: o.writeOnly,
		make: func(src *dirsource.Dir) (*edit.Change, error) {
			c, err := fn(src, now)
			if err != nil {
				return nil, err
			}
			return c, edit.Check(src, c, now)
		},
	})
	if errors.Is(err, errSameKeys) {
		ui.Say("The account has these keys already: nothing to change.")
		return cli.ExitOK
	}
	if err != nil {
		return fail(env, err)
	}
	ui.Say("%s", serviceNoSignature)
	return cli.ExitOK
}

// serviceInfo is a service account as show and list give it.
type serviceInfo struct {
	Name   string `json:"name"`
	UID    int64  `json:"uid"`
	SubIDs *int64 `json:"subid_start"`
	// DisplayName is the account's name in people/service-accounts.yaml.
	DisplayName string `json:"display_name"`
	Status      string `json:"status"`
	// Keys are the keys of people/keys/NAME.pub, as type and base64.
	Keys   []string `json:"keys"`
	UsedBy []string `json:"used_by"`
}

func serviceInfoOf(p *load.Policy, a load.ServiceAccount) serviceInfo {
	info := serviceInfo{Name: a.Username, UID: a.UID.V, DisplayName: a.Name, Status: a.Status.V, Keys: []string{}, UsedBy: edit.AccountUses(p, a.Username)}
	if a.SubIDStart.Line != 0 {
		block := a.SubIDStart.V
		info.SubIDs = &block
	}
	for _, f := range p.Keys {
		if f.Username == a.Username {
			for _, k := range f.Keys {
				info.Keys = append(info.Keys, k.String())
			}
		}
	}
	if info.UsedBy == nil {
		info.UsedBy = []string{}
	}
	return info
}

const serviceShowUsage = `usage: bunkhouse service-account show NAME [--json] [options]
       bunkhouse service-account list [--json] [options]

show gives a service account's UID, sub-ID block, status, keys, and the
groups and tags that name it. list gives every service account. Both read
the policy directory as it is here.

Options:
`

func serviceShow(ctx context.Context, env *cli.Env, d deps, args []string) int {
	dir, org, asJSON, pos, code := showFlagsUsage(env, serviceShowUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the account's name, once")
	}
	p, err := readPolicy(ctx, env, d, dir, org)
	if err != nil {
		return fail(env, err)
	}
	name := strings.TrimPrefix(pos[0], "user:")
	i := slices.IndexFunc(p.ServiceAccounts, func(a load.ServiceAccount) bool { return a.Username == name })
	if i < 0 {
		var known []string
		for _, a := range p.ServiceAccounts {
			known = append(known, a.Username)
		}
		msg := fmt.Sprintf("there is no service account %s in %s", load.Quote(name), edit.ServiceAccountsFile)
		if slices.ContainsFunc(p.People, func(q load.Person) bool { return q.Username == name }) {
			msg += ": it is a person"
		} else if m := edit.Closest(name, known); m != "" {
			msg += fmt.Sprintf(" (did you mean %s?)", load.Quote(m))
		}
		return fail(env, fmt.Errorf("%s", msg))
	}
	info := serviceInfoOf(p, p.ServiceAccounts[i])
	if asJSON {
		return writeJSON(env, info)
	}
	writeService(env, info)
	return cli.ExitOK
}

func serviceList(ctx context.Context, env *cli.Env, d deps, args []string) int {
	dir, org, asJSON, pos, code := showFlagsUsage(env, serviceShowUsage, args)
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
	infos := []serviceInfo{}
	for _, a := range p.ServiceAccounts {
		infos = append(infos, serviceInfoOf(p, a))
	}
	slices.SortFunc(infos, func(a, b serviceInfo) int { return strings.Compare(a.Name, b.Name) })
	if asJSON {
		return writeJSON(env, infos)
	}
	if len(infos) == 0 {
		fmt.Fprintln(env.Stdout, `No service accounts yet: bunkhouse service-account add NAME "DISPLAY NAME" --key FILE makes one.`)
		return cli.ExitOK
	}
	for _, info := range infos {
		fmt.Fprintf(env.Stdout, "user:%-25s uid %d  %-8s %d key(s)  %s\n", info.Name, info.UID, info.Status, len(info.Keys), info.DisplayName)
	}
	return cli.ExitOK
}

// writeService writes a service account for people to read.
func writeService(env *cli.Env, info serviceInfo) {
	subids := "none"
	if info.SubIDs != nil {
		subids = fmt.Sprintf("%d to %d", *info.SubIDs, *info.SubIDs+edit.SubIDBlock-1)
	}
	var keys []string
	for _, k := range info.Keys {
		keys = append(keys, describeKey(k))
	}
	fmt.Fprintf(env.Stdout, "user:%s (service account)\n", info.Name)
	fmt.Fprintf(env.Stdout, "  Name      %s\n", info.DisplayName)
	fmt.Fprintf(env.Stdout, "  UID       %d\n", info.UID)
	fmt.Fprintf(env.Stdout, "  Sub-IDs   %s\n", subids)
	fmt.Fprintf(env.Stdout, "  Status    %s\n", info.Status)
	fmt.Fprintf(env.Stdout, "  Keys      %s\n", orNoneSep(keys, "; "))
	fmt.Fprintf(env.Stdout, "  Named in  %s\n", orNoneSep(info.UsedBy, "; "))
}
