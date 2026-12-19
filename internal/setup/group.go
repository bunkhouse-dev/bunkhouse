package setup

import (
	"context"
	"encoding/json"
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

// Group returns the bunkhouse group command: make, change, show and remove
// the groups of groups.yaml, and show the ones mirrored from the directory.
func Group() cli.Command { return groupCommand(osDeps()) }

func groupCommand(d deps) cli.Command {
	return cli.Command{
		Name:    "group",
		Summary: "Make, change, show or remove a group of people, with no YAML to edit.",
		Subcommands: []cli.Command{
			{Name: "add", Summary: "Make a group, with its members, and commit or propose the change.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return groupAdd(ctx, env, d, args)
			}},
			{Name: "set", Summary: "Add members to a group or take them out.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return groupSet(ctx, env, d, args)
			}},
			{Name: "show", Summary: "Show a group: its GID, members and what uses it.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return groupShow(ctx, env, d, args)
			}},
			{Name: "list", Summary: "List the groups.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return groupList(ctx, env, d, args)
			}},
			{Name: "remove", Summary: "Remove a group that nothing uses.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return groupRemove(ctx, env, d, args)
			}},
		},
	}
}

// groupNoSignature is what the group commands say about signing.
const groupNoSignature = "No signature is needed: groups and their members are not signed (C1, \"What needs an admin signature\")."

const groupAddUsage = `usage: bunkhouse group add NAME [--member REF]... [options]

Makes the group NAME in groups.yaml with the next GID, and its members, each
user:NAME for a person or group:NAME for another group. The GID and the name
are bound for good: retired-ids keeps them. Then it runs the checks, commits
the change, and pushes it or opens a pull request. No signature is needed.

A group that comes from Google Workspace or Microsoft Entra ID is the sync
job's: it follows the directory, and this command does not make one.

Options:
`

func groupAdd(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var members multiFlag
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	fs.Var(&members, "member", "a member, user:NAME or group:NAME; may be repeated")
	pos, code := parseMixed(env, fs, groupAddUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the group's name, once")
	}
	name := pos[0]
	return groupChange(ctx, env, d, o, "group add", "group-add-"+name, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.AddGroup(src, now, name, members)
	})
}

const groupSetUsage = `usage: bunkhouse group set NAME (--add-member REF | --remove-member REF)... [options]

Adds members to the group NAME of groups.yaml, or takes them out, each
user:NAME or group:NAME. Only the members line changes, when it is a list on
one line such as [user:sarah, group:ml-platform]; any other shape is left to
you to change by hand. Then it runs the checks, commits the change, and
pushes it or opens a pull request. No signature is needed.

Options:
`

func groupSet(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var add, remove multiFlag
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	fs.Var(&add, "add-member", "a member to add, user:NAME or group:NAME; may be repeated")
	fs.Var(&remove, "remove-member", "a member to take out; may be repeated")
	pos, code := parseMixed(env, fs, groupSetUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the group's name, once")
	}
	if len(add)+len(remove) == 0 {
		return usageFail(env, "give --add-member or --remove-member")
	}
	name := pos[0]
	return groupChange(ctx, env, d, o, "group set", "group-set-"+name, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.ChangeGroup(src, now, name, add, remove)
	})
}

const groupRemoveUsage = `usage: bunkhouse group remove NAME [options]

Takes the group NAME out of groups.yaml, when nothing uses it: no other
group, no tag and no secret names it. Its name and GID stay in retired-ids
and are never used again. Then it commits the change, and pushes it or
opens a pull request. No signature is needed.

Options:
`

func groupRemove(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	pos, code := parseMixed(env, fs, groupRemoveUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the group's name, once")
	}
	name := pos[0]
	return groupChange(ctx, env, d, o, "group remove", "group-remove-"+name, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.RemoveGroup(src, now, name)
	})
}

// groupChange makes one unsigned change to groups.yaml, checked, and
// finishes the job as person add does.
func groupChange(ctx context.Context, env *cli.Env, d deps, o common, command, slug string, fn func(*dirsource.Dir, time.Time) (*edit.Change, error)) int {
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
	if err != nil {
		return fail(env, err)
	}
	ui.Say("%s", groupNoSignature)
	return cli.ExitOK
}

// groupInfo is a group as group show and group list give it.
type groupInfo struct {
	Name string `json:"name"`
	GID  int64  `json:"gid"`
	// From is groups.yaml, or the directory: google or microsoft.
	From    string   `json:"from"`
	Status  string   `json:"status,omitempty"`
	Members []string `json:"members"`
	UsedBy  []string `json:"used_by"`
}

func groupInfoOf(p *load.Policy, g load.Group) groupInfo {
	info := groupInfo{Name: g.Name, GID: g.GID.V, From: edit.GroupsFile, Members: []string{}, UsedBy: edit.GroupUses(p, g.Name)}
	if g.Mirrored {
		info.From, info.Status = "directory", g.Status
		if p.Sync != nil {
			info.From = p.Sync.Provider
		}
	}
	for _, m := range g.Members {
		info.Members = append(info.Members, m.String())
	}
	if info.UsedBy == nil {
		info.UsedBy = []string{}
	}
	return info
}

const groupShowUsage = `usage: bunkhouse group show NAME [--json] [options]
       bunkhouse group list [--json] [options]

show gives a group's GID, where it comes from, its members, and what uses
it: other groups, tags and secrets. list gives every group. Both read the
policy directory as it is here.

Options:
`

// readPolicy loads the policy directory of the working copy, for the
// commands that only show.
func readPolicy(ctx context.Context, env *cli.Env, d deps, dir, org string) (*load.Policy, error) {
	w, err := openWorkspace(ctx, d, newPrompter(env, d), dir, org, true)
	if err != nil {
		return nil, err
	}
	src, err := dirsource.Open(w.dir)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	p, _ := load.Load(src)
	return p, nil
}

// showFlagsUsage are the options of show and list, with their usage.
func showFlagsUsage(env *cli.Env, usage string, args []string) (dir, org string, asJSON bool, pos []string, code int) {
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	fs.StringVar(&dir, "dir", "", "the policy directory (default: the current directory when it is one, or the one init set up)")
	fs.StringVar(&org, "org", "", "the organisation, when init set up more than one on this machine")
	fs.BoolVar(&asJSON, "json", false, "write JSON, for scripts")
	pos, code = parseMixed(env, fs, usage, args)
	return dir, org, asJSON, pos, code
}

func groupShow(ctx context.Context, env *cli.Env, d deps, args []string) int {
	dir, org, asJSON, pos, code := showFlagsUsage(env, groupShowUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the group's name, once")
	}
	p, err := readPolicy(ctx, env, d, dir, org)
	if err != nil {
		return fail(env, err)
	}
	name := strings.TrimPrefix(pos[0], "group:")
	i := slices.IndexFunc(p.Groups, func(g load.Group) bool { return g.Name == name })
	if i < 0 {
		var known []string
		for _, g := range p.Groups {
			known = append(known, g.Name)
		}
		msg := fmt.Sprintf("there is no group %s in groups.yaml or people/idp-groups.yaml", load.Quote(name))
		if m := edit.Closest(name, known); m != "" {
			msg += fmt.Sprintf(" (did you mean %s?)", load.Quote(m))
		}
		return fail(env, fmt.Errorf("%s", msg))
	}
	info := groupInfoOf(p, p.Groups[i])
	if asJSON {
		return writeJSON(env, info)
	}
	writeGroup(env, info)
	return cli.ExitOK
}

func groupList(ctx context.Context, env *cli.Env, d deps, args []string) int {
	dir, org, asJSON, pos, code := showFlagsUsage(env, groupShowUsage, args)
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
	infos := []groupInfo{}
	for _, g := range p.Groups {
		infos = append(infos, groupInfoOf(p, g))
	}
	slices.SortFunc(infos, func(a, b groupInfo) int { return strings.Compare(a.Name, b.Name) })
	if asJSON {
		return writeJSON(env, infos)
	}
	if len(infos) == 0 {
		fmt.Fprintln(env.Stdout, "No groups yet: bunkhouse group add NAME --member user:NAME makes one.")
		return cli.ExitOK
	}
	for _, info := range infos {
		from := info.From
		if info.Status != "" && info.Status != "active" {
			from += ", " + info.Status
		}
		fmt.Fprintf(env.Stdout, "group:%-24s gid %d  %-12s %d member(s)\n", info.Name, info.GID, from, len(info.Members))
	}
	return cli.ExitOK
}

// writeGroup writes a group for people to read.
func writeGroup(env *cli.Env, info groupInfo) {
	from := info.From
	switch info.From {
	case "google":
		from = "Google Workspace, through the sync job (people/idp-groups.yaml): it follows the directory"
	case "microsoft":
		from = "Microsoft Entra ID, through the sync job (people/idp-groups.yaml): it follows the directory"
	case "directory":
		from = "the directory, through the sync job (people/idp-groups.yaml): it follows the directory"
	}
	fmt.Fprintf(env.Stdout, "group:%s\n", info.Name)
	fmt.Fprintf(env.Stdout, "  GID       %d\n", info.GID)
	fmt.Fprintf(env.Stdout, "  From      %s\n", from)
	if info.Status != "" {
		fmt.Fprintf(env.Stdout, "  Status    %s\n", info.Status)
	}
	fmt.Fprintf(env.Stdout, "  Members   %s\n", orNone(info.Members))
	fmt.Fprintf(env.Stdout, "  Used by   %s\n", orNoneSep(info.UsedBy, "; "))
}

// orNoneSep joins items with sep, or says none, as orNone does with
// commas.
func orNoneSep(items []string, sep string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, sep)
}

// writeJSON writes v as indented JSON.
func writeJSON(env *cli.Env, v any) int {
	enc := json.NewEncoder(env.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fail(env, err)
	}
	return cli.ExitOK
}
