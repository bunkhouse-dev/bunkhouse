package setup

import (
	"context"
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

// Folder returns the bunkhouse folder command: a tag's shared folders,
// shared_folders in machines/<tag>.yaml, with no YAML to edit.
func Folder() cli.Command { return folderCommand(osDeps()) }

func folderCommand(d deps) cli.Command {
	return cli.Command{
		Name:    "folder",
		Summary: "Add, change, show or remove a folder that a group owns on a tag's machines.",
		Subcommands: []cli.Command{
			{Name: "add", Summary: "Add a shared folder to a tag, sign it on a protected tag, and commit or propose the change.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return folderAdd(ctx, env, d, args)
			}},
			{Name: "set", Summary: "Change a shared folder's group, its read-only group or the mount it waits for.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return folderSet(ctx, env, d, args)
			}},
			{Name: "show", Summary: "Show a shared folder: its tag, its groups, the mount it waits for and its machines.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return folderShow(ctx, env, d, args)
			}},
			{Name: "list", Summary: "List the shared folders, of every tag or of one.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return folderList(ctx, env, d, args)
			}},
			{Name: "remove", Summary: "Stop the machines of a tag managing a shared folder; they delete nothing.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return folderRemove(ctx, env, d, args)
			}},
		},
	}
}

// folderNoSignature is what folder says on a delegated tag.
const folderNoSignature = "No signature is needed: shared folders on a delegated tag are not signed (C1, \"What needs an admin signature\")."

const folderAddUsage = `usage: bunkhouse folder add PATH --tag TAG --group GROUP [options]

Adds the shared folder PATH to the tag TAG, in shared_folders of
machines/TAG.yaml. Each machine with the tag keeps the folder: owned by
root and GROUP, mode 2770, with a default ACL, so that everyone in GROUP
reads and writes everything in it, whoever made each file. --read-only-for
gives another group read access. --needs-mount names the mount point the
folder belongs on: until it is mounted, the machine makes nothing there.
A machine makes only the folder itself, never a missing directory above
it.

PATH is under /data, /srv, /scratch, /shared or /mnt. Groups are NAME or
group:NAME, and the tag NAME or tag:NAME. The checks of bunkhouse check
run before anything is written.

On a protected tag shared folders are signed: as an admin, it shows what
is about to be signed and signs the change as bunkhouse sign does; anyone
else proposes it, and is told which admin signs it. On a delegated tag no
signature is needed. Then it commits the change, and pushes it or opens a
pull request.

Example:
  bunkhouse folder add /data/ml-research --tag gpu --group ml-research --needs-mount /data

Options:
`

func folderAdd(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var sg signOpts
	var tag string
	var n edit.Folder
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	sg.define(fs)
	fs.StringVar(&tag, "tag", "", "the tag whose machines keep the folder, NAME or tag:NAME")
	fs.StringVar(&n.Group, "group", "", "the group that owns the folder and writes in it, NAME or group:NAME")
	fs.StringVar(&n.ReadOnlyFor, "read-only-for", "", "another group, which reads the folder and does not write it")
	fs.StringVar(&n.NeedsMount, "needs-mount", "", "a mount point, the folder or a directory above it: nothing is made until it is mounted")
	pos, code := parseMixed(env, fs, folderAddUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the folder's path, once")
	}
	if tag == "" || n.Group == "" {
		return usageFail(env, "give --tag, the tag whose machines keep the folder, and --group, the group that owns it")
	}
	n.Path = pos[0]
	name := strings.TrimPrefix(tag, "tag:")
	return folderChange(ctx, env, d, o, sg, name, "folder add", "folder-add-"+name, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.AddFolder(src, now, name, n)
	})
}

const folderSetUsage = `usage: bunkhouse folder set PATH --tag TAG [options]

Changes the shared folder PATH of the tag TAG in place: its group, the
group that reads it and does not write it, and the mount it waits for.
--no-read-only-for and --no-needs-mount take those out. Only the lines of
that entry change; every other line of machines/TAG.yaml stays as it was.

Signed on a protected tag and not on a delegated one, as bunkhouse folder
add says.

Example:
  bunkhouse folder set /data/ml-research --tag gpu --read-only-for ml-platform

Options:
`

func folderSet(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var sg signOpts
	var tag string
	var fc edit.FolderChange
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	sg.define(fs)
	fs.StringVar(&tag, "tag", "", "the tag that shares the folder, NAME or tag:NAME")
	fs.StringVar(&fc.Group, "group", "", "the group that owns the folder and writes in it, NAME or group:NAME")
	fs.StringVar(&fc.ReadOnlyFor, "read-only-for", "", "another group, which reads the folder and does not write it")
	fs.BoolVar(&fc.NoReadOnlyFor, "no-read-only-for", false, "take read_only_for out: only the folder's group gets in")
	fs.StringVar(&fc.NeedsMount, "needs-mount", "", "a mount point, the folder or a directory above it: nothing is made until it is mounted")
	fs.BoolVar(&fc.NoNeedsMount, "no-needs-mount", false, "take needs_mount out: the folder is made whether or not anything is mounted")
	pos, code := parseMixed(env, fs, folderSetUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the folder's path, once")
	}
	if tag == "" {
		return usageFail(env, "give --tag, the tag that shares the folder")
	}
	if fc.ReadOnlyFor != "" && fc.NoReadOnlyFor {
		return usageFail(env, "--read-only-for and --no-read-only-for: give one")
	}
	if fc.NeedsMount != "" && fc.NoNeedsMount {
		return usageFail(env, "--needs-mount and --no-needs-mount: give one")
	}
	path, name := pos[0], strings.TrimPrefix(tag, "tag:")
	return folderChange(ctx, env, d, o, sg, name, "folder set", "folder-set-"+name, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.ChangeFolder(src, now, name, path, fc)
	})
}

const folderRemoveUsage = `usage: bunkhouse folder remove PATH --tag TAG [options]

Takes the shared folder PATH out of the tag TAG. The machines with the tag
stop managing the folder. They delete nothing: the folder and its files
stay as they are, with the owner, group and mode they had.

Signed on a protected tag and not on a delegated one, as bunkhouse folder
add says.

Example:
  bunkhouse folder remove /scratch/team --tag dev

Options:
`

func folderRemove(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var sg signOpts
	var tag string
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	sg.define(fs)
	fs.StringVar(&tag, "tag", "", "the tag that shares the folder, NAME or tag:NAME")
	pos, code := parseMixed(env, fs, folderRemoveUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the folder's path, once")
	}
	if tag == "" {
		return usageFail(env, "give --tag, the tag that shares the folder")
	}
	path, name := pos[0], strings.TrimPrefix(tag, "tag:")
	return folderChange(ctx, env, d, o, sg, name, "folder remove", "folder-remove-"+name, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.RemoveFolder(src, now, name, path)
	})
}

// folderChange makes one change to a tag's shared_folders: signed on a
// protected tag, or proposed for an admin to sign by anyone else, and
// unsigned on a delegated tag (C1, "What needs an admin signature").
func folderChange(ctx context.Context, env *cli.Env, d deps, o common, sg signOpts, tag, command, slug string, fn func(*dirsource.Dir, time.Time) (*edit.Change, error)) int {
	ui := newPrompter(env, d)
	w, err := openWorkspace(ctx, d, ui, o.dir, o.org, o.writeOnly)
	if err != nil {
		return fail(env, err)
	}
	p, err := w.policy()
	if err != nil {
		return fail(env, err)
	}
	// A tag that is not there is the change's to refuse, in its words.
	signs := slices.ContainsFunc(p.Tags, func(t load.Tag) bool { return t.Name == tag && t.Kind == "protected" })
	return signedChange(ctx, env, d, w, ui, sg, tagSigning{signs: signs, unsigned: folderNoSignature, propose: true, command: command, slug: slug, writeOnly: o.writeOnly, make: fn})
}

// folderRow is a shared folder as folder show and folder list give it:
// one entry of one tag.
type folderRow struct {
	Tag         string   `json:"tag"`
	Kind        string   `json:"kind"`
	Path        string   `json:"path"`
	Group       string   `json:"group"`
	ReadOnlyFor string   `json:"read_only_for,omitempty"`
	NeedsMount  string   `json:"needs_mount,omitempty"`
	Machines    []string `json:"machines"`
}

// folderRows are the shared folders of every tag, by path and then tag.
func folderRows(p *load.Policy) []folderRow {
	rows := []folderRow{}
	for _, t := range p.Tags {
		info := tagInfoOf(p, t)
		for _, f := range info.SharedFolders {
			rows = append(rows, folderRow{Tag: t.Name, Kind: t.Kind, Path: f.Path, Group: f.Group, ReadOnlyFor: f.ReadOnlyFor, NeedsMount: f.NeedsMount, Machines: info.Machines})
		}
	}
	slices.SortFunc(rows, func(a, b folderRow) int {
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return strings.Compare(a.Tag, b.Tag)
	})
	return rows
}

const folderShowUsage = `usage: bunkhouse folder show PATH [--tag TAG] [--json] [options]
       bunkhouse folder list [--tag TAG] [--json] [options]

show gives the shared folder PATH on each tag that shares it, or on TAG:
its group, the group that only reads it, the mount it waits for, the
machines that keep it and whether a change to it is signed. With --json it
gives a list, one entry for each tag. list gives every shared folder, or
those of TAG. Both read the policy directory as it is here.

Examples:
  bunkhouse folder show /data/ml-research
  bunkhouse folder list --tag gpu

Options:
`

// folderFlags are the options of show and list.
func folderFlags(env *cli.Env, args []string) (dir, org, tag string, asJSON bool, pos []string, code int) {
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	fs.StringVar(&dir, "dir", "", "the policy directory (default: the current directory when it is one, or the one init set up)")
	fs.StringVar(&org, "org", "", "the organisation, when init set up more than one on this machine")
	fs.StringVar(&tag, "tag", "", "only the folders of this tag, NAME or tag:NAME")
	fs.BoolVar(&asJSON, "json", false, "write JSON, for scripts")
	pos, code = parseMixed(env, fs, folderShowUsage, args)
	return dir, org, strings.TrimPrefix(tag, "tag:"), asJSON, pos, code
}

// tagRows are the rows of the tag, or every row when tag is "", and an
// error when there is no such tag.
func tagRows(p *load.Policy, tag string) ([]folderRow, error) {
	rows := folderRows(p)
	if tag == "" {
		return rows, nil
	}
	if !slices.ContainsFunc(p.Tags, func(t load.Tag) bool { return t.Name == tag }) {
		var known []string
		for _, t := range p.Tags {
			known = append(known, t.Name)
		}
		msg := fmt.Sprintf("there is no tag %s: no file machines/%s.yaml", load.Quote(tag), tag)
		if m := edit.Closest(tag, known); m != "" {
			msg += fmt.Sprintf(" (did you mean %s?)", load.Quote(m))
		}
		return nil, fmt.Errorf("%s", msg)
	}
	return slices.DeleteFunc(rows, func(r folderRow) bool { return r.Tag != tag }), nil
}

func folderShow(ctx context.Context, env *cli.Env, d deps, args []string) int {
	dir, org, tag, asJSON, pos, code := folderFlags(env, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the folder's path, once")
	}
	p, err := readPolicy(ctx, env, d, dir, org)
	if err != nil {
		return fail(env, err)
	}
	rows, err := tagRows(p, tag)
	if err != nil {
		return fail(env, err)
	}
	path := pos[0]
	var paths []string
	for _, r := range rows {
		paths = append(paths, r.Path)
	}
	rows = slices.DeleteFunc(rows, func(r folderRow) bool { return r.Path != path })
	if len(rows) == 0 {
		where := "no tag shares"
		if tag != "" {
			where = "tag:" + tag + " does not share"
		}
		msg := fmt.Sprintf("%s the folder %s", where, load.Quote(path))
		if m := edit.Closest(path, paths); m != "" {
			msg += fmt.Sprintf(" (did you mean %s?)", load.Quote(m))
		}
		return fail(env, fmt.Errorf("%s", msg))
	}
	if asJSON {
		return writeJSON(env, rows)
	}
	for i, r := range rows {
		if i > 0 {
			fmt.Fprintln(env.Stdout)
		}
		writeFolder(env, r)
	}
	return cli.ExitOK
}

func folderList(ctx context.Context, env *cli.Env, d deps, args []string) int {
	dir, org, tag, asJSON, pos, code := folderFlags(env, args)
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
	rows, err := tagRows(p, tag)
	if err != nil {
		return fail(env, err)
	}
	if asJSON {
		return writeJSON(env, rows)
	}
	if len(rows) == 0 {
		fmt.Fprintln(env.Stdout, "No shared folders yet: bunkhouse folder add PATH --tag TAG --group GROUP adds one.")
		return cli.ExitOK
	}
	for _, r := range rows {
		line := fmt.Sprintf("%-32s tag:%-16s %s", r.Path, r.Tag, r.Group)
		if r.ReadOnlyFor != "" {
			line += ", read-only for " + r.ReadOnlyFor
		}
		if r.NeedsMount != "" {
			line += ", once " + r.NeedsMount + " is mounted"
		}
		fmt.Fprintln(env.Stdout, line)
	}
	return cli.ExitOK
}

// writeFolder writes a shared folder of one tag for people to read.
func writeFolder(env *cli.Env, r folderRow) {
	line := func(label, value string) { fmt.Fprintf(env.Stdout, "  %-21s %s\n", label, value) }
	fmt.Fprintf(env.Stdout, "%s on tag:%s, %s\n", r.Path, r.Tag, r.Kind)
	line("Group", r.Group+": owns it and writes in it")
	readOnly := "none"
	if r.ReadOnlyFor != "" {
		readOnly = r.ReadOnlyFor + ": reads it and does not write"
	}
	line("Read-only for", readOnly)
	mount := "none: made whether or not anything is mounted"
	if r.NeedsMount != "" {
		mount = r.NeedsMount + ": nothing is made until it is mounted"
	}
	line("Needs mount", mount)
	line("Machines", orNone(r.Machines))
	if r.Kind == "protected" {
		line("Signed", "yes: a change is signed by an admin")
	} else {
		line("Signed", "no")
	}
}
