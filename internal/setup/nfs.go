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

// NFS returns the bunkhouse nfs command: share a directory of one machine
// with the machines of other tags, with no YAML to edit.
func NFS() cli.Command { return nfsCommand(osDeps()) }

func nfsCommand(d deps) cli.Command {
	return cli.Command{
		Name:    "nfs",
		Summary: "Share a directory of one machine with other machines over NFS.",
		Subcommands: []cli.Command{
			{Name: "add", Summary: "Export a directory of a tag's one machine, and mount it on other tags.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return nfsAdd(ctx, env, d, args)
			}},
			{Name: "mount", Summary: "Mount an export on the machines of a tag.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return nfsMount(ctx, env, d, args)
			}},
			{Name: "unmount", Summary: "Stop mounting an export on the machines of a tag.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return nfsUnmount(ctx, env, d, args)
			}},
			{Name: "remove", Summary: "Stop exporting a directory.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return nfsRemove(ctx, env, d, args)
			}},
			{Name: "list", Summary: "List the exports and where they are mounted.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return nfsList(ctx, env, d, args)
			}},
			{Name: "show", Summary: "Show an export: its machine, path, networks and mounts.", Run: func(ctx context.Context, env *cli.Env, args []string) int {
				return nfsShow(ctx, env, d, args)
			}},
		},
	}
}

// nfsNoSignature is what nfs says when every tag it changed is delegated.
const nfsNoSignature = "No signature is needed: on a delegated tag nfs_exports and nfs_mounts are not signed (C1, \"What needs an admin signature\")."

const nfsAddUsage = `usage: bunkhouse nfs add NAME --server-tag TAG --path PATH [--mount-tags TAG[,TAG] --mount PATH] [options]

Exports the directory PATH of the one machine of tag TAG over NFS, as NAME,
and with --mount-tags mounts it at --mount on the machines of those tags.
It writes nfs_exports in machines/TAG.yaml and nfs_mounts in the file of
each mount tag.

On a tailnet, Tailscale is used without asking: the export is open to the
tailnet address of each machine that mounts it and to nothing else, and
those machines mount it from the server's tailnet name. The server's agent
looks the addresses up again at each check, so a machine that joins or
leaves the tailnet is picked up. --network opens it to networks instead,
for machines off the tailnet; --address sets where machines mount it from.

The agent on the server installs the NFS server, exports the directory
with root_squash, sync and NFSv4 only, opens firewalld where it runs, and
on each machine that mounts it writes an automount that mounts it on first
use. The settings are fixed. PATH and --mount are under /data, /srv,
/scratch, /shared or /mnt. With --network, name the smallest networks
that hold the machines that mount it: root on any machine in them can act
as anyone on the share. A mount never crosses kinds, a delegated tag's export is
mounted only on delegated tags and a protected tag's only on protected
ones, and the server's tag has exactly one machine.

With --homes the export holds the homes of the people of the machines
that mount it: the server's agent makes a home there for each person who
may log in on one of them, and on those machines each person's home is
in the mount, such as /shared/home/sarah, the same on all of them. Admin
accounts' homes stay on each machine's own disk. A tag mounts at most one
homes export.

On a protected tag the change is signed, as bunkhouse sign does; on a
delegated tag it is not. Then it is committed, and pushed or proposed.

Options:
`

func nfsAdd(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var sg signOpts
	var server, path, address, mount string
	var homes bool
	var networks, mountTags multiFlag
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	sg.define(fs)
	fs.StringVar(&server, "server-tag", "", "the tag of the one machine that exports it")
	fs.StringVar(&path, "path", "", "the directory to export, under /data, /srv, /scratch, /shared or /mnt")
	fs.Var(&networks, "network", "CIDR[,CIDR]: the networks that may mount it, such as 10.0.0.0/24, in place of the tailnet addresses of the machines that mount it; may be repeated")
	fs.StringVar(&address, "address", "", "the address machines mount it from (default: the server's tailnet name, or else the name it was enrolled under)")
	fs.BoolVar(&homes, "homes", false, "keep the homes of the people of the machines that mount it here (see Shared homes)")
	fs.Var(&mountTags, "mount-tags", "TAG[,TAG]: the tags whose machines mount it; may be repeated")
	fs.StringVar(&mount, "mount", "", "where the machines of --mount-tags mount it")
	pos, code := parseMixed(env, fs, nfsAddUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the export's name, once")
	}
	if server == "" || path == "" {
		return usageFail(env, "give --server-tag and --path: the machine and the directory")
	}
	n := edit.NewExport{Name: pos[0], Server: server, Path: path, Network: splitLists(networks), Address: address, Homes: homes, MountTags: splitLists(mountTags), MountPath: mount}
	if (len(n.MountTags) == 0) != (mount == "") {
		return usageFail(env, "give --mount-tags and --mount together: the tags that mount it, and where")
	}
	tags := append([]string{n.Server}, n.MountTags...)
	return nfsChange(ctx, env, d, o, sg, tags, "nfs add", "nfs-add-"+n.Name, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.AddExport(src, now, n)
	})
}

const nfsMountUsage = `usage: bunkhouse nfs mount NAME --tag TAG --path PATH [options]
       bunkhouse nfs unmount NAME --tag TAG [options]

mount has the machines of tag TAG mount the export NAME at PATH, under
/data, /srv, /scratch, /shared or /mnt; unmount stops it. The agent on each
machine writes or removes an automount; nothing on the share is touched.
A mount never crosses kinds. On a protected tag the change is signed, as
bunkhouse sign does; on a delegated tag it is not.

Options:
`

func nfsMount(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var sg signOpts
	var tag, path string
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	sg.define(fs)
	fs.StringVar(&tag, "tag", "", "the tag whose machines mount it")
	fs.StringVar(&path, "path", "", "where they mount it")
	pos, code := parseMixed(env, fs, nfsMountUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the export's name, once")
	}
	if tag == "" || path == "" {
		return usageFail(env, "give --tag and --path: the machines that mount it, and where")
	}
	name := pos[0]
	return nfsChange(ctx, env, d, o, sg, []string{tag}, "nfs mount", "nfs-mount-"+name, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.AddMount(src, now, name, tag, path)
	})
}

func nfsUnmount(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var sg signOpts
	var tag string
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	sg.define(fs)
	fs.StringVar(&tag, "tag", "", "the tag whose machines stop mounting it")
	pos, code := parseMixed(env, fs, nfsMountUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the export's name, once")
	}
	if tag == "" {
		return usageFail(env, "give --tag: the machines that stop mounting it")
	}
	name := pos[0]
	return nfsChange(ctx, env, d, o, sg, []string{tag}, "nfs unmount", "nfs-unmount-"+name, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.RemoveMount(src, now, name, tag)
	})
}

const nfsRemoveUsage = `usage: bunkhouse nfs remove NAME [--and-mounts] [options]

Stops exporting NAME: its entry leaves nfs_exports of its tag. While a tag
mounts it, it is refused, unless --and-mounts takes those mounts out in the
same change. The agents stop the mounts and the export; the directory and
its files stay on the server. On a protected tag the change is signed.

Options:
`

func nfsRemove(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var sg signOpts
	var andMounts bool
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	sg.define(fs)
	fs.BoolVar(&andMounts, "and-mounts", false, "take out the mounts of it too")
	pos, code := parseMixed(env, fs, nfsRemoveUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the export's name, once")
	}
	name := pos[0]
	p, err := readPolicy(ctx, env, d, o.dir, o.org)
	if err != nil {
		return fail(env, err)
	}
	var tags []string
	for _, e := range edit.NFSExports(p) {
		if e.Entry.Name.V == name {
			tags = append(tags, e.Tag)
		}
	}
	for _, m := range edit.NFSMounts(p, name) {
		tags = append(tags, m.Tag)
	}
	return nfsChangeIn(ctx, env, d, o, sg, edit.NFSSigned(p, tags...), "nfs remove", "nfs-remove-"+name, func(src *dirsource.Dir, now time.Time) (*edit.Change, error) {
		return edit.RemoveExport(src, now, name, andMounts)
	})
}

// nfsChange makes a change to the NFS entries of tags, signed when one of
// them is protected.
func nfsChange(ctx context.Context, env *cli.Env, d deps, o common, sg signOpts, tags []string, command, slug string, fn func(*dirsource.Dir, time.Time) (*edit.Change, error)) int {
	p, err := readPolicy(ctx, env, d, o.dir, o.org)
	if err != nil {
		return fail(env, err)
	}
	for i := range tags {
		tags[i] = strings.TrimPrefix(tags[i], "tag:")
	}
	return nfsChangeIn(ctx, env, d, o, sg, edit.NFSSigned(p, tags...), command, slug, fn)
}

func nfsChangeIn(ctx context.Context, env *cli.Env, d deps, o common, sg signOpts, signs bool, command, slug string, fn func(*dirsource.Dir, time.Time) (*edit.Change, error)) int {
	return tagChangeSaying(ctx, env, d, o, sg, signs, nfsNoSignature, command, slug, fn)
}

// splitLists reads options that may each hold a list: a,b and a b.
func splitLists(values []string) []string {
	return splitList(strings.Join(values, ","))
}

// exportInfo is an export as nfs show and nfs list give it.
type exportInfo struct {
	Name     string      `json:"name"`
	Tag      string      `json:"tag"`
	Kind     string      `json:"kind"`
	Machines []string    `json:"machines"`
	Path     string      `json:"path"`
	Network  []string    `json:"network"`
	Address  string      `json:"address,omitempty"`
	Homes    bool        `json:"homes,omitempty"`
	Mounts   []mountInfo `json:"mounts"`
}

// mountInfo is one tag's mount of an export.
type mountInfo struct {
	Tag  string `json:"tag"`
	Path string `json:"path"`
}

func exportInfos(p *load.Policy) []exportInfo {
	kinds := map[string]string{}
	for _, t := range p.Tags {
		kinds[t.Name] = t.Kind
	}
	infos := []exportInfo{}
	for _, e := range edit.NFSExports(p) {
		info := exportInfo{Name: e.Entry.Name.V, Tag: e.Tag, Kind: kinds[e.Tag], Machines: edit.TagMachines(p, e.Tag),
			Path: e.Entry.Path.V, Network: []string{}, Address: e.Entry.Address.V, Homes: e.Entry.Homes, Mounts: []mountInfo{}}
		if info.Machines == nil {
			info.Machines = []string{}
		}
		for _, n := range e.Entry.Network {
			info.Network = append(info.Network, n.V)
		}
		for _, m := range edit.NFSMounts(p, info.Name) {
			info.Mounts = append(info.Mounts, mountInfo{Tag: m.Tag, Path: m.Entry.Path.V})
		}
		infos = append(infos, info)
	}
	return infos
}

const nfsShowUsage = `usage: bunkhouse nfs show NAME [--json] [options]
       bunkhouse nfs list [--json] [options]

show gives an export's tag and machine, its path, the networks that may
mount it, and the tags that mount it, where. list gives every export. Both
read the policy directory as it is here; bunkhouse status --host on a
machine shows what its agent has in place and what is wrong.

Options:
`

func nfsShow(ctx context.Context, env *cli.Env, d deps, args []string) int {
	dir, org, asJSON, pos, code := showFlagsUsage(env, nfsShowUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give the export's name, once")
	}
	p, err := readPolicy(ctx, env, d, dir, org)
	if err != nil {
		return fail(env, err)
	}
	infos := exportInfos(p)
	i := slices.IndexFunc(infos, func(e exportInfo) bool { return e.Name == pos[0] })
	if i < 0 {
		var known []string
		for _, e := range infos {
			known = append(known, e.Name)
		}
		msg := fmt.Sprintf("there is no NFS export %s", load.Quote(pos[0]))
		if m := edit.Closest(pos[0], known); m != "" {
			msg += fmt.Sprintf(" (did you mean %s?)", load.Quote(m))
		}
		return fail(env, fmt.Errorf("%s", msg))
	}
	if asJSON {
		return writeJSON(env, infos[i])
	}
	e := infos[i]
	line := func(label, value string) { fmt.Fprintf(env.Stdout, "  %-10s %s\n", label, value) }
	fmt.Fprintf(env.Stdout, "%s, exported by tag:%s (%s)\n", e.Name, e.Tag, e.Kind)
	line("Machine", orNone(e.Machines))
	line("Path", e.Path)
	if len(e.Network) == 0 {
		line("Networks", "the tailnet addresses of the machines that mount it")
	} else {
		line("Networks", strings.Join(e.Network, ", "))
	}
	if e.Address != "" {
		line("Address", e.Address)
	}
	if e.Homes {
		line("Homes", "the homes of the people of the machines that mount it")
	}
	var mounts []string
	for _, m := range e.Mounts {
		mounts = append(mounts, "tag:"+m.Tag+" at "+m.Path)
	}
	line("Mounted by", orNoneSep(mounts, "; "))
	return cli.ExitOK
}

func nfsList(ctx context.Context, env *cli.Env, d deps, args []string) int {
	dir, org, asJSON, pos, code := showFlagsUsage(env, nfsShowUsage, args)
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
	infos := exportInfos(p)
	if asJSON {
		return writeJSON(env, infos)
	}
	if len(infos) == 0 {
		fmt.Fprintln(env.Stdout, "No NFS exports yet: bunkhouse nfs add NAME --server-tag TAG --path PATH makes one.")
		return cli.ExitOK
	}
	for _, e := range infos {
		var mounts []string
		for _, m := range e.Mounts {
			mounts = append(mounts, "tag:"+m.Tag)
		}
		fmt.Fprintf(env.Stdout, "%-16s tag:%-14s %-24s mounted by: %s\n", e.Name, e.Tag, e.Path, orNone(mounts))
	}
	return cli.ExitOK
}
