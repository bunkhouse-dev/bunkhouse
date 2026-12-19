package check

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/load"
)

// NFS is the part of check 6 that is about NFS exports and mounts (C1,
// "machines/<tag>.yaml", "nfs_exports and nfs_mounts"). The forms of each
// entry, and what one tag's entries say about each other, are checked as
// the file is read; this checks what looks past one entry:
//
//   - an admin_only tag has neither key;
//   - no two exports share a name, in the whole policy;
//   - a tag with nfs_exports has exactly one machine;
//   - every mount names a tag with an export of that name, of the same
//     kind as the tag that mounts it;
//   - no shared folder of a tag is on one of its own NFS mounts;
//   - on each machine: it does not mount its own export, and no two of its
//     exports and mounts are at one path or inside each other, except the
//     same mount named by two tags;
//   - a tag, and a machine, mount at most one homes export;
//   - a secret with home_link goes to every tag that mounts a homes export
//     or to none of them, so that the link stays in a shared home.
func NFS(p *load.Policy) []load.Finding {
	var r report
	ix := newIndex(p)
	machines := map[string][]string{}
	for _, h := range p.Hosts {
		for _, ref := range h.Tags {
			machines[ref.Name] = append(machines[ref.Name], h.Name)
		}
	}
	exportAt := map[string]string{} // export name -> tag
	for _, t := range p.Tags {
		if t.AdminOnly {
			if len(t.NFSExports) > 0 {
				r.block(6, t.Keys["nfs_exports"], "nfs_exports is not empty, and the tag is admin_only: an admin-only machine serves no normal account, so its NFS server could not look up the groups of the people whose files it holds. Make the file server's tag protected without admin_only, and list in login the groups that own its folders")
			}
			if len(t.NFSMounts) > 0 {
				r.block(6, t.Keys["nfs_mounts"], "nfs_mounts is not empty, and the tag is admin_only: an admin-only machine serves no normal account, and its root and admin accounts would reach the share only as nobody")
			}
		}
		for _, e := range t.NFSExports {
			if e.Name.V == "" {
				continue
			}
			if other, ok := exportAt[e.Name.V]; ok {
				r.block(6, e.Name.Pos, "the NFS export %s is also an export of tag:%s: an export's name is its name in the whole policy, so that bunkhouse nfs and nfs_mounts can name it alone", load.Quote(e.Name.V), other)
				continue
			}
			exportAt[e.Name.V] = t.Name
		}
		if len(t.NFSExports) > 0 && !t.AdminOnly {
			switch m := machines[t.Name]; len(m) {
			case 1:
			case 0:
				r.block(6, t.Keys["nfs_exports"], "tag:%s has nfs_exports and no machine carries it: an export is served by the tag's one machine. Enroll the file server first, with bunkhouse machine add --tags %s", t.Name, t.Name)
			default:
				slices.Sort(m)
				r.block(6, t.Keys["nfs_exports"], "tag:%s has nfs_exports and %d machines carry it (%s): an export is served by one machine, so a tag with nfs_exports has exactly one. Give the file server a tag of its own", t.Name, len(m), strings.Join(m, ", "))
			}
		}
	}
	for _, t := range p.Tags {
		for _, m := range t.NFSMounts {
			if m.From.Name == "" || m.Export.V == "" {
				continue
			}
			from := ix.tags[m.From.Name]
			if from == nil {
				r.block(6, m.From.Pos, "the NFS mount at %s is from %s, and there is no file machines/%s.yaml", load.Quote(m.Path.V), m.From.String(), m.From.Name)
				continue
			}
			e := exportOf(from, m.Export.V)
			if e == nil {
				r.block(6, m.Export.Pos, "the NFS mount at %s is of %s, and %s has no export of that name%s", load.Quote(m.Path.V), load.Quote(m.Export.V), m.From.String(), exportHint(from))
				continue
			}
			if t.Kind != "" && from.Kind != "" && t.Kind != from.Kind {
				r.block(6, m.Pos, "tag:%s is %s and mounts %s of %s, which is %s: an NFS share never crosses kinds. Root on any machine that mounts a share can act as anyone on it, root_squash or not, so a %s machine would reach what the %s machines keep there. Export it from a %s tag, or keep the data apart", t.Name, t.Kind, load.Quote(m.Export.V), m.From.String(), from.Kind, delegatedOf(t.Kind, from.Kind), protectedOf(t.Kind, from.Kind), t.Kind)
			}
			for _, sf := range t.SharedFolders {
				if sf.Path.V == "" || m.Path.V == "" || !names.PathsOverlap(sf.Path.V, m.Path.V) {
					continue
				}
				if !strings.HasPrefix(sf.Path.V, m.Path.V+"/") {
					r.block(6, sf.Path.Pos, "the shared folder %s and the NFS mount at %s overlap: a shared folder is inside a mount, never the mount itself or above it", load.Quote(sf.Path.V), load.Quote(m.Path.V))
					continue
				}
				on := e.Path.V + strings.TrimPrefix(sf.Path.V, m.Path.V)
				r.block(6, sf.Path.Pos, "the shared folder %s is on the NFS mount at %s: root on an NFS client is squashed, so these machines cannot set its owner, mode or ACL. List it on %s instead, at %s, where the export's machine keeps it for every machine that mounts it", load.Quote(sf.Path.V), load.Quote(m.Path.V), m.From.String(), load.Quote(on))
			}
		}
	}
	nfsHomes(&r, p, ix)
	for _, h := range p.Hosts {
		nfsHost(&r, ix, h)
	}
	return r.Findings
}

// nfsHomes checks the rules of homes exports that look past one entry.
func nfsHomes(r *report, p *load.Policy, ix index) {
	mountedBy := map[string][]string{} // homes export -> tags that mount it
	for _, t := range p.Tags {
		var homes []string
		for _, m := range t.NFSMounts {
			from := ix.tags[m.From.Name]
			if from == nil {
				continue
			}
			if e := exportOf(from, m.Export.V); e != nil && e.Homes {
				homes = append(homes, m.Export.V)
				mountedBy[m.Export.V] = append(mountedBy[m.Export.V], t.Name)
			}
		}
		if len(homes) > 1 {
			r.block(6, t.Keys["nfs_mounts"], "tag:%s mounts the homes exports %s: a machine keeps its people's homes in one place, so a tag mounts at most one homes export", t.Name, strings.Join(homes, " and "))
		}
	}
	if p.SecretAccess == nil {
		return
	}
	for _, export := range slices.Sorted(maps.Keys(mountedBy)) {
		tags := mountedBy[export]
		for _, s := range p.SecretAccess.Secrets {
			if s.Removed || s.HomeLink.V == "" {
				continue
			}
			var with, without []string
			for _, t := range tags {
				if slices.ContainsFunc(s.Machines, func(ref load.Ref) bool { return ref.Name == t }) {
					with = append(with, "tag:"+t)
				} else {
					without = append(without, "tag:"+t)
				}
			}
			if len(with) > 0 && len(without) > 0 {
				r.block(6, s.HomeLink.Pos, "the secret %s has home_link %s and goes to %s but not to %s, which keep their people's homes in the homes export %s too: the link would come and go in one home as people log in on one machine and another. Give the secret to every tag that mounts %s, or leave out home_link and use the secret's path", load.Quote(s.Name), load.Quote(s.HomeLink.V), strings.Join(with, ", "), strings.Join(without, ", "), load.Quote(export), load.Quote(export))
			}
		}
	}
}

// nfsHost checks one machine's exports and mounts together.
func nfsHost(r *report, ix index, h load.Host) {
	type place struct {
		path, what, tag string
		mount           *load.NFSMount
	}
	var places []place
	var homes []string
	carries := map[string]bool{}
	for _, ref := range h.Tags {
		carries[ref.Name] = true
	}
	for _, ref := range h.Tags {
		t := ix.tags[ref.Name]
		if t == nil {
			continue
		}
		for _, e := range t.NFSExports {
			if e.Path.V != "" {
				places = append(places, place{path: e.Path.V, tag: t.Name, what: fmt.Sprintf("the export %s of tag:%s", load.Quote(e.Name.V), t.Name)})
			}
		}
		for i, m := range t.NFSMounts {
			if m.Path.V == "" {
				continue
			}
			if carries[m.From.Name] && m.From.Name != "" {
				r.block(6, h.TagsPos, "the machine %s carries %s, which exports %s, and tag:%s, which mounts it: a machine does not mount its own export", load.Quote(h.Name), m.From.String(), load.Quote(m.Export.V), t.Name)
			}
			places = append(places, place{path: m.Path.V, tag: t.Name, what: fmt.Sprintf("the mount of %s by tag:%s", load.Quote(m.Export.V), t.Name), mount: &t.NFSMounts[i]})
			if from := ix.tags[m.From.Name]; from != nil {
				if e := exportOf(from, m.Export.V); e != nil && e.Homes && !slices.Contains(homes, m.Export.V) {
					homes = append(homes, m.Export.V)
				}
			}
		}
	}
	for i, a := range places {
		for _, b := range places[:i] {
			// Two places of one tag are the file's own rule, read with it.
			if a.tag == b.tag || !names.PathsOverlap(a.path, b.path) {
				continue
			}
			if a.mount != nil && b.mount != nil && a.path == b.path && a.mount.From.Name == b.mount.From.Name && a.mount.Export.V == b.mount.Export.V {
				continue
			}
			r.block(6, h.TagsPos, "on the machine %s, %s at %s and %s at %s overlap: a machine's NFS exports and mounts are each at a path of their own", load.Quote(h.Name), a.what, load.Quote(a.path), b.what, load.Quote(b.path))
		}
	}
	if len(homes) > 1 {
		r.block(6, h.TagsPos, "the machine %s mounts the homes exports %s through its tags: a machine keeps its people's homes in one place, so it mounts at most one homes export", load.Quote(h.Name), strings.Join(homes, " and "))
	}
}

// exportOf is the export name of the tag t, or nil.
func exportOf(t *load.Tag, name string) *load.NFSExport {
	for i, e := range t.NFSExports {
		if e.Name.V == name {
			return &t.NFSExports[i]
		}
	}
	return nil
}

// exportHint names the exports a tag has, for a mount that names another.
func exportHint(t *load.Tag) string {
	var list []string
	for _, e := range t.NFSExports {
		list = append(list, e.Name.V)
	}
	if len(list) == 0 {
		return ": it has no nfs_exports"
	}
	return ": it exports " + strings.Join(list, ", ")
}

func delegatedOf(a, b string) string {
	if a == "delegated" || b == "delegated" {
		return "delegated"
	}
	return a
}

func protectedOf(a, b string) string {
	if a == "protected" || b == "protected" {
		return "protected"
	}
	return a
}
