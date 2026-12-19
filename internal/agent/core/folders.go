package core

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/bundle/outer"
)

// FolderPlan is one shared folder the host should keep: C3, "Shared
// folders". The folder is owned by root and the group GID, mode 2770, with
// a default ACL that keeps what is made in it writable by that group; when
// ReadGID is not 0, that group may read it and not write it.
type FolderPlan struct {
	Path        string
	Group       string
	GID         uint32
	NeedsMount  string
	ReadOnlyFor string
	ReadGID     uint32
}

// resolveFolders fills p.Folders, for a plan that serves.
//
// C3, Shared folders: the folders are those of the host's tags, from the
// snapshot on a protected tag and from the outer payload on a delegated one.
// A folder is kept only when its group is served here with the GID the
// bundle gives it, and on a protected host only when that is the GID the
// snapshot signed. A read-only group that is not served so is left out of
// the folder's ACL, which only narrows it. Two tags of the host that name
// one path differently, or a path inside another, keep neither, and the
// host reports it. In take-away mode and on an admin-only host the host
// keeps no folder: it changes nothing on disk, and reports it.
func resolveFolders(p *Plan, in Input) {
	cp := in.Checkpoint
	host, _ := cp.Snapshot.HostByKey(in.HostKey)
	groups := map[string]outer.Group{}
	for _, g := range cp.Payload.Groups {
		groups[g.Name] = g
	}

	// byPath holds each path the host's tags name, with the tags that
	// name it and the plan each gives.
	type named struct {
		tag  string
		plan FolderPlan
		why  string
	}
	byPath := map[string][]named{}
	for _, name := range host.Tags {
		var list []verify.SharedFolder
		if p.Kind == verify.Protected {
			t, _ := cp.Snapshot.Tag(name)
			list = t.SharedFolders
		} else if t, ok := outerTag(cp.Payload, name); ok && t.Delegated != nil {
			list = verify.Folders(t.Delegated.SharedFolders)
		}
		for _, sf := range list {
			fp, why := planFolder(p, sf, groups)
			byPath[sf.Path] = append(byPath[sf.Path], named{tag: name, plan: fp, why: why})
		}
	}
	if len(byPath) == 0 {
		return
	}
	paths := slices.Sorted(maps.Keys(byPath))
	switch {
	case p.AdminOnly:
		p.Reports = append(p.Reports, "this host is admin-only: its shared folders are left as they are")
		return
	case p.TakeAway:
		p.Reports = append(p.Reports, "the host is in take-away mode: its shared folders are left as they are until a fresh bundle arrives")
		return
	}
	for _, path := range paths {
		list := byPath[path]
		first := list[0]
		if i := slices.IndexFunc(list, func(n named) bool { return n.plan != first.plan || n.why != first.why }); i >= 0 {
			p.Reports = append(p.Reports, fmt.Sprintf("shared folder %s is not kept: the tags %s and %s name it differently", path, first.tag, list[i].tag))
			continue
		}
		if i := slices.IndexFunc(paths, func(other string) bool {
			return strings.HasPrefix(path, other+"/") || strings.HasPrefix(other, path+"/")
		}); i >= 0 {
			p.Reports = append(p.Reports, fmt.Sprintf("shared folder %s is not kept: %s is inside it or it is inside %s, and the host keeps neither", path, paths[i], paths[i]))
			continue
		}
		if first.why != "" {
			p.Reports = append(p.Reports, fmt.Sprintf("shared folder %s is not kept: %s", path, first.why))
			continue
		}
		p.Folders = append(p.Folders, first.plan)
	}
}

// planFolder works out how the host keeps sf, or why it does not.
func planFolder(p *Plan, sf verify.SharedFolder, groups map[string]outer.Group) (FolderPlan, string) {
	fp := FolderPlan{Path: sf.Path, Group: sf.Group, NeedsMount: sf.NeedsMount}
	gid, why := folderGroup(p, sf.Group, sf.GID, groups)
	if why != "" {
		return fp, why
	}
	fp.GID = gid
	if sf.ReadOnlyFor != "" {
		if rgid, why := folderGroup(p, sf.ReadOnlyFor, sf.ReadOnlyGID, groups); why == "" {
			fp.ReadOnlyFor, fp.ReadGID = sf.ReadOnlyFor, rgid
		}
	}
	return fp, ""
}

// folderGroup returns the GID of the group name as the host serves it, or
// why it does not serve it as the folder needs. signed is the GID the
// snapshot gives, or 0 for a delegated tag's folder.
func folderGroup(p *Plan, name string, signed int64, groups map[string]outer.Group) (uint32, string) {
	og, inOuter := groups[name]
	served, inTable := p.Table.Group(name)
	switch {
	case !inOuter:
		return 0, fmt.Sprintf("the bundle has no group %s", name)
	case p.Kind == verify.Protected && og.GID != signed:
		return 0, fmt.Sprintf("the snapshot gives the group %s GID %d and the bundle gives it %d", name, signed, og.GID)
	case !inTable || int64(served.GID) != og.GID:
		return 0, fmt.Sprintf("the group %s is not served on this host: it is skipped, or no member of it may log in here", name)
	}
	return served.GID, ""
}
