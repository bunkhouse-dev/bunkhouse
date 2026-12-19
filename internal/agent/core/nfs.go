package core

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/names"
)

// NFSPlan is what the host should have of NFS: the exports it serves and
// the exports it mounts. C3, "NFS exports and mounts".
type NFSPlan struct {
	// Exports are sorted by path.
	Exports []NFSExportPlan

	// Mounts are sorted by path.
	Mounts []NFSMountPlan

	// Problems are what keeps an entry of the host's tags from the host,
	// for bunkhouse status.
	Problems []string

	// HomesAt is the path of the homes mount, under which the normal
	// accounts' homes are, or "" when the host has none.
	HomesAt string
}

// HomeAccount is a normal account whose home a homes export holds.
type HomeAccount struct {
	Name string
	UID  uint32
}

// NFSExportPlan is one export to serve. With Network, it is open to those
// networks. Without, it is open to the tailnet addresses of Clients, the
// hosts that mount it, which the host looks up at each reconcile; Resolved
// marks a Network already looked up (take-away mode keeps what is in
// place).
type NFSExportPlan struct {
	Name     string
	Path     string
	Network  []string
	Clients  []string
	Resolved bool

	// Homes is set on a homes export: the normal accounts that may log in
	// on a host that mounts it, sorted by name, each of which has its home
	// at Path/<name>. It may be empty.
	Homes      bool
	HomeOwners []HomeAccount
}

// NFSMountPlan is one export to mount: the export Export, served by
// Server at the directory Remote, mounted at Path. Server is the export's
// address, or the name the server was enrolled under. Tailnet marks an
// export with no address, which the host mounts from the server's tailnet
// address when both are on one tailnet and Network, the export's networks,
// is empty or holds the host's tailnet address. Resolved marks a Server
// already looked up.
type NFSMountPlan struct {
	Export   string
	Server   string
	Remote   string
	Path     string
	Network  []string
	Tailnet  bool
	Resolved bool

	// Homes marks a mount of a homes export.
	Homes bool
}

// Same reports whether m and o are one mount, named the same way.
func (m NFSMountPlan) Same(o NFSMountPlan) bool {
	return m.Export == o.Export && m.Server == o.Server && m.Remote == o.Remote && m.Path == o.Path &&
		slices.Equal(m.Network, o.Network) && m.Tailnet == o.Tailnet && m.Resolved == o.Resolved && m.Homes == o.Homes
}

// What is the server and directory the mount names: server:/path, with an
// IPv6 address in brackets.
func (m NFSMountPlan) What() string {
	if strings.Contains(m.Server, ":") {
		return "[" + m.Server + "]:" + m.Remote
	}
	return m.Server + ":" + m.Remote
}

// ServerOf is the server of what, a What of a mount of remote, or "".
func ServerOf(what, remote string) string {
	server, ok := strings.CutSuffix(what, ":"+remote)
	if !ok {
		return ""
	}
	return strings.TrimSuffix(strings.TrimPrefix(server, "["), "]")
}

// nfsTag is what one of the host's tags says about NFS.
type nfsTag struct {
	exports []verify.NFSExport
	mounts  []verify.NFSMount
}

// nfsOf reads a tag's NFS entries: from the snapshot when the host is
// protected, and from the outer payload's delegated part when it is
// delegated. ok is false when the tag is not of the host's kind there.
func nfsOf(p *Plan, cp *Checkpoint, name string) (nfsTag, bool) {
	t, ok := cp.Snapshot.Tag(name)
	if !ok || t.Kind != p.Kind {
		return nfsTag{}, false
	}
	if p.Kind == verify.Protected {
		return nfsTag{exports: t.NFSExports, mounts: t.NFSMounts}, true
	}
	if o, ok := outerTag(cp.Payload, name); ok && o.Delegated != nil {
		return nfsTag{exports: verify.Exports(o.Delegated.NFSExports), mounts: verify.Mounts(o.Delegated.NFSMounts)}, true
	}
	return nfsTag{}, true
}

// resolveNFS fills p.NFS, for a plan that serves.
//
// C3, "NFS exports and mounts": the host serves the exports of its tags and
// mounts the exports its tags name, from the snapshot on a protected host
// and from the outer payload on a delegated one; an export of the other
// kind is never mounted. An export is served only by the one host of its
// tag, and mounted from that host. An export without network is open to
// the hosts of its own kind that mount it. A host never mounts its own
// export. Two of the host's exports and mounts at one path, or one inside
// another, keep neither, unless they are one mount named the same way
// twice. An admin-only host has none. In take-away mode the host adds and
// changes nothing: it keeps what is in place and still in the policy, as
// it is.
func resolveNFS(p *Plan, in Input) {
	cp := in.Checkpoint
	host, _ := cp.Snapshot.HostByKey(in.HostKey)
	hostsOf := map[string][]string{}
	for _, h := range cp.Snapshot.Hosts {
		for _, t := range h.Tags {
			hostsOf[t] = append(hostsOf[t], h.Name)
		}
	}
	type place struct {
		export *NFSExportPlan
		mount  *NFSMountPlan
		tag    string
	}
	byPath := map[string][]place{}
	for _, name := range host.Tags {
		t, _ := nfsOf(p, cp, name)
		for _, e := range t.exports {
			if n := len(hostsOf[name]); n != 1 {
				p.NFS.Problems = append(p.NFS.Problems, fmt.Sprintf("the export %s is not served: %d hosts carry tag %s, and an export tag has exactly one", e.Name, n, name))
				continue
			}
			plan := NFSExportPlan{Name: e.Name, Path: e.Path, Network: slices.Clone(e.Network), Homes: e.Homes}
			if len(plan.Network) == 0 {
				plan.Clients = clientsOf(p, cp, hostsOf, name, e.Name, host.Name)
			}
			if e.Homes {
				plan.HomeOwners = homeOwners(p, cp, name, e.Name)
			}
			byPath[e.Path] = append(byPath[e.Path], place{export: &plan, tag: name})
		}
		for _, m := range t.mounts {
			mp, why := planMount(p, cp, host.Name, hostsOf, m)
			if why != "" {
				p.NFS.Problems = append(p.NFS.Problems, fmt.Sprintf("%s is not mounted at %s: %s", m.Export, m.Path, why))
				continue
			}
			byPath[m.Path] = append(byPath[m.Path], place{mount: &mp, tag: name})
		}
	}
	if len(byPath) == 0 {
		return
	}
	if p.AdminOnly {
		p.NFS.Problems = append(p.NFS.Problems, "this host is admin-only: it serves and mounts no NFS export")
		return
	}
	paths := slices.Sorted(maps.Keys(byPath))
	for _, path := range paths {
		list := byPath[path]
		first := list[0]
		same := func(x place) bool {
			return x.mount != nil && first.mount != nil && x.mount.Same(*first.mount)
		}
		if len(list) > 1 && !all(list[1:], same) {
			p.NFS.Problems = append(p.NFS.Problems, fmt.Sprintf("nothing is exported or mounted at %s: the tags %s and %s name it differently", path, first.tag, list[1].tag))
			continue
		}
		if i := slices.IndexFunc(paths, func(other string) bool { return other != path && names.PathsOverlap(path, other) }); i >= 0 {
			p.NFS.Problems = append(p.NFS.Problems, fmt.Sprintf("nothing is exported or mounted at %s: %s is inside it or it is inside %s, and the host keeps neither", path, paths[i], paths[i]))
			continue
		}
		if first.export != nil {
			p.NFS.Exports = append(p.NFS.Exports, *first.export)
		} else {
			p.NFS.Mounts = append(p.NFS.Mounts, *first.mount)
		}
	}
	if p.TakeAway {
		keepInPlace(p, in.InPlace.NFS)
	}
	sharedHomes(p)
}

// sharedHomes puts the homes of the normal accounts in the host's homes
// mount, when it has one. C3, "Shared homes": a host with two homes mounts
// keeps its homes on its own disk; an admin account's home is never moved.
func sharedHomes(p *Plan) {
	var homes []NFSMountPlan
	for _, m := range p.NFS.Mounts {
		if m.Homes {
			homes = append(homes, m)
		}
	}
	switch len(homes) {
	case 0:
		return
	case 1:
	default:
		p.NFS.Problems = append(p.NFS.Problems, fmt.Sprintf("this host mounts two homes exports, %s and %s, so the homes stay on its own disk", homes[0].Export, homes[1].Export))
		return
	}
	p.NFS.HomesAt = homes[0].Path
	for i, a := range p.Table.Accounts {
		if a.Home == HomeDir+a.Name {
			p.Table.Accounts[i].Home = p.NFS.HomesAt + "/" + a.Name
			if v, ok := p.Views[a.Name]; ok && !p.Grants[a.Name].Admin {
				v.ContainerStorage = accountview.ContainerDir + "/" + a.Name
				v.HomesMount = &accountview.HomesMount{Path: homes[0].Path, Server: homes[0].Server}
				p.Views[a.Name] = v
			}
		}
	}
}

// homeOwners is the normal accounts that may log in on a host of a tag of
// the host's kind that mounts the export of tag from, sorted by name.
// Service accounts are among them: a host treats one as a person (C1).
func homeOwners(p *Plan, cp *Checkpoint, from, export string) []HomeAccount {
	login := map[string]bool{}
	for _, t := range cp.Snapshot.Tags {
		nt, ok := nfsOf(p, cp, t.Name)
		if !ok || !slices.ContainsFunc(nt.mounts, func(m verify.NFSMount) bool { return m.From == from && m.Export == export }) {
			continue
		}
		if o, ok := outerTag(cp.Payload, t.Name); ok {
			for _, u := range o.Login {
				login[u] = true
			}
		}
	}
	var out []HomeAccount
	for _, a := range cp.Payload.Accounts {
		if a.Status == outer.Active && login[a.Username] {
			out = append(out, HomeAccount{Name: a.Username, UID: uint32(a.UID)})
		}
	}
	slices.SortFunc(out, func(a, b HomeAccount) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// clientsOf is the hosts, other than self, that carry a tag of the host's
// kind whose nfs_mounts name the export of tag from, sorted.
func clientsOf(p *Plan, cp *Checkpoint, hostsOf map[string][]string, from, export, self string) []string {
	var out []string
	for _, t := range cp.Snapshot.Tags {
		nt, ok := nfsOf(p, cp, t.Name)
		if !ok || !slices.ContainsFunc(nt.mounts, func(m verify.NFSMount) bool { return m.From == from && m.Export == export }) {
			continue
		}
		for _, h := range hostsOf[t.Name] {
			if h != self && !slices.Contains(out, h) {
				out = append(out, h)
			}
		}
	}
	slices.Sort(out)
	return out
}

// planMount works out where the host mounts m from, or why it does not.
func planMount(p *Plan, cp *Checkpoint, self string, hostsOf map[string][]string, m verify.NFSMount) (NFSMountPlan, string) {
	from, ok := nfsOf(p, cp, m.From)
	if !ok {
		return NFSMountPlan{}, fmt.Sprintf("tag %s is not a %s tag, and an NFS share never crosses kinds", m.From, p.Kind)
	}
	i := slices.IndexFunc(from.exports, func(e verify.NFSExport) bool { return e.Name == m.Export })
	if i < 0 {
		return NFSMountPlan{}, fmt.Sprintf("tag %s has no export %s", m.From, m.Export)
	}
	e := from.exports[i]
	servers := hostsOf[m.From]
	switch {
	case len(servers) != 1:
		return NFSMountPlan{}, fmt.Sprintf("%d hosts carry tag %s, and an export tag has exactly one", len(servers), m.From)
	case servers[0] == self:
		return NFSMountPlan{}, "this host serves it"
	}
	mp := NFSMountPlan{Export: m.Export, Server: servers[0], Remote: e.Path, Path: m.Path, Network: slices.Clone(e.Network), Tailnet: e.Address == "", Homes: e.Homes}
	if e.Address != "" {
		mp.Server = e.Address
	}
	return mp, ""
}

// keepInPlace narrows the plan to what the record has in place as it is.
// C3, take-away mode: "A reconcile adds nothing that the host does not
// already have in place." An export or mount whose addresses come from
// the tailnet keeps the ones in place.
func keepInPlace(p *Plan, rec *state.NFSRecord) {
	var exports []NFSExportPlan
	var mounts []NFSMountPlan
	if rec != nil {
		for _, e := range p.NFS.Exports {
			i := slices.IndexFunc(rec.Exports, func(r state.NFSExportRecord) bool {
				return r.Name == e.Name && r.Path == e.Path && (len(e.Network) == 0 || slices.Equal(r.Network, e.Network))
			})
			if rec.ExportsStatus == state.Done && i >= 0 {
				e.Network, e.Resolved = slices.Clone(rec.Exports[i].Network), true
				exports = append(exports, e)
			}
		}
		for _, m := range p.NFS.Mounts {
			r, ok := rec.Mounts[m.Path]
			if !ok || r.Status != state.Done {
				continue
			}
			if m.Tailnet {
				if server := ServerOf(r.What, m.Remote); server != "" {
					m.Server, m.Resolved = server, true
				}
			}
			if r.What == m.What() {
				mounts = append(mounts, m)
			}
		}
	}
	if len(exports) < len(p.NFS.Exports) || len(mounts) < len(p.NFS.Mounts) {
		p.NFS.Problems = append(p.NFS.Problems, "the host is in take-away mode: no NFS export or mount is added or changed until a fresh bundle arrives")
	}
	p.NFS.Exports, p.NFS.Mounts = exports, mounts
}

func all[T any](list []T, f func(T) bool) bool {
	for _, x := range list {
		if !f(x) {
			return false
		}
	}
	return true
}
