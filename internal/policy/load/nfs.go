package load

import (
	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/yamlprofile"
)

// NFSExport is one entry of a tag's nfs_exports. Address is empty when the
// entry has none.
type NFSExport struct {
	Pos
	Name    Value[string]
	Path    Value[string]
	Network []Value[string]
	Address Value[string]
	Homes   bool
}

// NFSMount is one entry of a tag's nfs_mounts: the export Export of the
// tag From, mounted at Path.
type NFSMount struct {
	Pos
	From   Ref
	Export Value[string]
	Path   Value[string]
}

// nfsExports reads a tag's nfs_exports. C1: "at most 8 entries. Each has
// name and path, and may have network, address and homes." The forms are those of
// names.NFSExport, names.NFSPath, names.NFSNetwork and names.NFSAddress,
// and no two entries of the tag share a path or have one inside the other.
// The rules that look past the tag are check 6 (check.NFS).
func nfsExports(f *yamlFile, n *yamlprofile.Node) []NFSExport {
	items, ok := f.sequence(n, "nfs_exports")
	if !ok {
		return nil
	}
	if len(items) > names.MaxNFSExports {
		f.block(1, f.node(n), "nfs_exports has %d entries, over the limit of %d", len(items), names.MaxNFSExports)
	}
	var out []NFSExport
	for _, item := range items {
		e := NFSExport{Pos: f.node(item)}
		fields, ok := f.fields(item, e.Pos, "an entry of nfs_exports", []string{"name", "path"}, []string{"network", "address", "homes"})
		if !ok {
			continue
		}
		e.Name = f.checked(fields["name"].Value, "the NFS export name", names.NFSExport)
		e.Path = f.checked(fields["path"].Value, "the NFS export path", names.NFSPath)
		if n, ok := fields["network"]; ok {
			e.Network = f.strings(n.Value, "network")
			switch {
			case len(e.Network) == 0:
				f.block(1, f.entry(n), "network is empty: leave it out to open the export to the tailnet addresses of the machines that mount it, or list 1 to %d networks, such as [\"10.0.0.0/24\"]", names.MaxNFSNetworks)
			case len(e.Network) > names.MaxNFSNetworks:
				f.block(1, f.entry(n), "network has %d entries, over the limit of %d", len(e.Network), names.MaxNFSNetworks)
			}
		}
		seen := map[string]bool{}
		for _, v := range e.Network {
			if err := names.NFSNetwork(v.V); err != nil {
				f.block(1, v.Pos, "the network %s: %v", Quote(v.V), err)
			}
			if seen[v.V] {
				f.block(1, v.Pos, "the network %s is listed twice", Quote(v.V))
			}
			seen[v.V] = true
		}
		if h, ok := fields["homes"]; ok {
			e.Homes, _ = f.boolean(h.Value)
		}
		if a, ok := fields["address"]; ok {
			e.Address = f.checked(a.Value, "the NFS address", names.NFSAddress)
		}
		for _, other := range out {
			if a, b := other.Path.V, e.Path.V; a != "" && b != "" && names.PathsOverlap(a, b) {
				f.block(1, e.Path.Pos, "the export %s is at %s, and this tag's export %s is at %s: no two exports of a tag share a path or have one inside the other", Quote(e.Name.V), Quote(b), Quote(other.Name.V), Quote(a))
			}
		}
		out = append(out, e)
	}
	return out
}

// nfsMounts reads a tag's nfs_mounts. C1: "at most 16 entries. Each has
// from, a tag: reference, export, the name of an export of that tag, and
// path, where the export is mounted." No two entries of the tag share a
// path or have one inside the other, and no two mount the same export.
func nfsMounts(f *yamlFile, n *yamlprofile.Node) []NFSMount {
	items, ok := f.sequence(n, "nfs_mounts")
	if !ok {
		return nil
	}
	if len(items) > names.MaxNFSMounts {
		f.block(1, f.node(n), "nfs_mounts has %d entries, over the limit of %d", len(items), names.MaxNFSMounts)
	}
	var out []NFSMount
	for _, item := range items {
		m := NFSMount{Pos: f.node(item)}
		fields, ok := f.fields(item, m.Pos, "an entry of nfs_mounts", []string{"from", "export", "path"}, nil)
		if !ok {
			continue
		}
		if v, ok := f.str(fields["from"].Value); ok {
			m.From, _ = f.ref(v, "from", "tag")
		}
		m.Export = f.checked(fields["export"].Value, "the NFS export name", names.NFSExport)
		m.Path = f.checked(fields["path"].Value, "the NFS mount path", names.NFSPath)
		for _, other := range out {
			if a, b := other.Path.V, m.Path.V; a != "" && b != "" && names.PathsOverlap(a, b) {
				f.block(1, m.Path.Pos, "the mount at %s and the mount at %s overlap: no two mounts of a tag share a path or have one inside the other", Quote(b), Quote(a))
			}
			if other.From.Name != "" && other.From.Name == m.From.Name && other.Export.V == m.Export.V {
				f.block(1, m.Pos, "%s of %s is mounted twice on this tag, at %s and %s", Quote(m.Export.V), m.From.String(), Quote(other.Path.V), Quote(m.Path.V))
			}
		}
		out = append(out, m)
	}
	return out
}

// checked reads a string and reports it when check refuses it.
func (f *yamlFile) checked(n *yamlprofile.Node, what string, check func(string) error) Value[string] {
	v, ok := f.str(n)
	if !ok {
		return v
	}
	if err := check(v.V); err != nil {
		f.block(1, v.Pos, "%s %s: %v", what, Quote(v.V), err)
	}
	return v
}
