package signing

import (
	"fmt"
	"strconv"

	"bunkhouse.io/internal/names"
)

// NFSExport is one entry of a tag's nfs_exports: a directory on the tag's
// one machine that Bunkhouse exports over NFSv4 to the networks Network, or,
// with none, to the tailnet addresses of the machines that mount it.
// Address, when set, is where clients reach the server; otherwise they use
// its tailnet address or the name it was enrolled under. C3, "NFS exports
// and mounts".
type NFSExport struct {
	Name    string
	Path    string
	Network []string // sorted, up to names.MaxNFSNetworks; none: the tailnet addresses of its machines
	Homes   bool     // the homes of the normal accounts of the machines that mount it
	Address string
}

// NFSMount is one entry of a tag's nfs_mounts: the export Export of the tag
// From, mounted at Path on each of the tag's machines.
type NFSMount struct {
	From   string
	Export string
	Path   string
}

// The members of the NFS entries, in a snapshot and in an outer payload.
var (
	nfsExportMembers  = []string{"name", "path"}
	nfsExportOptional = []string{"address", "homes", "network"}
	nfsMountMembers   = []string{"from", "export", "path"}
)

// NFSExportsValue is the value of nfs_exports for a list sorted by name.
func NFSExportsValue(list []NFSExport) Array {
	out := make(Array, 0, len(list))
	for _, e := range list {
		obj := Object{}
		if e.Address != "" {
			obj = append(obj, Member{Name: "address", Value: String(e.Address)})
		}
		if e.Homes {
			obj = append(obj, Member{Name: "homes", Value: Bool(true)})
		}
		obj = append(obj, Member{Name: "name", Value: String(e.Name)})
		if len(e.Network) > 0 {
			obj = append(obj, Member{Name: "network", Value: stringsValue(e.Network)})
		}
		obj = append(obj, Member{Name: "path", Value: String(e.Path)})
		out = append(out, obj)
	}
	return out
}

// NFSMountsValue is the value of nfs_mounts for a list sorted by path.
func NFSMountsValue(list []NFSMount) Array {
	out := make(Array, 0, len(list))
	for _, m := range list {
		out = append(out, Object{
			{Name: "export", Value: String(m.Export)},
			{Name: "from", Value: String(m.From)},
			{Name: "path", Value: String(m.Path)},
		})
	}
	return out
}

// ParseNFSExports reads the value of nfs_exports at at. C2: "1 to 8
// entries, sorted by name, left out when the tag has none. Each entry has
// name (an NFS export name) and path (an NFS path), and may have network
// (1 to 16 networks, sorted, no two the same), address and homes (true,
// left out when false). No two entries
// share a path or have one inside the other."
func ParseNFSExports(v Value, at string) ([]NFSExport, error) {
	list, ok := v.(Array)
	if !ok {
		return nil, fmt.Errorf("%w: %s: want an array, and this is %s", ErrValueKind, at, kindOf(v))
	}
	if len(list) < 1 || len(list) > names.MaxNFSExports {
		return nil, fmt.Errorf("%s holds %d, and it holds 1 to %d, left out when the tag has none", at, len(list), names.MaxNFSExports)
	}
	var out []NFSExport
	for i, item := range list {
		eat := at + "[" + strconv.Itoa(i) + "]"
		obj, ok := item.(Object)
		if !ok {
			return nil, fmt.Errorf("%w: %s: want an object, and this is %s", ErrValueKind, eat, kindOf(item))
		}
		if err := obj.CheckMembers(nfsExportMembers, nfsExportOptional); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrMembers, eat, err)
		}
		var e NFSExport
		var err error
		if e.Name, err = checkedString(obj, eat, "name", names.NFSExport); err != nil {
			return nil, err
		}
		if i > 0 && e.Name <= out[i-1].Name {
			return nil, fmt.Errorf("%s.name is %s, after %s: nfs_exports is sorted by name", eat, quote(e.Name), quote(out[i-1].Name))
		}
		if e.Path, err = checkedString(obj, eat, "path", names.NFSPath); err != nil {
			return nil, err
		}
		for _, other := range out {
			if names.PathsOverlap(e.Path, other.Path) {
				return nil, fmt.Errorf("%s.path is %s, and the export %s is at %s: no two exports of a tag share a path or have one inside the other", eat, quote(e.Path), quote(other.Name), quote(other.Path))
			}
		}
		if _, ok := obj.Get("network"); ok {
			nets, err := tableArray(obj, "network")
			if err != nil {
				return nil, fmt.Errorf("%s: %w", eat, err)
			}
			if len(nets) < 1 || len(nets) > names.MaxNFSNetworks {
				return nil, fmt.Errorf("%s.network holds %d, and it holds 1 to %d, left out when the export is open to its machines' tailnet addresses", eat, len(nets), names.MaxNFSNetworks)
			}
			if e.Network, err = sortedStrings(nets, eat+".network", names.NFSNetwork); err != nil {
				return nil, err
			}
		}
		if v, ok := obj.Get("homes"); ok {
			if b, isBool := v.(Bool); !isBool || !bool(b) {
				return nil, fmt.Errorf("%w: %s.homes is present and not true: it is left out for an export that holds no homes", ErrValueKind, eat)
			}
			e.Homes = true
		}
		if _, ok := obj.Get("address"); ok {
			if e.Address, err = checkedString(obj, eat, "address", names.NFSAddress); err != nil {
				return nil, err
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// ParseNFSMounts reads the value of nfs_mounts at at. C2: "1 to 16
// entries, sorted by path, left out when the tag has none. Each entry has
// from (a tag name), export (an NFS export name) and path (an NFS path). No
// two entries share a path or have one inside the other, and no two mount
// the same export." That from names a tag of the same kind with that export
// is checked against the other tags by the caller.
func ParseNFSMounts(v Value, at string) ([]NFSMount, error) {
	list, ok := v.(Array)
	if !ok {
		return nil, fmt.Errorf("%w: %s: want an array, and this is %s", ErrValueKind, at, kindOf(v))
	}
	if len(list) < 1 || len(list) > names.MaxNFSMounts {
		return nil, fmt.Errorf("%s holds %d, and it holds 1 to %d, left out when the tag has none", at, len(list), names.MaxNFSMounts)
	}
	var out []NFSMount
	for i, item := range list {
		mat := at + "[" + strconv.Itoa(i) + "]"
		obj, ok := item.(Object)
		if !ok {
			return nil, fmt.Errorf("%w: %s: want an object, and this is %s", ErrValueKind, mat, kindOf(item))
		}
		if err := obj.CheckMembers(nfsMountMembers, nil); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrMembers, mat, err)
		}
		var m NFSMount
		var err error
		if m.From, err = checkedString(obj, mat, "from", names.TagHostSecret); err != nil {
			return nil, err
		}
		if m.Export, err = checkedString(obj, mat, "export", names.NFSExport); err != nil {
			return nil, err
		}
		if m.Path, err = checkedString(obj, mat, "path", names.NFSPath); err != nil {
			return nil, err
		}
		if i > 0 && m.Path <= out[i-1].Path {
			return nil, fmt.Errorf("%s.path is %s, after %s: nfs_mounts is sorted by path", mat, quote(m.Path), quote(out[i-1].Path))
		}
		for _, other := range out {
			if names.PathsOverlap(m.Path, other.Path) {
				return nil, fmt.Errorf("%s.path is %s, inside %s", mat, quote(m.Path), quote(other.Path))
			}
			if other.From == m.From && other.Export == m.Export {
				return nil, fmt.Errorf("%s mounts %s of tag %s, which %s mounts already", mat, quote(m.Export), quote(m.From), quote(other.Path))
			}
		}
		out = append(out, m)
	}
	return out, nil
}

// CheckNFSMounts checks that each mount of the tags names an export of a
// tag of its own kind: C2, "from names a tag in tags of the same kind that
// has an export of that name". exports holds each tag's exports by tag
// name, and kinds each tag's kind.
func CheckNFSMounts(mounts map[string][]NFSMount, exports map[string][]NFSExport, kinds map[string]TagKind) error {
	for tag, list := range mounts {
		for _, m := range list {
			kind, ok := kinds[m.From]
			switch {
			case !ok:
				return fmt.Errorf("tag %s mounts %s of tag %s, which is not in tags", quote(tag), quote(m.Export), quote(m.From))
			case kind != kinds[tag]:
				return fmt.Errorf("tag %s, %s, mounts %s of tag %s, which is %s: an NFS share never crosses kinds", quote(tag), kinds[tag], quote(m.Export), quote(m.From), kind)
			}
			found := false
			for _, e := range exports[m.From] {
				found = found || e.Name == m.Export
			}
			if !found {
				return fmt.Errorf("tag %s mounts %s of tag %s, which has no such export", quote(tag), quote(m.Export), quote(m.From))
			}
		}
	}
	return nil
}

// checkedString reads the string member name of obj and checks it.
func checkedString(obj Object, at, name string, check func(string) error) (string, error) {
	s, err := tableString(obj, name)
	if err != nil {
		return "", fmt.Errorf("%s: %w", at, err)
	}
	if err := check(s); err != nil {
		return "", fmt.Errorf("%s.%s is %s: %v", at, name, quote(s), err)
	}
	return s, nil
}
