package load

import (
	"strings"

	"bunkhouse.io/internal/policy/source"
)

// MaxFileSize is the most a policy file may hold for this loader to read it,
// 16 MiB. C1 gives no size for the YAML and line files. This is four times
// the largest signed snapshot C1 allows, and far above what the largest
// organisation's people/people.yaml needs, so that a state cannot make the
// tool read without end.
const MaxFileSize = 16 << 20

// maxSegments is the most path segments a file under dotfiles/,
// people/dotfiles/<username>/ or people/admin-dotfiles/<username>/ may have.
// C1, "dotfiles/": "A path has 1 to 8 segments".
const maxSegments = 8

// role says which file of C1 a path is.
type role int

const (
	// The files the loader reads.
	roleAdmins role = iota + 1
	roleRetiredIDs
	roleGroups
	rolePeople
	roleServiceAccounts
	roleExtras
	roleKeys
	roleRecipients
	roleTag
	roleEnrolled
	roleUsernamesGo
	roleSyncYAML
	roleIDPGroups
	roleAdminKeys
	roleAdminDotfile
	roleOwnDotfile
	roleSecretAccess
	roleSecretFile
	roleTicket
	roleRevoked
	roleRequest
	roleDotfile
	// Files that must exist and whose content is checked elsewhere: the
	// signed chain and snapshot, C2.
	roleChain
	roleSnapshot
	// shares.yaml, which C1 reserves: "must be absent in v1.0".
	roleShares
)

// rootFiles are the files C1 names at the root of the policy directory.
var rootFiles = map[string]role{
	"admins.yaml":         roleAdmins,
	"admins.chain.json":   roleChain,
	"privileged.sig.json": roleSnapshot,
	"retired-ids":         roleRetiredIDs,
	"usernames.go":        roleUsernamesGo,
	"sync.yaml":           roleSyncYAML,
	"groups.yaml":         roleGroups,
	"shares.yaml":         roleShares,
}

// requiredFiles must exist. C1, "The tree": "admins.yaml, admins.chain.json
// and privileged.sig.json must exist."
var requiredFiles = []string{"admins.yaml", "admins.chain.json", "privileged.sig.json"}

// namedDirs are the six directories in which every file must be one C1
// names.
var namedDirs = []string{"approvals", "dotfiles", "machines", "people", "requests", "secrets"}

// file is a regular file the walk found and the role C1 gives it.
type file struct {
	path string
	role role
	// name is the name in the path that the role is about: the username of
	// a key file, the tag of a tag file.
	name string

	// exec says that a regular file is executable. C1 gives a dotfile mode
	// 0755 when it is.
	exec bool

	// dir marks the directory of one account under people/dotfiles/ or
	// people/admin-dotfiles/ that holds nothing: the directory exists, and
	// there is no file to read.
	dir bool
}

// walker walks a state by C1's "The tree".
type walker struct {
	src   source.Source
	r     *Report
	files []file
}

// walk returns the files C1 names that the state holds, and adds a finding
// for each way the state breaks "The tree":
//
//   - "Required files." admins.yaml, admins.chain.json and
//     privileged.sig.json must exist.
//   - "Regular files only." A named file, or anything under the six
//     directories, that is a symlink or a special file is an error, and so
//     is a named directory that is not a directory. With no symlink
//     followed, no path can resolve outside the root.
//   - "In those six directories a file that this document does not name is
//     an error." Other files at the root are ignored.
//
// shares.yaml is refused: C1 reserves it, and it "must be absent in v1.0".
func walk(src source.Source, r *Report) []file {
	w := &walker{src: src, r: r}
	entries, ok := w.list(".")
	if !ok {
		return nil
	}
	found := map[string]bool{}
	for _, e := range entries {
		if !w.plainName(".", e) {
			continue
		}
		if ro, named := rootFiles[e.Name]; named {
			if w.isFile(e.Name, e) {
				found[e.Name] = true
				if ro == roleShares {
					r.Block(1, Pos{File: e.Name}, "shares.yaml is reserved for a later version and must be absent in v1.0")
					continue
				}
				w.add(e.Name, ro, "")
			}
			continue
		}
		for _, dir := range namedDirs {
			if e.Name == dir && w.isDir(dir, e) {
				w.dir(dir)
			}
		}
	}
	for _, name := range requiredFiles {
		if !found[name] {
			r.Block(1, Pos{File: name}, "%s is missing: admins.yaml, admins.chain.json and privileged.sig.json must exist", name)
		}
	}
	portable(w.files, r)
	return w.files
}

// windowsDevices are the names Windows keeps for devices, with or without
// an extension, in any case.
var windowsDevices = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true, "com0": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true,
	"com6": true, "com7": true, "com8": true, "com9": true, "lpt0": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true,
	"lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

// WindowsDevice reports whether name, before any extension and in any
// case, is a name Windows keeps for a device. A username that is one has a
// key file, people/keys/<username>.pub, that the tree refuses ("Paths that
// Windows can hold"), so no new username is one.
func WindowsDevice(name string) bool {
	stem, _, _ := strings.Cut(strings.ToLower(name), ".")
	return windowsDevices[stem]
}

// portable refuses a path that a checkout on Windows cannot hold as it is.
// C1, "The tree": no segment of a path is a name Windows keeps for a device
// or ends in a dot or a space, and no two paths differ only in case.
func portable(files []file, r *Report) {
	seen := map[string]string{} // by the path in lower case, the path
	for _, fl := range files {
		segments := strings.Split(fl.path, "/")
		for i, seg := range segments {
			at := strings.Join(segments[:i+1], "/")
			switch {
			case WindowsDevice(seg):
				r.Block(1, Pos{File: fl.path}, "%s cannot be checked out on Windows, which keeps the name %s for a device. Rename it", Quote(at), Quote(seg))
			case strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " "):
				r.Block(1, Pos{File: fl.path}, "%s cannot be checked out on Windows, which drops a dot or a space at the end of a name. Rename it", Quote(at))
			}
			lower := strings.ToLower(at)
			if other, ok := seen[lower]; ok && other != at {
				r.Block(1, Pos{File: fl.path}, "%s and %s differ only in case, and a checkout on Windows holds one of them. Rename one", Quote(other), Quote(at))
				break
			}
			seen[lower] = at
		}
	}
}

// dir walks one of the six directories.
func (w *walker) dir(dir string) {
	entries, ok := w.list(dir)
	if !ok {
		return
	}
	for _, e := range entries {
		if !w.plainName(dir, e) {
			continue
		}
		path := dir + "/" + e.Name
		switch dir {
		case "people":
			w.people(path, e)
		case "machines":
			if base, ok := strings.CutSuffix(e.Name, ".yaml"); ok && base != "" && w.isFile(path, e) {
				if base == "enrolled" {
					w.add(path, roleEnrolled, "")
				} else {
					w.add(path, roleTag, base)
				}
			} else if !ok || base == "" {
				w.unnamed(path, dir)
			}
		case "secrets":
			if e.Name == "access.yaml" {
				w.addFile(path, e, roleSecretAccess, "")
			} else if base, ok := strings.CutSuffix(e.Name, ".sops.yaml"); ok && base != "" {
				w.addFile(path, e, roleSecretFile, base)
			} else {
				w.unnamed(path, dir)
			}
		case "approvals":
			if e.Name == "revoked" {
				w.addFile(path, e, roleRevoked, "")
			} else if base, ok := strings.CutSuffix(e.Name, ".json"); ok && base != "" {
				w.addFile(path, e, roleTicket, base)
			} else {
				w.unnamed(path, dir)
			}
		case "requests":
			if base, ok := strings.CutSuffix(e.Name, ".yaml"); ok && ValidRequestID(base) {
				w.addFile(path, e, roleRequest, base)
			} else {
				w.unnamed(path, dir)
			}
		case "dotfiles":
			w.subtree(path, e, roleDotfile, "", 1)
		}
	}
}

// people walks people/.
func (w *walker) people(path string, e source.Entry) {
	switch e.Name {
	case "people.yaml":
		w.addFile(path, e, rolePeople, "")
	case "idp-groups.yaml":
		w.addFile(path, e, roleIDPGroups, "")
	case "extras.yaml":
		w.addFile(path, e, roleExtras, "")
	case "service-accounts.yaml":
		w.addFile(path, e, roleServiceAccounts, "")
	case "keys", "admin-keys":
		if !w.isDir(path, e) {
			return
		}
		entries, ok := w.list(path)
		if !ok {
			return
		}
		for _, k := range entries {
			if !w.plainName(path, k) {
				continue
			}
			kpath := path + "/" + k.Name
			if user, ok := strings.CutSuffix(k.Name, ".pub"); ok && user != "" {
				if e.Name == "keys" {
					w.addFile(kpath, k, roleKeys, user)
				} else {
					w.addFile(kpath, k, roleAdminKeys, user)
				}
			} else if user, ok := strings.CutSuffix(k.Name, ".age"); ok && user != "" && e.Name == "keys" {
				w.addFile(kpath, k, roleRecipients, user)
			} else {
				w.unnamed(kpath, "people")
			}
		}
	case "admin-dotfiles", "dotfiles":
		ro := roleAdminDotfile
		if e.Name == "dotfiles" {
			ro = roleOwnDotfile
		}
		if !w.isDir(path, e) {
			return
		}
		entries, ok := w.list(path)
		if !ok {
			return
		}
		for _, u := range entries {
			if !w.plainName(path, u) {
				continue
			}
			upath := path + "/" + u.Name
			if u.Kind != source.Dir {
				w.unnamed(upath, "people")
				continue
			}
			w.subtree(upath, u, ro, u.Name, 0)
		}
	default:
		w.unnamed(path, "people")
	}
}

// subtree walks a tree of arbitrary files: dotfiles/, or one account's
// people/dotfiles/<username>/ or people/admin-dotfiles/<username>/. depth is the number of segments path
// has below the tree's root. Only regular files and directories may be in
// it, and no path may have more than maxSegments segments; the walk does not
// go deeper than that.
func (w *walker) subtree(path string, e source.Entry, ro role, name string, depth int) {
	switch {
	case e.Kind == source.File && e.ModeUnknown:
		// C1: "A file travels with mode 0755 if it is executable in the
		// policy directory and 0644 otherwise", which here cannot be told.
		w.r.Block(12, Pos{File: path}, "%s: whether it is executable cannot be told here, since Windows has no executable bit and Git does not track it. Add it with git add, and run git update-index --chmod=+x %s if it is executable; a directory outside Git is checked on Linux or macOS", Quote(path), path)
		return
	case e.Kind == source.File:
		w.files = append(w.files, file{path: path, role: ro, name: name, exec: e.Executable})
		return
	case e.Kind == source.Symlink:
		w.r.Block(1, Pos{File: path}, "%s is a symlink: Bunkhouse carries regular files only. Put the file it points to here, under its own name", Quote(path))
		return
	case e.Kind != source.Dir:
		w.r.Block(1, Pos{File: path}, "%s is %s: only regular files and directories are allowed here. Remove it", Quote(path), e.Kind)
		return
	case depth >= maxSegments:
		w.r.Block(12, Pos{File: path}, "%s is a directory %d segments deep: a path here has 1 to %d segments. Move its files higher up", Quote(path), depth, maxSegments)
		return
	}
	entries, ok := w.list(path)
	if !ok {
		return
	}
	if len(entries) == 0 && ro != roleDotfile && depth == 0 {
		// An empty directory for an account: nothing to send, and its
		// existence is still recorded (check 12 says for whom it may
		// exist).
		w.files = append(w.files, file{path: path, role: ro, name: name, dir: true})
	}
	for _, c := range entries {
		if w.plainName(path, c) {
			w.subtree(path+"/"+c.Name, c, ro, name, depth+1)
		}
	}
}

// list lists a directory and reports a failure to.
func (w *walker) list(dir string) ([]source.Entry, bool) {
	entries, err := w.src.ReadDir(dir)
	if err != nil {
		at := dir
		if at == "." {
			at = ""
		}
		w.r.Block(1, Pos{File: at}, "the directory could not be listed: %s", Quote(err.Error()))
		return nil, false
	}
	return entries, true
}

// plainName refuses an entry whose name is not one segment of a path. A
// backend may hold such a name, as a Git tree can, but no file of C1 has one.
func (w *walker) plainName(dir string, e source.Entry) bool {
	if e.Name == "" || e.Name == "." || e.Name == ".." || strings.ContainsAny(e.Name, "/\x00") {
		at := dir
		if at == "." {
			at = ""
		}
		w.r.Block(1, Pos{File: at}, "an entry named %s, which is not a plain file name", Quote(e.Name))
		return false
	}
	return true
}

// isFile checks that a path C1 names as a file is a regular file.
func (w *walker) isFile(path string, e source.Entry) bool {
	if e.Kind != source.File {
		w.r.Block(1, Pos{File: path}, "%s is %s: C1 names it as a regular file, and a policy file is a regular file", Quote(path), e.Kind)
		return false
	}
	return true
}

// isDir checks that a path C1 names as a directory is one.
func (w *walker) isDir(path string, e source.Entry) bool {
	if e.Kind != source.Dir {
		w.r.Block(1, Pos{File: path}, "%s is %s: C1 names it as a directory", Quote(path), e.Kind)
		return false
	}
	return true
}

// addFile records a named file after checking that it is a regular file.
func (w *walker) addFile(path string, e source.Entry, ro role, name string) {
	if w.isFile(path, e) {
		w.add(path, ro, name)
	}
}

func (w *walker) add(path string, ro role, name string) {
	w.files = append(w.files, file{path: path, role: ro, name: name})
}

// unnamed reports a file in one of the six directories that C1 does not
// name.
func (w *walker) unnamed(path, dir string) {
	w.r.Block(1, Pos{File: path}, "%s is not a file that C1 names, and %s/ may hold only the files C1 names", Quote(path), dir)
}
