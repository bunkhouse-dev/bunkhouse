package apply

import (
	"path"
	"strings"

	"bunkhouse.io/internal/agent/state"
)

// grantServerHomes makes the homes of each homes export the host serves.
// C3, "Shared homes": the server makes a home at <export path>/<name> for
// each normal account that may log in on a host that mounts the export, as
// a home is made on a host's own disk, and only in a directory that root
// alone may write in. It never removes, moves or changes one that is
// there.
func (r *run) grantServerHomes() {
	for _, e := range r.nfs.exports {
		owners, ok := r.nfs.homes[e.Path]
		if !ok || len(owners) == 0 {
			continue
		}
		switch only, err := r.Sys.RootOnlyDir(e.Path); {
		case err != nil:
			// grantExports reported a missing directory.
			continue
		case !only:
			r.problem("the homes of %s are not made: %s may be written by others than root, who could put a link where a home is made. Make it owned by root, mode 0755", e.Name, e.Path)
			continue
		}
		for _, a := range owners {
			home := path.Join(e.Path, a.Name)
			made, err := r.Sys.CreateHome(home, a.UID, a.UID)
			if err != nil {
				r.fail("make the home "+home, err)
				continue
			}
			if made {
				r.Log.Info("nfs home made", "home", home, "uid", a.UID)
			}
		}
	}
}

// grantClientHomes is the client's part of shared homes, once the homes
// mount is in place: it turns use_nfs_home_dirs on where SELinux has it,
// and makes each account's directory for Podman on the host's own disk.
func (r *run) grantClientHomes() {
	at := r.plan.NFS.HomesAt
	if at == "" {
		return
	}
	rec := r.Store.State().InPlace.NFS
	if rec == nil || rec.Mounts[at].Status != state.Done {
		return
	}
	switch on, known, err := r.Sys.SEBool(HomesSEBool); {
	case err != nil:
		r.fail("getsebool "+HomesSEBool, err)
	case known && !on:
		r.setHomesSEBool(true)
	}
	if r.disk == nil {
		return
	}
	for _, a := range r.disk.Accounts {
		g := r.plan.Grants[a.Name]
		if a.Locked || !g.Login || g.Admin || g.UID != a.UID || !strings.HasPrefix(a.Home, at+"/") {
			continue
		}
		if err := r.Sys.MakeContainerDir(a.Name, a.UID, a.GID); err != nil {
			r.fail("make the Podman directory of "+a.Name, err)
		}
	}
}

// setHomesSEBool turns use_nfs_home_dirs on or off, and records that the
// agent turned it on, so that it turns off only what it turned on.
func (r *run) setHomesSEBool(on bool) {
	if on {
		if err := r.nfsUpdate(func(n *state.NFSRecord) { n.HomesSEBool = true }); err != nil {
			r.fail("record "+HomesSEBool, err)
			return
		}
	}
	if err := r.Sys.SetSEBool(HomesSEBool, on); err != nil {
		r.fail("setsebool -P "+HomesSEBool, err)
		return
	}
	if !on {
		if err := r.nfsUpdate(func(n *state.NFSRecord) { n.HomesSEBool = false }); err != nil {
			r.fail("record "+HomesSEBool, err)
			return
		}
	}
	r.Log.Info("selinux boolean", "name", HomesSEBool, "on", on)
}
