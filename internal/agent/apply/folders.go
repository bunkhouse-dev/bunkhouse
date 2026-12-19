package apply

import (
	"errors"

	"bunkhouse.io/internal/agent/system"
)

// grantFolders keeps each shared folder of the plan: C3, "Shared folders".
// A folder that the host's state leaves alone, a mount point that is not
// mounted, a missing parent, a link or something that is not a directory,
// is reported each time and is no failure: nothing was made, and the
// reconcile goes on. A folder taken out of the policy is left as it is, with
// its files, so there is nothing to withdraw.
func (r *run) grantFolders() {
	for _, f := range r.plan.Folders {
		res, err := r.Sys.EnsureSharedFolder(system.SharedFolder{Path: f.Path, GID: f.GID, ReadGID: f.ReadGID, NeedsMount: f.NeedsMount})
		switch {
		case errors.Is(err, system.ErrNotMounted), errors.Is(err, system.ErrNoParent),
			errors.Is(err, system.ErrFolderLink), errors.Is(err, system.ErrNotFolder):
			r.Log.Warn("shared folder is left alone", "path", f.Path, "reason", err.Error())
		case err != nil:
			r.fail("shared folder "+f.Path, err)
		case res == system.FolderCreated:
			r.Log.Info("shared folder made", "path", f.Path, "group", f.Group)
		case res == system.FolderFixed:
			r.Log.Info("shared folder's owner, mode or ACL set again", "path", f.Path, "group", f.Group)
		}
	}
}
