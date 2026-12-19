package apply

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
)

// The files and settings of C3, "NFS exports and mounts". They are fixed:
// the policy names what is shared, where and with whom, never how.
const (
	// NFSExportsFile holds every export the agent serves. The host's own
	// /etc/exports and the other files of /etc/exports.d are left alone.
	NFSExportsFile = "/etc/exports.d/bunkhouse.exports"

	// NFSConfFile is the agent's drop-in for nfs-utils.
	NFSConfFile = "/etc/nfs.conf.d/bunkhouse.conf"

	// NFSUnitDir is where the agent writes a mount's two units.
	NFSUnitDir = "/etc/systemd/system"

	// NFSMarker starts every file the agent writes for NFS, so that
	// unenrolling finds them without the agent's records.
	NFSMarker = "# Written by bunkhoused"

	// NFSServerUnit is the NFS server's unit on Debian, Ubuntu and the
	// RHEL family.
	NFSServerUnit = "nfs-server.service"

	// NFSExportOptions are the options of every network of every export.
	// root_squash maps root on a client to nobody; sec=sys trusts the
	// client's word for every other UID, which is why an export names its
	// networks and a mount never crosses kinds.
	NFSExportOptions = "rw,sync,root_squash,no_subtree_check,sec=sys"

	// NFSMountOptions are the options of every mount. The type is nfs4
	// with no minor version, so the client and server agree on the
	// highest they share: 4.2, else 4.1, else 4.0. hard keeps a write
	// from failing half done while the server restarts; retry=0 and the
	// unit's TimeoutSec keep a first mount from waiting on a server that
	// is down.
	NFSMountOptions = "_netdev,nosuid,nodev,hard,sec=sys,retry=0"

	// NFSMountTimeout is how long, in seconds, systemd waits for a mount
	// before it gives up, and NFSIdleTimeout how long a mount nobody uses
	// stays mounted.
	NFSMountTimeout = 30
	NFSIdleTimeout  = 600

	// NFSHomesMountOptions are the options of a homes mount, and
	// NFSHomesMountTimeout its unit's TimeoutSec: a login reads its home,
	// so a server that is down must not hold it up. soft gives up on a
	// request after retrans tries of timeo tenths of a second each, rising
	// by timeo: about 3, 6 and 9 seconds, then an error.
	NFSHomesMountOptions = "_netdev,nosuid,nodev,soft,timeo=30,retrans=2,sec=sys,retry=0"
	NFSHomesMountTimeout = 10

	// NFSHomesStartLimit and NFSHomesStartBurst cap the tries to mount the
	// homes: at most NFSHomesStartBurst in NFSHomesStartLimit seconds, the
	// agent's default tick. Nothing remembers that a mount failed, so
	// without it every access to a home while the server is down would wait
	// for a new try, until the agent finds the server down.
	NFSHomesStartLimit = 300
	NFSHomesStartBurst = 2

	// NFSDial is how long a reconcile waits for the port 2049 of an NFS
	// server, and HomesLoginDial how long the session hook waits for the
	// homes server's at a login, which it holds up meanwhile.
	NFSDial        = 3 * time.Second
	HomesLoginDial = time.Second

	// HomesSEBool is the SELinux boolean that lets a login use a home on
	// NFS.
	HomesSEBool = "use_nfs_home_dirs"
)

// NFSExportsContent is the exports file for exports: a line each, one
// entry per network.
func NFSExportsContent(exports []state.NFSExportRecord) []byte {
	var b bytes.Buffer
	b.WriteString(NFSMarker + " from the nfs_exports of this host's tags.\n# Change the policy, not this file: the agent writes it again.\n")
	for _, e := range exports {
		fmt.Fprintf(&b, "# %s\n%s", e.Name, e.Path)
		for _, n := range e.Network {
			fmt.Fprintf(&b, " %s(%s)", n, NFSExportOptions)
		}
		b.WriteString("\n")
	}
	return b.Bytes()
}

// NFSConfContent is the agent's drop-in for nfs-utils. manage-gids has
// the server look up a person's groups itself, so that every group
// counts, not the first 16 that AUTH_SYS carries. vers3=n leaves NFSv4
// alone on the server, unless the host exports something of its own.
func NFSConfContent(noV3 bool) []byte {
	var b bytes.Buffer
	b.WriteString(NFSMarker + " while this host serves an NFS export of its tags.\n\n")
	if noV3 {
		b.WriteString("[nfsd]\nvers3=n\n\n")
	}
	b.WriteString("[mountd]\nmanage-gids=y\n")
	return b.Bytes()
}

// NFSUnitName is the name, without its suffix, of the units that mount at
// p, as `systemd-escape --path` writes it. NFS paths hold only letters,
// digits, '.', '_', '-' and '/' (C1).
func NFSUnitName(p string) string {
	var b strings.Builder
	for i, c := range []byte(strings.Trim(p, "/")) {
		switch {
		case c == '/':
			b.WriteByte('-')
		case c == '.' && i == 0, !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == ':'):
			fmt.Fprintf(&b, `\x%02x`, c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// NFSMountUnit is the .mount unit of m. A homes mount does not start while
// accountview.HomesDownFile is there: logind makes each session require
// the mount of its home, so a mount that fails would fail the session
// too, and one that is skipped does not.
func NFSMountUnit(m core.NFSMountPlan) []byte {
	options, timeout, homes := NFSMountOptions, NFSMountTimeout, ""
	if m.Homes {
		options, timeout = NFSHomesMountOptions, NFSHomesMountTimeout
		homes = fmt.Sprintf("ConditionPathExists=!%s\nStartLimitIntervalSec=%d\nStartLimitBurst=%d\n",
			accountview.HomesDownFile, NFSHomesStartLimit, NFSHomesStartBurst)
	}
	return fmt.Appendf(nil, `%s for the NFS export %s of this host's tags.
# Change the policy, not this file: the agent writes it again.
[Unit]
Description=NFS export %s from %s
After=network-online.target
Wants=network-online.target
%s
[Mount]
What=%s
Where=%s
Type=nfs4
Options=%s
TimeoutSec=%d
`, NFSMarker, m.Export, m.Export, m.Server, homes, m.What(), m.Path, options, timeout)
}

// NFSAutomountUnit is the .automount unit of m: the export is mounted
// when something first opens the path, and unmounted when nothing has
// used it for NFSIdleTimeout.
func NFSAutomountUnit(m core.NFSMountPlan) []byte {
	return fmt.Appendf(nil, `%s for the NFS export %s of this host's tags.
# Change the policy, not this file: the agent writes it again.
[Unit]
Description=NFS export %s from %s, mounted when used

[Automount]
Where=%s
TimeoutIdleSec=%d

[Install]
WantedBy=remote-fs.target
`, NFSMarker, m.Export, m.Export, m.Server, m.Path, NFSIdleTimeout)
}

// nfsOf returns the NFS record of st, made when missing.
func nfsOf(st *state.State) *state.NFSRecord {
	if st.InPlace.NFS == nil {
		st.InPlace.NFS = &state.NFSRecord{}
	}
	if st.InPlace.NFS.Mounts == nil {
		st.InPlace.NFS.Mounts = map[string]state.NFSMountRecord{}
	}
	return st.InPlace.NFS
}

// nfsUpdate changes the NFS record, and drops it once it holds nothing.
func (r *run) nfsUpdate(f func(*state.NFSRecord)) error {
	return r.update(func(st *state.State) {
		f(nfsOf(st))
		if n := st.InPlace.NFS; n.Empty() && len(n.Problems) == 0 {
			st.InPlace.NFS = nil
		}
	})
}

// problem records something wrong with NFS on the host for bunkhouse
// status, and logs it. It is no failure of the reconcile.
func (r *run) problem(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	r.nfsProblems = append(r.nfsProblems, msg)
	r.Log.Warn("nfs", "problem", msg)
}

// withdrawNFS is NFS's part of step 4: it stops and removes every mount,
// export, server and firewall opening of the agent's that the plan no
// longer has, and never touches the files on a share.
func (r *run) withdrawNFS() {
	want := r.nfs
	if r.plan.NFS.HomesAt == "" {
		if _, err := r.Sys.ReadFile(accountview.HomesDownFile); err == nil {
			dir, name := path.Dir(accountview.HomesDownFile), path.Base(accountview.HomesDownFile)
			if err := r.Sys.RemoveFile(dir, name); err != nil {
				r.fail("remove "+accountview.HomesDownFile, err)
			}
		}
	}
	rec := r.Store.State().InPlace.NFS
	if rec != nil && rec.HomesSEBool && r.plan.NFS.HomesAt == "" {
		r.setHomesSEBool(false)
		rec = r.Store.State().InPlace.NFS
	}
	if rec.Empty() {
		if len(want.exports) == 0 {
			// The drop-in is the agent's by its name, and goes last,
			// after the record is empty: a crash before it leaves no
			// record to say so.
			r.removeConf()
		}
		return
	}
	for _, p := range slices.Sorted(maps.Keys(rec.Mounts)) {
		m := rec.Mounts[p]
		i := slices.IndexFunc(want.mounts, func(w core.NFSMountPlan) bool { return w.Path == p })
		if i >= 0 && want.mounts[i].What() == m.What && m.Status != state.Withdrawing {
			continue
		}
		r.withdrawMount(p, m)
	}
	kept := keptExports(rec.Exports, want.exports)
	if rec.ExportsStatus != "" && (!slices.EqualFunc(kept, rec.Exports, sameExport) || rec.ExportsStatus == state.Withdrawing || len(want.exports) == 0) {
		r.withdrawExports(kept)
	}
	if len(want.exports) > 0 {
		return
	}
	if rec.Server {
		r.stopServer()
	}
	if rec.FirewalldZone != "" {
		r.closeFirewall(rec.FirewalldZone)
	}
	r.removeConf()
}

// removeConf removes the agent's drop-in for nfs-utils, when it is there.
func (r *run) removeConf() {
	if err := r.Sys.RemoveSystemFile(NFSConfFile); err != nil {
		r.fail("remove "+NFSConfFile, err)
	}
}

// keptExports is what of had stays while want is not yet granted: each
// export that keeps its name and path, with only the networks it keeps.
func keptExports(had, want []state.NFSExportRecord) []state.NFSExportRecord {
	var kept []state.NFSExportRecord
	for _, h := range had {
		i := slices.IndexFunc(want, func(w state.NFSExportRecord) bool { return w.Name == h.Name && w.Path == h.Path })
		if i < 0 {
			continue
		}
		var nets []string
		for _, n := range h.Network {
			if slices.Contains(want[i].Network, n) {
				nets = append(nets, n)
			}
		}
		if len(nets) > 0 {
			kept = append(kept, state.NFSExportRecord{Name: h.Name, Path: h.Path, Network: nets})
		}
	}
	return kept
}

func sameExport(a, b state.NFSExportRecord) bool {
	return a.Name == b.Name && a.Path == b.Path && slices.Equal(a.Network, b.Network)
}

// withdrawExports narrows the exports file to kept, or removes it, and has
// the kernel drop what it no longer lists.
func (r *run) withdrawExports(kept []state.NFSExportRecord) {
	if err := r.nfsUpdate(func(n *state.NFSRecord) { n.ExportsStatus = state.Withdrawing }); err != nil {
		r.fail("record the NFS exports", err)
		return
	}
	var err error
	if len(kept) == 0 {
		err = r.Sys.RemoveSystemFile(NFSExportsFile)
	} else {
		err = r.Sys.WriteSystemFile(NFSExportsFile, NFSExportsContent(kept))
	}
	if err == nil {
		err = r.exportFS()
	}
	if err != nil {
		r.fail("withdraw NFS exports", err)
		return
	}
	if err := r.nfsUpdate(func(n *state.NFSRecord) {
		n.Exports, n.ExportsStatus = kept, ""
		if len(kept) > 0 {
			n.ExportsStatus = state.Done
		}
	}); err != nil {
		r.fail("record the NFS exports", err)
	}
	r.Log.Info("nfs exports withdrawn", "kept", len(kept))
}

// exportFS runs exportfs where the server is installed: without it there
// is nothing in the kernel to change.
func (r *run) exportFS() error {
	server, _ := r.Sys.NFSPackages()
	if ok, err := r.Sys.PackageInstalled(server); err != nil || !ok {
		return err
	}
	return r.Sys.ExportFS()
}

// stopServer stops and disables the NFS server that the agent installed
// or started. Where installing it failed there is none to stop.
func (r *run) stopServer() {
	server, _ := r.Sys.NFSPackages()
	installed, err := r.Sys.PackageInstalled(server)
	if err != nil {
		r.fail("ask whether "+server+" is installed", err)
		return
	}
	if installed {
		for _, verb := range []string{"stop", "disable"} {
			if status, err := r.Sys.Systemctl(verb, NFSServerUnit); err != nil || status != 0 {
				r.fail("systemctl "+verb+" "+NFSServerUnit, statusErr(status, err))
				return
			}
		}
		r.Log.Info("nfs server stopped and disabled")
	}
	if err := r.nfsUpdate(func(n *state.NFSRecord) { n.Server = false }); err != nil {
		r.fail("record the NFS server", err)
	}
}

// closeFirewall closes the nfs service the agent opened in zone.
func (r *run) closeFirewall(zone string) {
	if _, status, err := r.Sys.Firewalld("--state"); err != nil || status != 0 {
		r.problem("the agent opened the nfs service in firewalld's zone %s, and firewalld is not running to close it: it is closed once firewalld runs", zone)
		return
	}
	for _, args := range [][]string{{"--zone=" + zone, "--remove-service=nfs"}, {"--permanent", "--zone=" + zone, "--remove-service=nfs"}} {
		if _, status, err := r.Sys.Firewalld(args...); err != nil || status != 0 {
			r.fail("firewall-cmd "+strings.Join(args, " "), statusErr(status, err))
			return
		}
	}
	if err := r.nfsUpdate(func(n *state.NFSRecord) { n.FirewalldZone = "" }); err != nil {
		r.fail("record the firewall", err)
	}
	r.Log.Info("nfs service closed in firewalld", "zone", zone)
}

// withdrawMount unmounts and removes one mount's units. A mount in use
// stays, and is withdrawn at a later reconcile once nothing uses it.
func (r *run) withdrawMount(p string, m state.NFSMountRecord) {
	if err := r.nfsUpdate(func(n *state.NFSRecord) {
		m.Status = state.Withdrawing
		n.Mounts[p] = m
	}); err != nil {
		r.fail("record the NFS mount "+p, err)
		return
	}
	for _, step := range [][2]string{{"stop", m.Unit + ".automount"}, {"stop", m.Unit + ".mount"}, {"disable", m.Unit + ".automount"}} {
		status, err := r.Sys.Systemctl(step[0], step[1])
		if err != nil {
			r.fail("systemctl "+step[0]+" "+step[1], err)
			return
		}
		if status != 0 && step[0] == "stop" && strings.HasSuffix(step[1], ".mount") {
			r.problem("%s is still mounted, as something on this host uses it: it is unmounted once nothing does", p)
			return
		}
	}
	for _, suffix := range []string{".automount", ".mount"} {
		if err := r.Sys.RemoveSystemFile(path.Join(NFSUnitDir, m.Unit+suffix)); err != nil {
			r.fail("remove the units of "+p, err)
			return
		}
	}
	if err := r.Sys.DaemonReload(); err != nil {
		r.fail("systemctl daemon-reload", err)
		return
	}
	if err := r.nfsUpdate(func(n *state.NFSRecord) { delete(n.Mounts, p) }); err != nil {
		r.fail("record the NFS mount "+p, err)
	}
	r.Log.Info("nfs mount withdrawn", "path", p, "what", m.What)
}

// grantNFS is NFS's part of step 5.
func (r *run) grantNFS() {
	if exports := r.nfs.exports; len(exports) > 0 {
		r.grantExports(exports)
		r.grantServerHomes()
	}
	for _, m := range r.nfs.mounts {
		r.grantMount(m)
	}
	r.grantClientHomes()
}

// recordNFS keeps the problems of this reconcile for bunkhouse status.
func (r *run) recordNFS() {
	problems := append(slices.Clone(r.plan.NFS.Problems), r.nfsProblems...)
	st := r.Store.State()
	if st.InPlace.NFS == nil && len(problems) == 0 {
		return
	}
	if st.InPlace.NFS != nil && slices.Equal(st.InPlace.NFS.Problems, problems) {
		return
	}
	if err := r.nfsUpdate(func(n *state.NFSRecord) { n.Problems = problems }); err != nil {
		r.fail("record the NFS problems", err)
	}
}

// ensurePackage installs name when it is missing, after own, when set,
// has recorded what the package brings as the agent's. It reports whether
// the package is there.
func (r *run) ensurePackage(name, why string, own func(*state.NFSRecord)) bool {
	ok, err := r.Sys.PackageInstalled(name)
	if err != nil {
		r.fail("ask whether "+name+" is installed", err)
		return false
	}
	if ok {
		return true
	}
	if own != nil {
		if err := r.nfsUpdate(own); err != nil {
			r.fail("record the NFS server", err)
			return false
		}
	}
	if _, err := r.Sys.InstallNow(name); err != nil {
		r.problem("%s is not installed, which %s needs, and installing it failed: %v", name, why, err)
		return false
	}
	r.Log.Info("nfs package installed", "package", name)
	return true
}

// grantExports serves exports: the package, the drop-in, the exports
// file, the server and the firewall, in that order.
func (r *run) grantExports(exports []state.NFSExportRecord) {
	// A server the agent installs is its own, though Debian's package
	// enables and starts it itself, and it goes with the last export.
	server, _ := r.Sys.NFSPackages()
	if !r.ensurePackage(server, "an NFS export", func(n *state.NFSRecord) { n.Server = true }) {
		return
	}
	var serve []state.NFSExportRecord
	for _, e := range exports {
		switch ok, err := r.Sys.IsDir(e.Path); {
		case err != nil:
			r.fail("look at "+e.Path, err)
		case !ok:
			r.problem("the export %s is not served: %s is not a directory on this host. Make it, or list a shared folder there", e.Name, e.Path)
		default:
			serve = append(serve, e)
		}
	}
	if len(serve) == 0 {
		return
	}
	others, err := r.otherExports()
	if err != nil {
		r.fail("read the host's own exports", err)
		return
	}
	if others {
		r.problem("this host exports directories of its own in /etc/exports, so NFSv3 stays on for them; the agent's exports are served over NFSv3 too")
	}
	conf := NFSConfContent(!others)
	confChanged := false
	if cur, _ := r.Sys.ReadFile(NFSConfFile); !bytes.Equal(cur, conf) {
		if err := r.Sys.WriteSystemFile(NFSConfFile, conf); err != nil {
			r.fail("write "+NFSConfFile, err)
			return
		}
		confChanged = true
	}
	rec := r.Store.State().InPlace.NFS
	content := NFSExportsContent(serve)
	cur, _ := r.Sys.ReadFile(NFSExportsFile)
	changed := rec == nil || rec.ExportsStatus != state.Done || !slices.EqualFunc(rec.Exports, serve, sameExport) || !bytes.Equal(cur, content)
	if changed {
		if err := r.nfsUpdate(func(n *state.NFSRecord) { n.Exports, n.ExportsStatus = serve, state.Entered }); err != nil {
			r.fail("record the NFS exports", err)
			return
		}
		if err := r.Sys.WriteSystemFile(NFSExportsFile, content); err != nil {
			r.fail("write "+NFSExportsFile, err)
			return
		}
	}
	started, ok := r.startServer(confChanged)
	if !ok {
		return
	}
	if changed && !started {
		if err := r.Sys.ExportFS(); err != nil {
			r.fail("exportfs -ra", err)
			return
		}
	}
	if changed {
		if err := r.nfsUpdate(func(n *state.NFSRecord) { n.ExportsStatus = state.Done }); err != nil {
			r.fail("record the NFS exports", err)
			return
		}
		r.Log.Info("nfs exports served", "exports", len(serve))
	}
	r.openFirewall(serve)
	if v, set, err := r.Sys.NFSConf("mountd", "manage-gids"); err != nil {
		r.fail("nfsconf --get mountd manage-gids", err)
	} else if !set || !slices.Contains([]string{"y", "yes", "true", "1", "on"}, strings.ToLower(v)) {
		r.problem("nfs-utils on this host does not read %s, so the server trusts the first 16 groups a client sends and no more: a person's later groups do not count on the share", NFSConfFile)
	}
	if on, known, err := r.Sys.SEBool("nfs_export_all_rw"); err == nil && known && !on {
		r.problem("the SELinux boolean nfs_export_all_rw is off, so clients may not write to the exports: run setsebool -P nfs_export_all_rw on")
	}
}

// otherExports reports whether /etc/exports or another file of
// /etc/exports.d exports anything.
func (r *run) otherExports() (bool, error) {
	files := []string{"/etc/exports"}
	names, err := r.Sys.ListDir(path.Dir(NFSExportsFile))
	if err != nil {
		return false, err
	}
	for _, n := range names {
		if p := path.Join(path.Dir(NFSExportsFile), n); p != NFSExportsFile && strings.HasSuffix(n, ".exports") {
			files = append(files, p)
		}
	}
	for _, p := range files {
		b, err := r.Sys.ReadFile(p)
		if err != nil {
			continue
		}
		for line := range strings.SplitSeq(string(b), "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				return true, nil
			}
		}
	}
	return false, nil
}

// startServer enables and starts the NFS server, and records that the
// agent did, so that it stops it when the last export goes. A server that
// already ran is restarted when the drop-in changed, and is the agent's
// only when the agent installed it (grantExports). started is true when it
// started or restarted, which exports what the files say.
func (r *run) startServer(confChanged bool) (started, ok bool) {
	enabled, err := r.Sys.Systemctl("is-enabled", NFSServerUnit)
	if err != nil {
		r.fail("systemctl is-enabled "+NFSServerUnit, err)
		return false, false
	}
	active, err := r.Sys.Systemctl("is-active", NFSServerUnit)
	if err != nil {
		r.fail("systemctl is-active "+NFSServerUnit, err)
		return false, false
	}
	if enabled != 0 || active != 0 {
		if err := r.nfsUpdate(func(n *state.NFSRecord) { n.Server = true }); err != nil {
			r.fail("record the NFS server", err)
			return false, false
		}
	}
	var verbs []string
	if enabled != 0 {
		verbs = append(verbs, "enable")
	}
	switch {
	case active != 0:
		verbs = append(verbs, "start")
	case confChanged:
		verbs = append(verbs, "restart")
	}
	for _, verb := range verbs {
		if status, err := r.Sys.Systemctl(verb, NFSServerUnit); err != nil || status != 0 {
			r.fail("systemctl "+verb+" "+NFSServerUnit, statusErr(status, err))
			return false, false
		}
	}
	if len(verbs) > 0 {
		r.Log.Info("nfs server", "did", strings.Join(verbs, ", "))
	}
	return active != 0 || confChanged, true
}

// openFirewall opens firewalld's nfs service in the default zone, now and
// permanently, where firewalld runs. Where it does not, the port is the
// team's to open.
func (r *run) openFirewall(exports []state.NFSExportRecord) {
	if _, status, err := r.Sys.Firewalld("--state"); err != nil || status != 0 {
		var nets []string
		for _, e := range exports {
			nets = append(nets, e.Network...)
		}
		slices.Sort(nets)
		r.problem("firewalld is not running here, so the agent opened no port: let TCP port 2049 in from %s in this host's firewall", strings.Join(slices.Compact(nets), ", "))
		return
	}
	zone := ""
	if rec := r.Store.State().InPlace.NFS; rec != nil {
		zone = rec.FirewalldZone
	}
	if zone == "" {
		out, status, err := r.Sys.Firewalld("--get-default-zone")
		if err != nil || status != 0 {
			r.fail("firewall-cmd --get-default-zone", statusErr(status, err))
			return
		}
		zone = strings.TrimSpace(string(out))
	}
	var missing [][]string
	for _, perm := range [][]string{nil, {"--permanent"}} {
		args := append(slices.Clone(perm), "--zone="+zone)
		if _, status, err := r.Sys.Firewalld(append(slices.Clone(args), "--query-service=nfs")...); err != nil {
			r.fail("firewall-cmd --query-service=nfs", err)
			return
		} else if status != 0 {
			missing = append(missing, append(args, "--add-service=nfs"))
		}
	}
	if len(missing) == 0 {
		return
	}
	if err := r.nfsUpdate(func(n *state.NFSRecord) { n.FirewalldZone = zone }); err != nil {
		r.fail("record the firewall", err)
		return
	}
	for _, args := range missing {
		if _, status, err := r.Sys.Firewalld(args...); err != nil || status != 0 {
			r.fail("firewall-cmd "+strings.Join(args, " "), statusErr(status, err))
			return
		}
	}
	r.Log.Info("nfs service opened in firewalld", "zone", zone)
}

// grantMount writes and starts the units of one mount.
func (r *run) grantMount(m core.NFSMountPlan) {
	rec := r.Store.State().InPlace.NFS
	var had state.NFSMountRecord
	var ok bool
	if rec != nil {
		had, ok = rec.Mounts[m.Path]
	}
	if !ok {
		if free, why, err := r.Sys.MountPointFree(m.Path); err != nil {
			r.fail("look at "+m.Path, err)
			return
		} else if !free {
			r.problem("%s is not mounted at %s: %s", m.Export, m.Path, why)
			return
		}
	}
	_, client := r.Sys.NFSPackages()
	if !r.ensurePackage(client, "an NFS mount", nil) {
		return
	}
	unit := NFSUnitName(m.Path)
	files := map[string][]byte{
		path.Join(NFSUnitDir, unit+".mount"):     NFSMountUnit(m),
		path.Join(NFSUnitDir, unit+".automount"): NFSAutomountUnit(m),
	}
	same := ok && had.Status == state.Done && had.What == m.What() && had.Unit == unit
	for p, content := range files {
		if cur, _ := r.Sys.ReadFile(p); !bytes.Equal(cur, content) {
			same = false
		}
	}
	if same {
		if m.Homes {
			r.keepHomes(m, unit, false)
			return
		}
		if active, err := r.Sys.Systemctl("is-active", unit+".automount"); err == nil && active != 0 {
			if status, err := r.Sys.Systemctl("start", unit+".automount"); err != nil || status != 0 {
				r.problem("%s is not mounted at %s: systemctl start %s.automount failed", m.Export, m.Path, unit)
			}
		}
		r.checkServer(m)
		return
	}
	if err := r.nfsUpdate(func(n *state.NFSRecord) {
		n.Mounts[m.Path] = state.NFSMountRecord{Unit: unit, What: m.What(), Status: state.Entered}
	}); err != nil {
		r.fail("record the NFS mount "+m.Path, err)
		return
	}
	for _, p := range slices.Sorted(maps.Keys(files)) {
		if err := r.Sys.WriteSystemFile(p, files[p]); err != nil {
			r.fail("write "+p, err)
			return
		}
	}
	if err := r.Sys.DaemonReload(); err != nil {
		r.fail("systemctl daemon-reload", err)
		return
	}
	// A homes automount is started by keepHomes, or not.
	verbs := []string{"enable", "restart"}
	if m.Homes {
		verbs = verbs[:1]
	}
	for _, verb := range verbs {
		if status, err := r.Sys.Systemctl(verb, unit+".automount"); err != nil || status != 0 {
			r.fail("systemctl "+verb+" "+unit+".automount", statusErr(status, err))
			return
		}
	}
	if m.Homes && !r.keepHomes(m, unit, true) {
		return
	}
	if err := r.nfsUpdate(func(n *state.NFSRecord) {
		n.Mounts[m.Path] = state.NFSMountRecord{Unit: unit, What: m.What(), Status: state.Done}
	}); err != nil {
		r.fail("record the NFS mount "+m.Path, err)
		return
	}
	r.Log.Info("nfs mount", "path", m.Path, "what", m.What())
	if !m.Homes {
		r.checkServer(m)
	}
}

// keepHomes keeps the homes mount in step with its server, at each
// reconcile: C3, "Shared homes". While the server does not answer on port
// 2049, or once systemd has given up on the automount, the agent writes
// accountview.HomesDownFile, which keeps the mount's unit from starting, and
// stops the automount, which also detaches a mount that hangs, so that
// opening a home fails at once. Once the server answers it removes the file
// and starts the automount again. fresh is set when the units were just
// written: the automount is restarted, as any other is, and a failure is the
// reconcile's. ok is false after a failure of the reconcile.
func (r *run) keepHomes(m core.NFSMountPlan, unit string, fresh bool) (ok bool) {
	automount := unit + ".automount"
	_, err := r.Sys.ReadFile(accountview.HomesDownFile)
	held := err == nil
	var why error
	if held || fresh {
		why = r.Sys.Reachable(m.Server, NFSDial)
	} else {
		why = homesWhy(r.Sys, m.Server, automount, NFSDial)
	}
	if why != nil {
		return r.homesDown(m, automount, why)
	}
	dir, name := path.Dir(accountview.HomesDownFile), path.Base(accountview.HomesDownFile)
	if held {
		if err := r.Sys.RemoveFile(dir, name); err != nil {
			r.fail("remove "+accountview.HomesDownFile, err)
			return false
		}
		r.Log.Info("nfs homes server answers again: homes mount back", "path", m.Path, "server", m.Server)
	} else if !fresh {
		if active, err := r.Sys.Systemctl("is-active", automount); err != nil || active == 0 {
			return true
		}
	}
	// Tries to mount while the server was away may have used up the
	// mount's start limit.
	r.Sys.Systemctl("reset-failed", unit+".mount")
	verb := "start"
	if fresh {
		verb = "restart"
	}
	if status, err := r.Sys.Systemctl(verb, automount); err != nil || status != 0 {
		if fresh {
			r.fail("systemctl "+verb+" "+automount, statusErr(status, err))
			return false
		}
		r.problem("%s is not mounted at %s: systemctl start %s failed", m.Export, m.Path, automount)
	}
	return true
}

// ErrHomesGaveUp is why the homes are held back when systemd has given up on
// their automount: it fails the automount once the mount's start limit is
// hit, and then nothing mounts the homes and the mount point is a bare
// directory.
var ErrHomesGaveUp = errors.New("systemd gave up mounting the homes: the automount failed")

// homesWhy is why a homes mount that is not held back should be: systemd
// has given up on its automount, or its server does not answer on port
// 2049 within dial. It is nil while neither is so.
func homesWhy(sys system.System, server, automount string, dial time.Duration) error {
	if status, err := sys.Systemctl("is-failed", automount); err == nil && status == 0 {
		return ErrHomesGaveUp
	}
	return sys.Reachable(server, dial)
}

// holdHomes holds the homes mount of d back: it writes
// accountview.HomesDownFile, keeping the time of a file that names the same
// mount, and then stops automount if it runs. It returns d as written, and
// whether the file changed.
func holdHomes(sys system.System, d accountview.HomesDown, automount string) (accountview.HomesDown, bool, error) {
	cur, err := sys.ReadFile(accountview.HomesDownFile)
	if had, perr := accountview.ParseHomesDown(cur); err == nil && perr == nil && had.Path == d.Path && had.Server == d.Server {
		d.Since = had.Since
	}
	changed := false
	if content := d.Marshal(); err != nil || !bytes.Equal(cur, content) {
		dir, name := path.Dir(accountview.HomesDownFile), path.Base(accountview.HomesDownFile)
		if err := sys.ReplaceFile(dir, name, content); err != nil {
			return d, false, fmt.Errorf("write %s: %w", accountview.HomesDownFile, err)
		}
		changed = true
	}
	// The file is in place first, so that nothing mounts again what is
	// being stopped.
	active, err := sys.Systemctl("is-active", automount)
	if err != nil {
		return d, changed, fmt.Errorf("systemctl is-active %s: %w", automount, err)
	}
	if active == 0 {
		if status, err := sys.Systemctl("stop", automount); err != nil || status != 0 {
			return d, changed, fmt.Errorf("systemctl stop %s: %w", automount, statusErr(status, err))
		}
	}
	return d, changed, nil
}

// HoldHomesAtLogin is the session hook's check of the homes mount at
// mountPath, from server, before logind starts a login's session (C3,
// "Shared homes"). Unless the homes are held back already or mounted, it
// holds them back as a reconcile does when systemd has given up on their
// automount or the server does not answer within HomesLoginDial, so that
// the session skips the mount rather than fail with it. It returns why it
// held them back, or nil.
func HoldHomesAtLogin(sys system.System, mountPath, server string, now time.Time) (why, err error) {
	if _, err := sys.ReadFile(accountview.HomesDownFile); err == nil {
		return nil, nil
	}
	if mounted, err := sys.NFSMounted(mountPath); err != nil || mounted {
		return nil, err
	}
	automount := NFSUnitName(mountPath) + ".automount"
	if why = homesWhy(sys, server, automount, HomesLoginDial); why == nil {
		return nil, nil
	}
	_, _, err = holdHomes(sys, accountview.HomesDown{Path: mountPath, Server: server, Since: now.UTC()}, automount)
	return why, err
}

// homesDown holds the homes mount back, and says so in bunkhouse status.
// The file keeps the time the agent first found the server down. It logs
// the hold when it writes the file, and at the first reconcile of an
// outage that the session hook's check found first, which wrote the file.
func (r *run) homesDown(m core.NFSMountPlan, automount string, why error) bool {
	what := "shared homes at " + m.Path
	heldBefore := slices.ContainsFunc(r.Store.State().Refused, func(x state.Refusal) bool { return x.What == what })
	d, changed, err := holdHomes(r.Sys, accountview.HomesDown{Path: m.Path, Server: m.Server, Since: time.Unix(r.plan.Now, 0).UTC()}, automount)
	if changed || !heldBefore {
		r.Log.Warn("nfs homes held back", "path", m.Path, "server", m.Server, "why", why)
	}
	if err != nil {
		r.fail("hold the homes back", err)
		return false
	}
	since := d.Since.Format(time.RFC3339)
	held := state.Refusal{
		What: what,
		Why:  fmt.Sprintf("unavailable: %s has not answered on port 2049 since %s, so a login here starts without its home", m.Server, since),
		Fix:  "start the NFS server on " + m.Server + ", or let this host reach its TCP port 2049; the homes come back at the first reconcile after it answers",
	}
	if errors.Is(why, ErrHomesGaveUp) {
		held.Why = fmt.Sprintf("unavailable: mounting them from %s failed until systemd gave up, at %s, so a login here starts without its home", m.Server, since)
		held.Fix = "check the NFS server on " + m.Server + ": it answers on port 2049 and the mount failed; the agent tries the homes again at the next reconcile"
	}
	r.held = append(r.held, held)
	return true
}

// checkServer reports a server that does not answer, which a person on
// the host would otherwise find by waiting.
func (r *run) checkServer(m core.NFSMountPlan) {
	if err := r.Sys.Reachable(m.Server, NFSDial); err != nil {
		r.problem("the server of %s does not answer: %v. Opening %s waits up to %d seconds and then fails", m.Export, err, m.Path, NFSMountTimeout)
	}
}

// statusErr is err, or an error for a status that is not 0.
func statusErr(status int, err error) error {
	if err != nil {
		return err
	}
	return fmt.Errorf("exited with status %d", status)
}
