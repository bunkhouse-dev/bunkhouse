package apply

import (
	"net/netip"
	"slices"
	"strings"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
)

// nfsWant is the plan's NFS with every address worked out: the exports
// with the networks they are open to, and the mounts with the server they
// mount from.
type nfsWant struct {
	exports []state.NFSExportRecord
	mounts  []core.NFSMountPlan

	// homes holds the accounts of each homes export, by its path.
	homes map[string][]core.HomeAccount
}

// tailnet asks the host for its tailnet once a reconcile.
type tailnet struct {
	sys   system.System
	asked bool
	t     system.Tailnet
	err   error
}

func (t *tailnet) get() (system.Tailnet, error) {
	if !t.asked {
		t.t, t.err = t.sys.Tailnet()
		t.asked = true
	}
	return t.t, t.err
}

// resolveNFSAddresses works out r.nfs from the plan. C3, "NFS exports and
// mounts": an export without network is open to the tailnet addresses of
// the machines that mount it, each on its own, as the server's tailscaled
// sees them at this reconcile; a machine it cannot see there is not given
// the export. A mount of an export without address is from the server's
// tailnet address when both machines are on one tailnet and the export's
// networks, if it has any, hold the host's tailnet address: its MagicDNS
// name when the host resolves it, or else its address. Otherwise it is
// from the name the server was enrolled under, or not at all for an export
// open only to tailnet addresses. When tailscaled cannot be read, what is
// in place stays as it is.
func (r *run) resolveNFSAddresses() {
	plan := r.plan.NFS
	if len(plan.Exports) == 0 && len(plan.Mounts) == 0 {
		r.nfs = nfsWant{}
		return
	}
	tn := &tailnet{sys: r.Sys}
	rec := r.Store.State().InPlace.NFS
	var w nfsWant
	for _, e := range plan.Exports {
		nets := e.Network
		if len(nets) == 0 && !e.Resolved {
			nets = r.exportNetworks(e, tn, rec)
		}
		if len(nets) > 0 {
			w.exports = append(w.exports, state.NFSExportRecord{Name: e.Name, Path: e.Path, Network: slices.Clone(nets)})
		}
		if e.Homes {
			if w.homes == nil {
				w.homes = map[string][]core.HomeAccount{}
			}
			w.homes[e.Path] = e.HomeOwners
		}
	}
	for _, m := range plan.Mounts {
		if m.Tailnet && !m.Resolved {
			var ok bool
			if m, ok = r.mountServer(m, tn, rec); !ok {
				continue
			}
		}
		w.mounts = append(w.mounts, m)
	}
	r.nfs = w
}

// exportNetworks is the tailnet addresses of the machines that mount e,
// one network each.
func (r *run) exportNetworks(e core.NFSExportPlan, tn *tailnet, rec *state.NFSRecord) []string {
	t, err := tn.get()
	if err != nil {
		if rec != nil && rec.ExportsStatus == state.Done {
			if i := slices.IndexFunc(rec.Exports, func(x state.NFSExportRecord) bool { return x.Name == e.Name && x.Path == e.Path }); i >= 0 {
				r.problem("the agent cannot read the tailnet (%v), so the export %s stays open to %s as it was", err, e.Name, strings.Join(rec.Exports[i].Network, ", "))
				return rec.Exports[i].Network
			}
		}
		r.problem("the export %s is not served: it has no network, so it is open only to the tailnet addresses of the machines that mount it, and the agent cannot read the tailnet: %v", e.Name, err)
		return nil
	}
	if !t.Running {
		r.problem("the export %s is not served: it has no network, so it is open only to the tailnet addresses of the machines that mount it, and this host is not on a tailnet. Give it a network, or put this host on the tailnet", e.Name)
		return nil
	}
	if len(e.Clients) == 0 {
		r.problem("the export %s is not served yet: it has no network, and no machine mounts it", e.Name)
		return nil
	}
	var nets []string
	for _, c := range e.Clients {
		peer, ok := t.Peer(c)
		if !ok || len(peer.IPs) == 0 {
			r.problem("%s mounts the export %s and is not given it: this host does not see it on its tailnet. Put it on the tailnet, or give the export a network for it", c, e.Name)
			continue
		}
		for _, ip := range peer.IPs {
			nets = append(nets, netip.PrefixFrom(ip, ip.BitLen()).String())
		}
	}
	slices.Sort(nets)
	return slices.Compact(nets)
}

// mountServer works out where the host mounts m from. ok is false when it
// does not mount it at all.
func (r *run) mountServer(m core.NFSMountPlan, tn *tailnet, rec *state.NFSRecord) (core.NFSMountPlan, bool) {
	t, err := tn.get()
	if err != nil {
		if rec != nil {
			if had, ok := rec.Mounts[m.Path]; ok && had.Status == state.Done {
				if server := core.ServerOf(had.What, m.Remote); server != "" {
					r.problem("the agent cannot read the tailnet (%v), so %s stays mounted from %s as it was", err, m.Path, server)
					m.Server = server
					return m, true
				}
			}
		}
	}
	why := "this host is not on a tailnet"
	switch {
	case err != nil:
		why = "the agent cannot read the tailnet: " + err.Error()
	case t.Running:
		peer, ok := t.Peer(m.Server)
		switch {
		case !ok || len(peer.IPs) == 0:
			why = "this host does not see " + m.Server + " on its tailnet"
		case !openTo(m.Network, t.Self.IPs):
			why = "its networks do not hold this host's tailnet address"
		default:
			m.Server = tailnetAddress(r.Sys, t, peer)
			return m, true
		}
	}
	if len(m.Network) == 0 {
		r.problem("%s is not mounted at %s: the export has no network, so it is open only to the tailnet addresses of the machines that mount it, and %s", m.Export, m.Path, why)
		return m, false
	}
	return m, true
}

// openTo reports whether networks, the networks of an export, let in one
// of ips. An export without networks is open to every tailnet address of
// its machines.
func openTo(networks []string, ips []netip.Addr) bool {
	if len(networks) == 0 {
		return true
	}
	for _, n := range networks {
		p, err := netip.ParsePrefix(n)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if p.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// tailnetAddress is where the host reaches peer on the tailnet: its
// MagicDNS name, when the tailnet gives names and the host resolves it,
// or else its first IPv4 address, or else its first address.
func tailnetAddress(sys system.System, t system.Tailnet, peer system.TailnetNode) string {
	if t.MagicDNS && peer.DNSName != "" && sys.Resolves(peer.DNSName) {
		return peer.DNSName
	}
	for _, ip := range peer.IPs {
		if ip.Is4() {
			return ip.String()
		}
	}
	return peer.IPs[0].String()
}
