package system

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
)

// TailscaledSockets are where tailscaled listens for its own command-line
// tool, on Debian and Ubuntu: the one it uses, and the older path that
// links to it.
var TailscaledSockets = []string{"/run/tailscale/tailscaled.sock", "/var/run/tailscale/tailscaled.sock"}

// TailscaleSSH asks tailscaled for its preferences with `tailscale debug
// prefs`, which prints them as JSON, and reads RunSSH: the preference that
// `tailscale set --ssh` and `tailscale up --ssh` set, and which alone makes
// tailscaled answer SSH on the tailnet address. This asks the daemon what it
// runs with, changes nothing, and needs no network. Looking for a listening
// socket would not do: tailscaled answers SSH inside its own network stack,
// so nothing shows as listening on port 22.
//
// A host with no tailscale program has no Tailscale SSH. Nor has one where
// the program fails and no socket of tailscaled's is there: the daemon is
// not running, and the SSH server is part of it. A program that fails while
// the daemon's socket is there, or an answer without RunSSH, cannot tell.
func (h Host) TailscaleSSH() (bool, error) {
	out, status, err := h.Run("tailscale", "debug", "prefs")
	if errors.Is(err, exec.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if status != 0 {
		for _, sock := range TailscaledSockets {
			p, err := h.path(sock)
			if err != nil {
				return false, err
			}
			if _, err := os.Stat(p); err == nil {
				return false, fmt.Errorf("tailscale debug prefs exited with status %d while tailscaled is running", status)
			} else if !errors.Is(err, fs.ErrNotExist) {
				return false, err
			}
		}
		return false, nil
	}
	var prefs struct {
		RunSSH *bool `json:"RunSSH"`
	}
	if err := json.Unmarshal(out, &prefs); err != nil {
		return false, fmt.Errorf("tailscale debug prefs: %w", err)
	}
	if prefs.RunSSH == nil {
		return false, errors.New("tailscale debug prefs gives no RunSSH")
	}
	return *prefs.RunSSH, nil
}

// Tailnet is the tailnet a host is on, as tailscaled says.
type Tailnet struct {
	// Running is whether tailscaled runs and is logged in to a tailnet.
	Running bool

	// MagicDNS is whether the tailnet gives its machines names.
	MagicDNS bool

	// Self is the host, and Peers the other machines it sees.
	Self  TailnetNode
	Peers []TailnetNode
}

// TailnetNode is one machine on a tailnet: its own host name, its MagicDNS
// name without the final dot, its tailnet addresses, and whether it is
// online.
type TailnetNode struct {
	HostName string
	DNSName  string
	IPs      []netip.Addr
	Online   bool
}

// Peer finds the machine a host was enrolled as name, case aside: the
// peer whose MagicDNS name starts with the label name or whose own host
// name is name. Of two or more, it is the one online, or else the one whose
// MagicDNS name starts with name; a machine that was added to the tailnet
// again leaves an old one with its name. ok is false when there is none,
// or no one such.
func (t Tailnet) Peer(name string) (TailnetNode, bool) {
	label := func(n TailnetNode) bool { l, _, _ := strings.Cut(n.DNSName, "."); return strings.EqualFold(l, name) }
	var found []TailnetNode
	for _, n := range t.Peers {
		if label(n) || strings.EqualFold(n.HostName, name) {
			found = append(found, n)
		}
	}
	for _, keep := range []func(TailnetNode) bool{nil, func(n TailnetNode) bool { return n.Online }, label} {
		if keep != nil {
			if narrowed := slices.DeleteFunc(slices.Clone(found), func(n TailnetNode) bool { return !keep(n) }); len(narrowed) > 0 {
				found = narrowed
			}
		}
		if len(found) == 1 {
			return found[0], true
		}
	}
	return TailnetNode{}, false
}

// Tailnet runs `tailscale status --json`, which asks tailscaled for the
// tailnet as the host sees it, changes nothing, and needs no network. A
// host with no tailscale program, or whose tailscaled is stopped (the
// program fails and no socket of tailscaled's is there), is not on a
// tailnet. A program that fails while the socket is there cannot tell.
func (h Host) Tailnet() (Tailnet, error) {
	out, status, err := h.Run("tailscale", "status", "--json")
	if errors.Is(err, exec.ErrNotFound) {
		return Tailnet{}, nil
	}
	if err != nil {
		return Tailnet{}, err
	}
	if status != 0 {
		for _, sock := range TailscaledSockets {
			p, err := h.path(sock)
			if err != nil {
				return Tailnet{}, err
			}
			if _, err := os.Stat(p); err == nil {
				return Tailnet{}, fmt.Errorf("tailscale status exited with status %d while tailscaled is running", status)
			} else if !errors.Is(err, fs.ErrNotExist) {
				return Tailnet{}, err
			}
		}
		return Tailnet{}, nil
	}
	type node struct {
		HostName     string
		DNSName      string
		TailscaleIPs []netip.Addr
		Online       bool
	}
	var st struct {
		BackendState   string
		Self           *node
		Peer           map[string]node
		CurrentTailnet *struct{ MagicDNSEnabled bool }
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return Tailnet{}, fmt.Errorf("tailscale status: %w", err)
	}
	if st.BackendState != "Running" {
		return Tailnet{}, nil
	}
	if st.Self == nil {
		return Tailnet{}, errors.New("tailscale status gives no Self")
	}
	of := func(n node) TailnetNode {
		return TailnetNode{HostName: n.HostName, DNSName: strings.TrimSuffix(n.DNSName, "."), IPs: n.TailscaleIPs, Online: n.Online}
	}
	t := Tailnet{Running: true, Self: of(*st.Self), MagicDNS: st.CurrentTailnet != nil && st.CurrentTailnet.MagicDNSEnabled}
	for _, n := range st.Peer {
		t.Peers = append(t.Peers, of(n))
	}
	slices.SortFunc(t.Peers, func(a, b TailnetNode) int { return strings.Compare(a.DNSName+" "+a.HostName, b.DNSName+" "+b.HostName) })
	return t, nil
}
