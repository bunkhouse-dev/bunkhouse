package system_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestTailscaleSSH reads RunSSH from tailscaled's preferences, and tells a
// host without Tailscale, or with tailscaled stopped, from one it cannot
// read.
func TestTailscaleSSH(t *testing.T) {
	tests := []struct {
		name    string
		answer  answer
		socket  bool
		on, err bool
	}{
		{"on", answer{out: `{"ControlURL": "x", "RunSSH": true, "WantRunning": true}`}, true, true, false},
		{"off", answer{out: `{"RunSSH": false}`}, true, false, false},
		{"no tailscale", answer{status: -1, err: &exec.Error{Name: "tailscale", Err: exec.ErrNotFound}}, false, false, false},
		{"tailscaled stopped", answer{status: 1}, false, false, false},
		{"tailscaled running and no answer", answer{status: 1}, true, false, true},
		{"no RunSSH", answer{out: `{"WantRunning": true}`}, true, false, true},
		{"not JSON", answer{out: `RunSSH: true`}, true, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, r, dir := newHost(t, map[string]answer{"tailscale debug prefs": tt.answer})
			if tt.socket {
				sock := filepath.Join(dir, "run", "tailscale", "tailscaled.sock")
				os.MkdirAll(filepath.Dir(sock), 0o755)
				os.WriteFile(sock, nil, 0o600)
			}
			on, err := h.TailscaleSSH()
			if on != tt.on || (err != nil) != tt.err {
				t.Errorf("on %v, err %v", on, err)
			}
			if len(r.calls) != 1 || r.calls[0] != "tailscale debug prefs" {
				t.Errorf("calls %q", r.calls)
			}
		})
	}
}

// TestTailnet reads the host's tailnet from tailscale status --json: a
// stopped or logged-out tailscaled is no tailnet, and a peer is found by
// its MagicDNS name or its host name; of two, the one online (dev-3, added
// again), or else the one with the MagicDNS name (dev-2); never when two
// are alike.
func TestTailnet(t *testing.T) {
	const running = `{"BackendState": "Running",
		"Self": {"HostName": "dev-1", "DNSName": "dev-1.example.ts.net.", "TailscaleIPs": ["100.64.0.1", "fd7a:115c:a1e0::1"]},
		"CurrentTailnet": {"Name": "example.com", "MagicDNSSuffix": "example.ts.net", "MagicDNSEnabled": true},
		"Peer": {
			"nodekey:2": {"HostName": "files-01", "DNSName": "files-01.example.ts.net.", "TailscaleIPs": ["100.64.0.9"]},
			"nodekey:3": {"HostName": "ip-10-0-0-7", "DNSName": "gpu-07.example.ts.net.", "TailscaleIPs": ["100.64.0.7"]},
			"nodekey:4": {"HostName": "dev-2", "DNSName": "dev-2.example.ts.net.", "TailscaleIPs": ["100.64.0.2"]},
			"nodekey:5": {"HostName": "dev-2", "DNSName": "dev-2-1.example.ts.net.", "TailscaleIPs": ["100.64.0.12"]},
			"nodekey:6": {"HostName": "dev-3", "DNSName": "dev-3.example.ts.net.", "TailscaleIPs": ["100.64.0.3"]},
			"nodekey:7": {"HostName": "dev-3", "DNSName": "dev-3-1.example.ts.net.", "TailscaleIPs": ["100.64.0.13"], "Online": true}
		}}`
	h, _, _ := newHost(t, map[string]answer{"tailscale status --json": {out: running}})
	tn, err := h.Tailnet()
	if err != nil || !tn.Running || !tn.MagicDNS || tn.Self.DNSName != "dev-1.example.ts.net" || len(tn.Self.IPs) != 2 || len(tn.Peers) != 6 {
		t.Fatalf("%+v, %v", tn, err)
	}
	for name, want := range map[string]string{"files-01": "100.64.0.9", "FILES-01": "100.64.0.9", "gpu-07": "100.64.0.7", "ip-10-0-0-7": "100.64.0.7", "dev-2": "100.64.0.2", "dev-3": "100.64.0.13", "dev-3-1": "100.64.0.13", "nobody": ""} {
		p, ok := tn.Peer(name)
		if got := ""; ok {
			got = p.IPs[0].String()
			if got != want {
				t.Errorf("%s: %s, want %s", name, got, want)
			}
		} else if want != "" {
			t.Errorf("%s: not found", name)
		}
	}
	files, _ := tn.Peer("files-01")
	tn.Peers = append(tn.Peers, files)
	if _, ok := tn.Peer("files-01"); ok {
		t.Error("two machines named files-01, and one is taken")
	}

	for _, tt := range []struct {
		name    string
		answer  answer
		socket  bool
		running bool
		err     bool
	}{
		{"logged out", answer{out: `{"BackendState": "NeedsLogin", "Self": {}}`}, true, false, false},
		{"stopped", answer{out: `{"BackendState": "Stopped"}`}, true, false, false},
		{"no tailscale", answer{status: -1, err: &exec.Error{Name: "tailscale", Err: exec.ErrNotFound}}, false, false, false},
		{"tailscaled not running", answer{status: 1}, false, false, false},
		{"tailscaled running and no answer", answer{status: 1}, true, false, true},
		{"not JSON", answer{out: `Running`}, true, false, true},
		{"no Self", answer{out: `{"BackendState": "Running"}`}, true, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h, _, dir := newHost(t, map[string]answer{"tailscale status --json": tt.answer})
			if tt.socket {
				sock := filepath.Join(dir, "run", "tailscale", "tailscaled.sock")
				os.MkdirAll(filepath.Dir(sock), 0o755)
				os.WriteFile(sock, nil, 0o600)
			}
			tn, err := h.Tailnet()
			if tn.Running != tt.running || (err != nil) != tt.err {
				t.Errorf("%+v, %v", tn, err)
			}
		})
	}
}
