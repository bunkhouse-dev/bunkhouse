package sshdrop

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"bunkhouse.io/internal/agent/system"
)

// NsswitchPath is the C library's name service configuration.
const NsswitchPath = "/etc/nsswitch.conf"

// The files sssd reads its domains from.
const (
	SSSDConf    = "/etc/sssd/sssd.conf"
	SSSDConfDir = "/etc/sssd/conf.d"
)

// localSources are the sources of the passwd line that serve no account
// from outside the host: its own files, in their forms, systemd's dynamic
// users and machines, and Bunkhouse's module.
var localSources = []string{"files", "compat", "altfiles", "systemd", "mymachines", "bunkhouse"}

// DirectorySources returns the sources on the passwd line of nsswitch.conf
// that may serve accounts from a directory, such as sss with an LDAP or AD
// domain, ldap, winbind or a cloud login service. C3, condition 7: "The
// exceptions are the accounts in the host's local files". The drop-in
// holds every other name to the key lookup, which knows only the accounts
// Bunkhouse manages, so an account from a directory could no longer log in
// over SSH. sss counts only when sssd has a domain whose accounts do not
// come from the local files: RHEL lists it on a host where sssd serves
// nothing.
func DirectorySources(h system.System) ([]string, error) {
	b, err := h.ReadFile(NsswitchPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range passwdSources(string(b)) {
		if slices.Contains(localSources, s) || slices.Contains(out, s) {
			continue
		}
		if s == "sss" {
			providers, err := sssdProviders(h)
			if err != nil {
				return nil, err
			}
			if len(providers) == 0 {
				continue
			}
			s = fmt.Sprintf("sss (sssd's id_provider %s)", strings.Join(providers, ", "))
		}
		out = append(out, s)
	}
	return out, nil
}

// passwdSources returns the sources that the passwd lines of nsswitch.conf
// name, without their actions. The C library ends a line at "#" and takes
// the database name up to ":" without regard to case.
func passwdSources(content string) []string {
	var out []string
	for line := range strings.SplitSeq(content, "\n") {
		body, _, _ := strings.Cut(line, "#")
		name, rest, ok := strings.Cut(body, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "passwd") {
			continue
		}
		for rest != "" {
			if i := strings.IndexByte(rest, '['); i >= 0 {
				out = append(out, strings.Fields(rest[:i])...)
				j := strings.IndexByte(rest[i:], ']')
				if j < 0 {
					break
				}
				rest = rest[i+j+1:]
				continue
			}
			out = append(out, strings.Fields(rest)...)
			break
		}
	}
	return out
}

// sssdProviders returns the id_provider values in sssd's configuration
// other than files, the provider that serves the local files' own
// accounts. A host with no configuration has none.
func sssdProviders(h system.System) ([]string, error) {
	files := []string{SSSDConf}
	names, err := h.ListDir(SSSDConfDir)
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if strings.HasSuffix(n, ".conf") && !strings.HasPrefix(n, ".") {
			files = append(files, path.Join(SSSDConfDir, n))
		}
	}
	var out []string
	for _, f := range files {
		b, err := h.ReadFile(f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for line := range strings.SplitSeq(string(b), "\n") {
			key, value, ok := strings.Cut(line, "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(key), "id_provider") {
				continue
			}
			value = strings.ToLower(strings.TrimSpace(value))
			if value != "files" && !slices.Contains(out, value) {
				out = append(out, value)
			}
		}
	}
	return out, nil
}
