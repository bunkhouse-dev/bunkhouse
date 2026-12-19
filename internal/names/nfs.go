package names

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// The limits on a tag's NFS entries. C1, "Limits": at most 8 exports and 16
// mounts per tag, and 1 to 16 networks per export.
const (
	MaxNFSExports  = 8
	MaxNFSMounts   = 16
	MaxNFSNetworks = 16
)

// NFSExport checks the name of an NFS export. C1, Names: an NFS export
// name follows the rule of tag, host and secret names,
// ^[a-z][a-z0-9-]{0,62}$.
func NFSExport(name string) error {
	return check(name, "an NFS export name", 63, false, false)
}

// NFSPath checks the path of an NFS export, or where one is mounted. C1:
// the same form as a shared folder's path, "under /data, /srv, /scratch,
// /shared or /mnt, and never one of them itself".
func NFSPath(path string) error {
	if err := folderPath(path); err != nil {
		return err
	}
	for _, root := range SharedFolderRoots {
		if strings.HasPrefix(path, root+"/") {
			return nil
		}
	}
	return errors.New("an NFS path is under /data, /srv, /scratch, /shared or /mnt, and is not one of them itself")
}

// PathsOverlap reports whether a and b are the same path or one is inside
// the other.
func PathsOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// NFSNetwork checks one network an export is open to. C1: "an IPv4 or IPv6
// network in CIDR form, written as its network address and prefix length,
// such as 10.0.0.0/24 or fd00:1::/64. Not a wildcard, and not 0.0.0.0/0 or
// ::/0." The written form is the one net/netip prints, so that a network
// has one spelling.
func NFSNetwork(s string) error {
	p, err := netip.ParsePrefix(s)
	switch {
	case s == "*" || strings.ContainsAny(s, "*?"):
		return errors.New("a wildcard is never an NFS network: name the networks of the machines that mount it")
	case err != nil:
		return errors.New("an NFS network is CIDR, such as 10.0.0.0/24 or fd00:1::/64")
	case p.Bits() == 0:
		return errors.New("0.0.0.0/0 and ::/0 are every address: name the networks of the machines that mount it")
	case p.Addr().Is4In6():
		return errors.New("an NFS network is IPv4 or IPv6, not an IPv4 network written as IPv6")
	case p.Masked() != p || p.String() != s:
		return fmt.Errorf("write the network as %s: its network address and prefix length", p.Masked())
	}
	return nil
}

// dnsName is a host name in lower case: labels of letters, digits and
// hyphens, joined by dots.
var dnsName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// NFSAddress checks the address clients reach an export's server at. C1:
// "a host name in lower case or an IP address, written as net/netip prints
// it".
func NFSAddress(s string) error {
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" || a.String() != s {
			return fmt.Errorf("write the address as %s, with no zone", a.WithZone(""))
		}
		return nil
	}
	if len(s) > 253 || !dnsName.MatchString(s) {
		return errors.New("an NFS address is a host name in lower case, such as files-01.internal, or an IP address")
	}
	return nil
}
