package fakesystem

import (
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"bunkhouse.io/internal/agent/system"
)

// Service is a systemd service of the fake host. It behaves as systemd's
// own does for C3, "Services": it takes its credentials when it starts,
// from the drop-ins systemd loaded at the last daemon-reload, and fails to
// start when a credential's file is missing.
type Service struct {
	Active, Failed bool

	// Started is the fake clock when it last started, and Starts counts
	// its starts.
	Started uint64
	Starts  int

	// Creds holds the credentials it took at its last start, by name.
	Creds map[string][]byte

	// FailStart makes every start fail, as a unit whose program exits at
	// once.
	FailStart bool
}

// services is the part of Fake that system.Systemd reads and changes.
type services struct {
	// Services holds the host's services, by unit name.
	Services map[string]*Service

	// Boot is the boot ID, "boot-1" when it is not set, and Mono the
	// monotonic clock, which moves on by one at every reading and every
	// start.
	Boot string
	Mono uint64

	// loaded holds, by unit, the secrets whose drop-ins systemd loaded at
	// the last daemon-reload.
	loaded map[string][]string

	// SliceLimits holds, by UID, the per-person limits systemd loaded for
	// the user slices at the last daemon-reload.
	SliceLimits map[uint32][]byte
}

var _ system.Systemd = (*Fake)(nil)

func (f *Fake) tick() uint64 {
	f.Mono++
	return f.Mono
}

func (f *Fake) boot() string {
	if f.Boot == "" {
		return "boot-1"
	}
	return f.Boot
}

// dropInPath is the host path of a drop-in.
func dropInPath(unit, secret string) string {
	return path.Join(system.DropInDir, unit+".d", system.DropInName(secret))
}

// SystemdRunning is false when NoSystemd is set.
func (f *Fake) SystemdRunning() bool { return !f.NoSystemd }

// WriteDropIn records "dropin <unit> <secret>".
func (f *Fake) WriteDropIn(unit, secret string, content []byte) error {
	if !system.UnitName(unit) {
		return fmt.Errorf("fakesystem: not a unit name: %q", unit)
	}
	if err := plain(secret); err != nil {
		return err
	}
	if f.NoSystemd {
		return errors.New("fakesystem: systemd is not running")
	}
	return f.change("dropin "+unit+" "+secret, func() { f.write(dropInPath(unit, secret), content, Meta{Mode: 0o644}) })
}

// RemoveDropIn records "undropin <unit> <secret>" when the drop-in is
// there.
func (f *Fake) RemoveDropIn(unit, secret string) error {
	if !system.UnitName(unit) {
		return fmt.Errorf("fakesystem: not a unit name: %q", unit)
	}
	if err := plain(secret); err != nil {
		return err
	}
	p := dropInPath(unit, secret)
	if _, ok := f.Files[p]; !ok {
		return nil
	}
	return f.change("undropin "+unit+" "+secret, func() { f.unwrite(p) })
}

// DropIns lists the drop-ins in Files.
func (f *Fake) DropIns() (map[string][]string, error) {
	out := map[string][]string{}
	for p := range f.Files {
		dir, name := path.Split(p)
		unit, ok := strings.CutSuffix(strings.TrimSuffix(dir, "/"), ".d")
		if !ok || path.Dir(unit) != system.DropInDir {
			continue
		}
		rest, ok := strings.CutPrefix(name, system.DropInPrefix)
		if !ok {
			continue
		}
		if secret, ok := strings.CutSuffix(rest, system.DropInSuffix); ok {
			out[path.Base(unit)] = append(out[path.Base(unit)], secret)
		}
	}
	for _, s := range out {
		slices.Sort(s)
	}
	return out, nil
}

// DaemonReload records "daemon-reload", after which a start takes the
// drop-ins in Files.
func (f *Fake) DaemonReload() error {
	if f.NoSystemd {
		return errors.New("fakesystem: systemd is not running")
	}
	return f.change("daemon-reload", func() {
		f.loaded, _ = f.DropIns()
		f.SliceLimits, _ = f.Limits()
	})
}

// UnitStatus answers from Services: "not-found" and inactive for a unit
// that is not there.
func (f *Fake) UnitStatus(unit string) (system.UnitStatus, error) {
	if f.NoSystemd {
		return system.UnitStatus{}, errors.New("fakesystem: systemd is not running")
	}
	s, ok := f.Services[unit]
	if !ok {
		return system.UnitStatus{LoadState: "not-found", ActiveState: "inactive"}, nil
	}
	u := system.UnitStatus{LoadState: "loaded", ActiveState: "inactive", Started: s.Started}
	switch {
	case s.Active:
		u.ActiveState = "active"
	case s.Failed:
		u.ActiveState = "failed"
	}
	return u, nil
}

// TryRestart restarts a service that is active, recording "restart
// <unit>", and leaves any other alone. A restart that fails is an error.
func (f *Fake) TryRestart(unit string) error {
	if f.NoSystemd {
		return errors.New("fakesystem: systemd is not running")
	}
	s, ok := f.Services[unit]
	if !ok || !s.Active {
		return nil
	}
	var failed error
	if err := f.change("restart "+unit, func() { failed = f.start(unit, s) }); err != nil {
		return err
	}
	return failed
}

// StartService starts the service unit, adding it when it is not there,
// as an admin's systemctl start does. It is not a change.
func (f *Fake) StartService(unit string) error {
	if f.Services == nil {
		f.Services = map[string]*Service{}
	}
	s, ok := f.Services[unit]
	if !ok {
		s = &Service{}
		f.Services[unit] = s
	}
	return f.start(unit, s)
}

// StopService stops the service unit. It is not a change.
func (f *Fake) StopService(unit string) {
	if s, ok := f.Services[unit]; ok {
		s.Active, s.Failed, s.Creds = false, false, nil
	}
}

// start starts s: it takes the credential of each drop-in systemd loaded
// for it from the secret's file, and fails when one is missing.
func (f *Fake) start(unit string, s *Service) error {
	s.Starts++
	s.Started = f.tick()
	s.Active, s.Failed, s.Creds = false, false, map[string][]byte{}
	if s.FailStart {
		s.Failed = true
		return fmt.Errorf("fakesystem: %s failed to start", unit)
	}
	for _, secret := range f.loaded[unit] {
		b, ok := f.Files[path.Join(system.SecretsDir, secret)]
		if !ok {
			s.Failed, s.Creds = true, nil
			return fmt.Errorf("fakesystem: %s: the credential %s is missing", unit, secret)
		}
		s.Creds[secret] = slices.Clone(b)
	}
	s.Active = true
	return nil
}

// Clock returns Boot and the next reading of Mono.
func (f *Fake) Clock() (string, uint64, error) { return f.boot(), f.tick(), nil }

// Reboot is a reboot: a new boot ID, the monotonic clock from 0, /run
// emptied (the secrets and the drop-ins), and every service that was
// active started again, with no drop-in loaded.
func (f *Fake) Reboot() {
	n := 2
	if b, ok := strings.CutPrefix(f.boot(), "boot-"); ok {
		fmt.Sscanf(b, "%d", &n)
		n++
	}
	f.Boot = fmt.Sprintf("boot-%d", n)
	f.Mono = 0
	f.loaded = nil
	for p := range maps.Clone(f.Files) {
		if strings.HasPrefix(p, "/run/") {
			f.unwrite(p)
		}
	}
	for _, unit := range slices.Sorted(maps.Keys(f.Services)) {
		if s := f.Services[unit]; s.Active {
			f.start(unit, s)
		}
	}
}

// limitsPath is the host path of the per-person limits of uid.
func limitsPath(uid uint32) string {
	return path.Join(system.LimitsDir, system.SliceDir(uid), system.LimitsName)
}

// limitsUID refuses a UID that has no per-person limits.
func limitsUID(uid uint32) error {
	if uid < system.MinLimitsUID || uid > system.MaxLimitsUID {
		return fmt.Errorf("fakesystem: no limits for UID %d", uid)
	}
	return nil
}

// WriteLimits records "limits <uid>".
func (f *Fake) WriteLimits(uid uint32, content []byte) error {
	if err := limitsUID(uid); err != nil {
		return err
	}
	if f.NoSystemd {
		return errors.New("fakesystem: systemd is not running")
	}
	return f.change(fmt.Sprintf("limits %d", uid), func() { f.write(limitsPath(uid), content, Meta{Mode: 0o644}) })
}

// RemoveLimits records "unlimits <uid>" when the drop-in is there.
func (f *Fake) RemoveLimits(uid uint32) error {
	if err := limitsUID(uid); err != nil {
		return err
	}
	p := limitsPath(uid)
	if _, ok := f.Files[p]; !ok {
		return nil
	}
	return f.change(fmt.Sprintf("unlimits %d", uid), func() { f.unwrite(p) })
}

// Limits lists the per-person limits in Files.
func (f *Fake) Limits() (map[uint32][]byte, error) {
	out := map[uint32][]byte{}
	for p, b := range f.Files {
		dir, name := path.Split(p)
		slice := strings.TrimSuffix(dir, "/")
		if name != system.LimitsName || path.Dir(slice) != system.LimitsDir {
			continue
		}
		var uid uint32
		if _, err := fmt.Sscanf(path.Base(slice), "user-%d.slice.d", &uid); err == nil && limitsUID(uid) == nil && limitsPath(uid) == p {
			out[uid] = slices.Clone(b)
		}
	}
	return out, nil
}
