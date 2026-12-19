package enroll_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/enroll"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/system/fakesystem"
)

var (
	sudoRS = fakesystem.AltChoice{Path: "/usr/lib/cargo/bin/sudo", Priority: 50, Visudo: "/usr/lib/cargo/bin/visudo"}
	sudoWS = fakesystem.AltChoice{Path: enroll.ClassicSudo, Priority: 40, Visudo: "/usr/sbin/visudo.ws"}
)

// ubuntu2604 makes the world's host one whose command sudo is sudo-rs,
// chosen by the alternatives group sudo, as on Ubuntu 26.04. lou is a
// local admin, whom both sudo programs grant everything. With installed
// the package sudo, classic sudo, is installed beside it; else the
// host's package sources have it.
func ubuntu2604(w *world, installed bool) {
	f := w.fake
	f.Files["/etc/os-release"] = []byte("PRETTY_NAME=\"Ubuntu 26.04 LTS\"\nNAME=\"Ubuntu\"\nID=ubuntu\n")
	f.Alts = map[string]*fakesystem.Alt{"sudo": {Mode: "auto", Value: sudoRS.Path, Choices: []fakesystem.AltChoice{sudoRS}}}
	f.SudoRules = map[string][]string{"lou": {"(ALL : ALL) ALL"}}
	f.OtherSudo = map[string]map[string][]string{"sudo-rs": {"lou": {"(ALL : ALL) ALL"}}}
	f.Classic = false
	f.Installable = map[string]func(*fakesystem.Fake){"sudo": installClassic}
	f.Uninstall = map[string]func(*fakesystem.Fake){"sudo": func(f *fakesystem.Fake) {
		a := f.Alts["sudo"]
		a.Choices = slices.DeleteFunc(a.Choices, func(c fakesystem.AltChoice) bool { return c.Path == sudoWS.Path })
		if a.Value == sudoWS.Path {
			a.Mode, a.Value = "auto", sudoRS.Path
		}
		delete(f.OtherSudo, "sudo.ws")
	}}
	if installed {
		installClassic(f)
		f.Packages = map[string]string{"sudo": "ii"}
	}
}

func installClassic(f *fakesystem.Fake) {
	a := f.Alts["sudo"]
	a.Choices = append(a.Choices, sudoWS)
	f.OtherSudo["sudo.ws"] = map[string][]string{"lou": {"(ALL : ALL) ALL"}}
}

func index(ops []string, op string) int { return slices.Index(ops, op) }

func TestEnrollSwitchesToClassicSudo(t *testing.T) {
	for _, tc := range []struct {
		name      string
		installed bool
		before    string // dpkg's status of sudo before
		manual    bool   // the group was set by hand to sudo-rs
		undo      []string
		after     string
	}{
		{name: "installed", installed: true, undo: []string{"alternatives --auto sudo"}, after: "ii"},
		{name: "installed, set by hand", installed: true, manual: true, undo: []string{"alternatives --set sudo " + sudoRS.Path}, after: "ii"},
		{name: "not installed", undo: []string{"alternatives --auto sudo", "dpkg --purge sudo"}},
		{name: "removed before", before: "rc", undo: []string{"alternatives --auto sudo", "dpkg --remove sudo"}, after: "rc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			ubuntu2604(w, tc.installed)
			f := w.fake
			if tc.before != "" {
				f.Packages = map[string]string{"sudo": tc.before}
			}
			if tc.manual {
				f.Alts["sudo"].Mode = "manual"
			}
			if _, err := w.enroll(enroll.Options{}); err != nil {
				t.Fatalf("%v\n%s", err, w.out.String())
			}
			var want []string
			if !tc.installed {
				want = append(want, "apt-get install sudo")
			}
			want = append(want, "alternatives --set sudo "+enroll.ClassicSudo)
			for _, op := range want {
				if index(f.Ops, op) < 0 {
					t.Errorf("no %q in %q", op, f.Ops)
				}
			}
			// The switch comes before the first tick, which writes the
			// configuration's records.
			if i := index(f.Ops, "alternatives --set sudo "+enroll.ClassicSudo); i > index(f.Ops, "write /etc/bunkhouse/agent.json") {
				t.Errorf("switched after the configuration: %q", f.Ops)
			}
			if !f.Classic || f.Alts["sudo"].Mode != "manual" {
				t.Errorf("the group %+v", f.Alts["sudo"])
			}
			if _, ok := f.Files[enroll.SudoSwitchPath]; !ok {
				t.Error("no record of the switch")
			}
			if !strings.Contains(w.out.String(), "Switched the command sudo to classic sudo") {
				t.Errorf("the output\n%s", w.out.String())
			}

			// Enrolling again changes nothing; the agent then writes the
			// sudo rules of a bundle that lists the host.
			f.Ops = nil
			if _, err := w.enroll(enroll.Options{}); err != nil {
				t.Fatal(err)
			}
			if ops := changes(f.Ops); len(ops) != 0 {
				t.Errorf("a second run changed %v", ops)
			}
			id := w.identity()
			w.listHost(id.HostKey(), id.AgeRecipient())
			if got, err := w.enroll(enroll.Options{Wait: time.Minute}); err != nil || got != enroll.Serving {
				t.Fatalf("%v %v", got, err)
			}
			if _, ok := f.Files[system.SudoersDir+"/bunkhouse-priya"]; !ok {
				t.Fatal("no sudo rule under classic sudo")
			}

			// Unenrolling removes the rules, then puts the group back.
			f.Ops = nil
			if err := w.enroller().Unenroll(); err != nil {
				t.Fatalf("%v\n%s", err, w.out.String())
			}
			last := index(f.Ops, "unsudoers bunkhouse-priya")
			for _, op := range tc.undo {
				i := index(f.Ops, op)
				if i < last {
					t.Errorf("%q not after %d in %q", op, last, f.Ops)
				}
				last = i
			}
			if f.Classic || f.Alts["sudo"].Value != sudoRS.Path || (f.Alts["sudo"].Mode == "manual") != tc.manual {
				t.Errorf("the group %+v", f.Alts["sudo"])
			}
			if f.Packages["sudo"] != tc.after {
				t.Errorf("the package %q", f.Packages["sudo"])
			}
			if _, ok := f.Files[enroll.SudoSwitchPath]; ok {
				t.Error("the record is left")
			}
		})
	}
}

func TestEnrollKeepsSudoRS(t *testing.T) {
	for _, tc := range []struct {
		name      string
		installed bool
		host      func(f *fakesystem.Fake)
		say       string
		ops       []string
	}{
		{
			name: "not installable",
			host: func(f *fakesystem.Fake) { f.Installable = nil },
			say:  "installing the package sudo from this host's package sources failed (E: Unable to locate package sudo). Install it, and enroll again.",
		},
		{
			name:      "visudo refuses",
			installed: true,
			host: func(f *fakesystem.Fake) {
				f.SudoersRefused = map[string]string{sudoWS.Visudo: "/etc/sudoers.d/site:3:12: syntax error\n/etc/sudoers: parsed OK"}
			},
			say: "classic sudo refuses the host's sudo rules (/usr/sbin/visudo.ws -c: /etc/sudoers.d/site:3:12: syntax error)",
		},
		{
			name: "visudo refuses what it installed",
			host: func(f *fakesystem.Fake) {
				f.SudoersRefused = map[string]string{sudoWS.Visudo: "/etc/sudoers.d/site:3:12: syntax error"}
			},
			say: "classic sudo refuses",
			ops: []string{"apt-get install sudo", "dpkg --purge sudo"},
		},
		{
			name:      "a local admin would lose sudo",
			installed: true,
			host:      func(f *fakesystem.Fake) { delete(f.OtherSudo["sudo.ws"], "lou") },
			say:       "classic sudo would grant nothing to lou, whom it grants something now.",
		},
		{
			name: "no alternatives",
			host: func(f *fakesystem.Fake) { f.Alts = nil },
			say:  "install the package sudo so that the command sudo is classic sudo",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			ubuntu2604(w, tc.installed)
			f := w.fake
			tc.host(f)
			group := ""
			if a := f.Alts["sudo"]; a != nil {
				group = a.Mode + " " + a.Value
			}
			got, err := w.enroll(enroll.Options{})
			if err != nil || got != enroll.Waiting {
				t.Fatalf("%v %v\n%s", got, err, w.out.String())
			}
			if !strings.Contains(w.out.String(), tc.say) {
				t.Errorf("the output lacks %q\n%s", tc.say, w.out.String())
			}
			var ops []string
			for _, op := range f.Ops {
				if strings.HasPrefix(op, "alternatives ") || strings.HasPrefix(op, "apt-get ") || strings.HasPrefix(op, "dpkg ") {
					ops = append(ops, op)
				}
			}
			if !slices.Equal(ops, tc.ops) {
				t.Errorf("ops %q, want %q", ops, tc.ops)
			}
			if a := f.Alts["sudo"]; a != nil && a.Mode+" "+a.Value != group || f.Classic {
				t.Errorf("the group changed: %+v", a)
			}
			if _, ok := f.Files[enroll.SudoSwitchPath]; ok {
				t.Error("a record of a switch that was not made")
			}
		})
	}
}

func TestUnenrollKeepsAChangedSudo(t *testing.T) {
	w := newWorld(t)
	ubuntu2604(w, false)
	f := w.fake
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	// An admin sets sudo-rs by hand after enrollment.
	if err := f.SetAlternative("sudo", sudoRS.Path); err != nil {
		t.Fatal(err)
	}
	f.Ops = nil
	if err := w.enroller().Unenroll(); err != nil {
		t.Fatal(err)
	}
	for _, op := range f.Ops {
		if strings.HasPrefix(op, "alternatives ") || strings.HasPrefix(op, "dpkg ") {
			t.Errorf("changed the admin's choice: %s", op)
		}
	}
	if !strings.Contains(w.out.String(), "The command sudo has been switched to "+sudoRS.Path+" since enrollment, so it is left as it is.") {
		t.Errorf("the output\n%s", w.out.String())
	}
	if f.Packages["sudo"] != "ii" {
		t.Errorf("the package %q", f.Packages["sudo"])
	}
}

// A crash after the record and before the switch: unenrolling finds the
// group as it was and removes what was installed.
func TestUnenrollAfterACrashBeforeTheSwitch(t *testing.T) {
	w := newWorld(t)
	ubuntu2604(w, false)
	f := w.fake
	f.Fail = map[string]error{"alternatives --set": errFake}
	if _, err := w.enroll(enroll.Options{}); err == nil {
		t.Fatal("enrolled")
	}
	if f.Packages["sudo"] != "ii" {
		t.Fatalf("the package %q", f.Packages["sudo"])
	}
	f.Fail = nil
	f.Ops = nil
	if err := w.enroller().Unenroll(); err != nil {
		t.Fatal(err)
	}
	if index(f.Ops, "dpkg --purge sudo") < 0 || index(f.Ops, "alternatives --auto sudo") >= 0 {
		t.Errorf("ops %q", f.Ops)
	}
	if _, ok := f.Files[enroll.SudoSwitchPath]; ok {
		t.Error("the record is left")
	}
}

type fakeErr string

func (e fakeErr) Error() string { return string(e) }

const errFake = fakeErr("refused")

// The RHEL family has classic sudo or none: enrollment never looks for an
// alternatives group there, and without sudo it says to install it.
func TestEnrollSudoRHEL(t *testing.T) {
	w, a := rhelWorld(t, "minimal", minimalNsswitch)
	w.fake.Classic = false
	w.fake.Alts = map[string]*fakesystem.Alt{"sudo": {Mode: "auto", Value: sudoRS.Path, Choices: []fakesystem.AltChoice{sudoRS}}}
	if _, err := w.rhelEnroller(a).Enroll(t.Context(), w.options()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(w.out.String(), "This host has no sudo, so the agent writes no sudo rules. Install it with dnf install sudo") {
		t.Errorf("out:\n%s", w.out.String())
	}
	if slices.ContainsFunc(w.fake.Ops, func(op string) bool { return strings.Contains(op, "alternative") || strings.Contains(op, "install") }) {
		t.Errorf("ops %q", w.fake.Ops)
	}
	if _, ok := w.fake.Files[enroll.SudoSwitchPath]; ok {
		t.Error("a sudo switch record")
	}
}
