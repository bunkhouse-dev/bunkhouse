package enroll

import (
	"strings"
	"testing"
)

func TestAddModule(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{
			"Debian 13",
			"# /etc/nsswitch.conf\n\npasswd:         files\ngroup:          files\nshadow:         files\ngshadow:        files\n\nhosts:          files dns\n",
			"# /etc/nsswitch.conf\n\npasswd:         files bunkhouse\ngroup:          files bunkhouse\nshadow:         files\ngshadow:        files\n\nhosts:          files dns\n",
		},
		{
			"Ubuntu 24.04",
			"passwd:         files systemd\ngroup:          files systemd\nshadow:         files systemd\n",
			"passwd:         files bunkhouse systemd\ngroup:          files bunkhouse systemd\nshadow:         files systemd\n",
		},
		{
			"an initgroups line",
			"passwd: files systemd\ngroup: files systemd\ninitgroups: files\n",
			"passwd: files bunkhouse systemd\ngroup: files bunkhouse systemd\ninitgroups: files [SUCCESS=continue] bunkhouse\n",
		},
		{
			"an initgroups line with more after files",
			"passwd: files\ngroup: files\ninitgroups: files systemd\n",
			"passwd: files bunkhouse\ngroup: files bunkhouse\ninitgroups: files [SUCCESS=continue] bunkhouse systemd\n",
		},
		{
			"odd spacing, tabs, no space after the colon, no final line feed",
			"passwd:files\tsystemd\n  group :\t files   systemd   \ninitgroups:\tfiles",
			"passwd:files bunkhouse\tsystemd\n  group :\t files bunkhouse   systemd   \ninitgroups:\tfiles [SUCCESS=continue] bunkhouse",
		},
		{
			"comments, commented-out lines and other databases",
			"#passwd: compat\npasswd: files systemd # the local files first\n# group: files\ngroup: files # files\nnetgroup: nis files\nprotocols: db files\n",
			"#passwd: compat\npasswd: files bunkhouse systemd # the local files first\n# group: files\ngroup: files bunkhouse # files\nnetgroup: nis files\nprotocols: db files\n",
		},
		{
			"an action that belongs to a later service",
			"passwd: files systemd [NOTFOUND=return] nis\ngroup: files\n",
			"passwd: files bunkhouse systemd [NOTFOUND=return] nis\ngroup: files bunkhouse\n",
		},
		{
			"the initgroups form on the group line",
			"passwd: files\ngroup: files [SUCCESS=continue] bunkhouse\n",
			"",
		},
		{
			"capitals in the database name",
			"PASSWD: files\nGroup: files\n",
			"PASSWD: files bunkhouse\nGroup: files bunkhouse\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, changed, err := AddModule([]byte(tt.in))
			if tt.want == "" {
				if err == nil {
					t.Fatalf("accepted:\n%s", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want || !changed {
				t.Fatalf("got (changed %v)\n%s\nwant\n%s", changed, got, tt.want)
			}
			again, changed, err := AddModule(got)
			if err != nil || changed || string(again) != tt.want {
				t.Errorf("a second run changed it: %v %v\n%s", changed, err, again)
			}
			back, changed, err := RemoveModule(got)
			if err != nil || !changed || string(back) != tt.in {
				t.Errorf("removed (changed %v, %v):\n%s\nwant\n%s", changed, err, back, tt.in)
			}
			if _, changed, err := RemoveModule(back); err != nil || changed {
				t.Errorf("a second removal: %v %v", changed, err)
			}
		})
	}
}

func TestAddModuleRefuses(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"no passwd line", "group: files\n", "no passwd line"},
		{"no group line", "passwd: files\n", "no group line"},
		{"no files", "passwd: compat\ngroup: files\n", "does not list files"},
		{"files twice", "passwd: files systemd files\ngroup: files\n", "files twice"},
		{"two passwd lines", "passwd: files\npasswd: files systemd\ngroup: files\n", "more than one passwd line"},
		{"an action after files", "passwd: files\ngroup: files [SUCCESS=merge] systemd\n", "action [SUCCESS=merge]"},
		{"the module elsewhere", "passwd: files systemd bunkhouse\ngroup: files\n", "not only directly after files"},
		{"the module twice", "passwd: files bunkhouse bunkhouse\ngroup: files\n", "not only directly after files"},
		{"initgroups without the action", "passwd: files\ngroup: files\ninitgroups: files bunkhouse\n", "not only directly after files"},
		{"an open action", "passwd: files [NOTFOUND=return\ngroup: files\n", "not closed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := AddModule([]byte(tt.in))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %v, want %q", err, tt.want)
			}
		})
	}
}

func TestRemoveModule(t *testing.T) {
	// The action may be written in another case or with spaces; it is
	// still the one enrollment added.
	got, changed, err := RemoveModule([]byte("passwd: files bunkhouse\ngroup: files  bunkhouse systemd\ninitgroups: files [ success = continue ] bunkhouse\n"))
	if err != nil || !changed || string(got) != "passwd: files\ngroup: files systemd\ninitgroups: files\n" {
		t.Errorf("%v %v\n%s", changed, err, got)
	}
	if _, _, err := RemoveModule([]byte("passwd: files systemd bunkhouse\ngroup: files\n")); err == nil {
		t.Error("removed a module that enrollment did not put there")
	}
	if got, changed, err := RemoveModule([]byte("hosts: files dns\n")); err != nil || changed || string(got) != "hosts: files dns\n" {
		t.Errorf("a file without the module: %v %v", changed, err)
	}
}
