package sshdrop_test

import (
	"slices"
	"testing"

	"bunkhouse.io/internal/agent/sshdrop"
	"bunkhouse.io/internal/agent/system/fakesystem"
)

func TestDirectorySources(t *testing.T) {
	const adDomain = "[sssd]\ndomains = corp.example\n\n[domain/corp.example]\nid_provider = ad\naccess_provider = ad\n"
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"no nsswitch.conf", nil, nil},
		{"Debian's", map[string]string{sshdrop.NsswitchPath: "passwd:         files systemd\ngroup:          files systemd\n"}, nil},
		{"enrolled", map[string]string{sshdrop.NsswitchPath: "passwd: files bunkhouse systemd\n"}, nil},
		{"RHEL's sssd profile with no sssd configuration",
			map[string]string{sshdrop.NsswitchPath: "passwd:     sss files systemd\n"}, nil},
		{"sssd serving only the local files", map[string]string{
			sshdrop.NsswitchPath: "passwd: sss files systemd\n",
			sshdrop.SSSDConf:     "[domain/local]\nid_provider = files\n",
		}, nil},
		{"sssd with an AD domain", map[string]string{
			sshdrop.NsswitchPath: "passwd: files sss systemd\n",
			sshdrop.SSSDConf:     adDomain,
		}, []string{"sss (sssd's id_provider ad)"}},
		{"sssd with a domain in conf.d", map[string]string{
			sshdrop.NsswitchPath:                  "passwd: files systemd sss\n",
			sshdrop.SSSDConfDir + "/50-ldap.conf": "[domain/x]\n ID_Provider=LDAP\n",
			sshdrop.SSSDConfDir + "/README":       "id_provider = ipa\n",
		}, []string{"sss (sssd's id_provider ldap)"}},
		{"winbind and an action", map[string]string{
			sshdrop.NsswitchPath: "passwd: files [NOTFOUND=continue] winbind # AD\n",
		}, []string{"winbind"}},
		{"Google's OS Login", map[string]string{
			sshdrop.NsswitchPath: "Passwd: files cache_oslogin oslogin\n",
		}, []string{"cache_oslogin", "oslogin"}},
		{"a commented line", map[string]string{
			sshdrop.NsswitchPath: "#passwd: ldap\npasswd: files\n",
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := fakesystem.New()
			for p, c := range tt.files {
				f.Files[p] = []byte(c)
			}
			got, err := sshdrop.DirectorySources(f)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
