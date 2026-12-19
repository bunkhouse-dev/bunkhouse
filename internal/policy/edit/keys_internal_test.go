package edit

import "testing"

// dropGitHubKeys takes out only a line that holds a dropped key with the
// comment github: of that key's handle, and keeps every other byte.
func TestDropGitHubKeys(t *testing.T) {
	const (
		x = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
		y = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINIzYz2VJOhMcdb+Res4NviRkUjkpfwiNMyeZJTsDxHC"
	)
	data := "# mine\n\n" + x + " github:sarah\n" + y + " github:other\n" + x + "\n"
	got, dropped := dropGitHubKeys([]byte(data), []GitHubKey{{Key: x, Handle: "sarah"}, {Key: y, Handle: "sarah"}})
	if want := "# mine\n\n" + y + " github:other\n" + x + "\n"; !dropped || string(got) != want {
		t.Errorf("got %v\n%s\nwant\n%s", dropped, got, want)
	}
	if got, dropped := dropGitHubKeys([]byte(y+" laptop"), []GitHubKey{{Key: y, Handle: "sarah"}}); dropped || string(got) != y+" laptop" {
		t.Errorf("an unmarked line: %v %q", dropped, got)
	}
}
