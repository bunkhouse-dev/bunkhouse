// Package version holds the Bunkhouse version string.
//
// Keep it free of imports. The SSH key lookup that sshd runs on every login is
// allowed to link this package, and everything linked in costs start-up time.
package version

// Version is what --version prints. Development builds keep the default. A
// release build sets it at link time:
//
//	go build -ldflags "-X bunkhouse.io/internal/version.Version=1.2.3" ./cmd/...
//
// The linker ignores -X without a word if the name is wrong, so CI builds with
// the flag and checks what --version prints. If this variable moves, change the
// flag in .github/workflows/ci.yml with it.
var Version = "0.1.0-dev"
