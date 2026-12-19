package fence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The fences. Package paths are relative to the module root, and a listed
// package stands for itself and every package below it.
//
// Each is checked on everything a program links, however indirectly, for the
// builds that ship: linux, amd64 and arm64, cgo off, and for the bunkhouse
// command darwin and windows as well. Test files are not linked and are not
// checked.

// Fence 1: the SSH key lookup.
//
// sshd runs bunkhouse-authorized-keys at least twice per login, and a Go
// program initialises every package linked into it before main runs, so
// whatever it links is paid for on every login. It may link the standard
// library and the packages in authorizedKeysMayLink, and nothing else: no
// other Bunkhouse package and no third-party module.
const authorizedKeys = "cmd/bunkhouse-authorized-keys"

var authorizedKeysMayLink = []string{
	"internal/authkeys",
	"internal/version",
}

// Fence 2: the host agent.
//
// bunkhoused runs as root on every enrolled host. It must not link code that
// only the bunkhouse command needs, because that is where the large and
// network-facing dependencies belong: the identity provider clients, YAML and
// the username-function interpreter for the policy repo, and the clients that
// publish bundles. Neither program links the upstream sops library: secret
// files are read and written by internal/sopsfile, which both link.
const agentDaemon = "cmd/bunkhoused"

// cliOnly lists the packages that bunkhoused must not link.
var cliOnly = []string{
	"internal/ansible",    // Ansible's inventory, made from the policy repo
	"internal/author",     // init and sign on the admin's machine; runs ssh-keygen
	"internal/build",      // compiles the policy repo and publishes bundles
	"internal/localfile",  // the admin's private files, on Unix and Windows
	"internal/migrate",    // scan of a machine's existing accounts
	"internal/policy",     // reads and writes the policy repo
	"internal/secrets",    // what the secret commands work with
	"internal/dotfiles",   // what the dotfiles commands work with
	"internal/dirsync",    // the sync job and its backends; holds directory credentials
	"internal/policyhost", // where the policy lives: runs git, calls GitHub's API
	"internal/release",    // Bunkhouse's own releases, for machine add --ssh
	"internal/setup",      // bunkhouse init: sets up the policy repo and its host
	"internal/tailscale",  // Tailscale SSH rules made from the policy repo
	"internal/termfmt",    // terminal wrapping and styling for the CLI
	"internal/textdiff",   // unified diffs for sign and the dotfiles commands
}

// Everything else is shared, and bunkhoused may link it:
//
//   - internal/signing: one implementation of canonical JSON and signature
//     checks for the CLI and the agent.
//   - internal/paths and internal/version.
//   - internal/cli: internal/agent returns its commands as cli.Command
//     values, so the agent links it. It is small and uses the standard library
//     only, and has to stay that way.
//   - internal/agent and the packages below it, and internal/authkeys.
//
// cliOnly is a deny list, so a new package of ours is allowed until it is added
// to it. Add a new CLI-only package to it in the PR that creates the package.
//
// Third-party modules are the other way round. go.mod is shared by every
// program, so a module added for the bunkhouse command could be imported by the
// agent without anyone deciding that it should be. bunkhoused may link a
// third-party module only if its module path is in agentMayLinkModules. Adding
// a line there is the decision, and it is made in a PR that says what the
// module costs the agent in size and start-up time.
var agentMayLinkModules = []string{
	"golang.org/x/crypto", // internal/signing/sshsig: parses admins' security keys and checks their signatures

	// internal/sopsfile/agex25519: the age wrapping of a secret file's data
	// key (owner decision, 2026-12-18). filippo.io/age links filippo.io/hpke
	// for its post-quantum recipients, which the agent never uses, and
	// golang.org/x/sys for chacha20poly1305's CPU checks. With
	// internal/sopsfile linked, bunkhoused grows by about 55 KB on amd64
	// and 17 KB on arm64, and its package initialisers take about 0.1 ms
	// more.
	"filippo.io/age",
	"filippo.io/hpke",
	"golang.org/x/sys",
}

// Fence 3: the bunkhouse command on macOS and Windows.
//
// The release ships the bunkhouse command for macOS and Windows, for the
// admin's own machine, which is never an enrolled host. The host agent's
// code is written for Linux, and the command links it only on Linux
// (cmd/bunkhouse's host_linux.go). Built for darwin or windows, the command
// may link no package under internal/agent except those in
// laptopMayLinkAgent, and it must compile.
const laptopCLI = "cmd/bunkhouse"

// agentTree is the host agent's code.
var agentTree = []string{"internal/agent"}

// laptopMayLinkAgent lists the packages under internal/agent that the command
// links on macOS and Windows on purpose. Each uses the standard library only and is
// written to build anywhere.
var laptopMayLinkAgent = []string{
	"internal/agent/accountview", // the views that the secret and dotfiles commands read on a host
}

// laptopTargets are the macOS and Windows builds that the release ships.
var laptopTargets = []string{"darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64"}

// pkg is the part of `go list -json` output the fences need.
type pkg struct {
	ImportPath string
	Standard   bool // part of the standard library
	DepOnly    bool // not one of the packages asked for, only something they link
	Imports    []string
	Module     *struct{ Path string }
}

// under reports whether the import path is one of the listed packages, or below
// one. The list is relative to module.
func under(importPath, module string, list []string) bool {
	for _, entry := range list {
		full := module + "/" + entry
		if importPath == full || strings.HasPrefix(importPath, full+"/") {
			return true
		}
	}
	return false
}

// violations walks everything root links and returns one message for each
// package that why gives a reason against, with the chain of imports that
// reaches it. why returns "" for a package that is allowed.
// It does not look behind a rejected package, because one message per way in
// is enough, nor behind a standard library package, because those import only
// each other.
func violations(graph map[string]*pkg, root string, why func(*pkg) string) []string {
	if graph[root] == nil {
		return []string{fmt.Sprintf("%s is not among the packages `go list` returned, so its fence checked nothing", root)}
	}
	var found []string
	cameFrom := map[string]string{root: ""}
	queue := []string{root}
	for len(queue) > 0 {
		path := queue[0]
		queue = queue[1:]
		p := graph[path]
		if p == nil {
			found = append(found, fmt.Sprintf("%s imports %s, which `go list` did not describe", cameFrom[path], path))
			continue
		}
		if reason := why(p); path != root && reason != "" {
			chain := []string{path}
			for at := cameFrom[path]; at != ""; at = cameFrom[at] {
				chain = append(chain, at)
			}
			slices.Reverse(chain)
			found = append(found, fmt.Sprintf("%s must not link %s: %s\n\timport chain: %s",
				root, path, reason, strings.Join(chain, " -> ")))
			continue
		}
		if p.Standard {
			continue
		}
		for _, next := range slices.Sorted(slices.Values(p.Imports)) {
			if _, seen := cameFrom[next]; !seen {
				cameFrom[next] = path
				queue = append(queue, next)
			}
		}
	}
	return found
}

func checkAuthorizedKeys(graph map[string]*pkg, module string) []string {
	reason := "it may link only the standard library, " + strings.Join(authorizedKeysMayLink, " and ")
	return violations(graph, module+"/"+authorizedKeys, func(p *pkg) string {
		if !p.Standard && !under(p.ImportPath, module, authorizedKeysMayLink) {
			return reason
		}
		return ""
	})
}

func checkLaptopCLI(graph map[string]*pkg, module string) []string {
	return violations(graph, module+"/"+laptopCLI, func(p *pkg) string {
		if under(p.ImportPath, module, agentTree) && !under(p.ImportPath, module, laptopMayLinkAgent) {
			return "on macOS it may link the host agent's code only in laptopMayLinkAgent"
		}
		return ""
	})
}

func checkAgentDaemon(graph map[string]*pkg, module string) []string {
	return checkAgentDaemonWith(graph, module, agentMayLinkModules)
}

// checkAgentDaemonWith is checkAgentDaemon with the list of allowed third-party
// modules passed in, so the tests can try lists of their own.
func checkAgentDaemonWith(graph map[string]*pkg, module string, mayLinkModules []string) []string {
	return violations(graph, module+"/"+agentDaemon, func(p *pkg) string {
		switch {
		case p.Standard:
			return ""
		case under(p.ImportPath, module, cliOnly):
			return "that package is CLI-only"
		case p.ImportPath == module || strings.HasPrefix(p.ImportPath, module+"/"):
			return ""
		case !slices.Contains(mayLinkModules, moduleOf(p)):
			return "its module, " + moduleOf(p) + ", is not in agentMayLinkModules"
		}
		return ""
	})
}

// moduleOf returns the path of the module a package belongs to. `go list`
// gives it for every package outside the standard library; the made-up graphs
// in the tests leave it out, and then the package stands for its own module.
func moduleOf(p *pkg) string {
	if p.Module != nil {
		return p.Module.Path
	}
	return p.ImportPath
}

// load returns the module path and, by import path, every package that the
// programs matched by pattern link when built for goos on goarch with cgo
// off. pattern is relative to the module root.
func load(t *testing.T, pattern, goos, goarch string) (module string, graph map[string]*pkg) {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", "-json=ImportPath,Standard,DepOnly,Imports,Module", "../../"+pattern)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list for %s/%s: %v\n%s", goos, goarch, err, stderr.String())
	}

	graph = make(map[string]*pkg)
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		p := new(pkg)
		if err := dec.Decode(p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("reading go list output: %v", err)
		}
		graph[p.ImportPath] = p
		if !p.DepOnly && p.Module != nil {
			module = p.Module.Path // one of the programs under cmd/
		}
	}
	if module == "" {
		t.Fatalf("go list for %s/%s returned no program for %s", goos, goarch, pattern)
	}
	return module, graph
}

// needGo skips a test that runs the go command where there is none.
func needGo(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("the fences are read with the go command, and it is not on PATH: %v", err)
	}
}

func TestFences(t *testing.T) {
	needGo(t)
	for _, goarch := range []string{"amd64", "arm64"} {
		t.Run(goarch, func(t *testing.T) {
			t.Parallel()
			module, graph := load(t, "cmd/...", "linux", goarch)
			for _, message := range checkAuthorizedKeys(graph, module) {
				t.Error(message)
			}
			for _, message := range checkAgentDaemon(graph, module) {
				t.Error(message)
			}
		})
	}
}

// Fence 3, for each macOS and Windows build: what the command links, and
// that it compiles. go vet compiles every package the command links for the target,
// and checks the command's own code and tests, without linking a binary.
func TestLaptopCLI(t *testing.T) {
	needGo(t)
	for _, target := range laptopTargets {
		goos, goarch, _ := strings.Cut(target, "/")
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			module, graph := load(t, laptopCLI, goos, goarch)
			for _, message := range checkLaptopCLI(graph, module) {
				t.Error(message)
			}
			cmd := exec.Command("go", "vet", "../../"+laptopCLI)
			cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%s does not build for %s: go vet: %v\n%s", laptopCLI, target, err, out)
			}
		})
	}
}

// A fence that names a package which is not there checks nothing. This fails
// when a package or program is renamed or removed without the lists above
// being changed with it.
func TestFencedPackagesExist(t *testing.T) {
	listed := slices.Concat([]string{authorizedKeys, agentDaemon, laptopCLI}, authorizedKeysMayLink, cliOnly, agentTree, laptopMayLinkAgent)
	for _, dir := range listed {
		entries, err := filepath.Glob(filepath.Join("..", "..", filepath.FromSlash(dir), "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) == 0 {
			t.Errorf("%s is named in a fence but holds no Go package", dir)
		}
	}
}

// The checks themselves, on made-up import graphs.
func TestViolations(t *testing.T) {
	const m = "example.test/bunkhouse"
	std := func(path string, imports ...string) *pkg {
		return &pkg{ImportPath: path, Standard: true, Imports: imports}
	}
	ours := func(path string, imports ...string) *pkg {
		return &pkg{ImportPath: m + "/" + path, Imports: imports}
	}
	other := func(path string, imports ...string) *pkg {
		return &pkg{ImportPath: path, Imports: imports}
	}
	inModule := func(module, path string, imports ...string) *pkg {
		return &pkg{ImportPath: path, Imports: imports, Module: &struct{ Path string }{module}}
	}
	withModules := func(mayLink ...string) func(map[string]*pkg, string) []string {
		return func(graph map[string]*pkg, module string) []string {
			return checkAgentDaemonWith(graph, module, mayLink)
		}
	}
	graphOf := func(pkgs ...*pkg) map[string]*pkg {
		graph := make(map[string]*pkg)
		for _, p := range pkgs {
			graph[p.ImportPath] = p
		}
		return graph
	}
	keysWhy := "it may link only the standard library, internal/authkeys and internal/version"
	laptopWhy := "on macOS it may link the host agent's code only in laptopMayLinkAgent"

	tests := []struct {
		name  string
		check func(map[string]*pkg, string) []string
		graph map[string]*pkg
		want  []string
	}{
		{
			name:  "key lookup: the allowed packages and the standard library",
			check: checkAuthorizedKeys,
			graph: graphOf(
				ours(authorizedKeys, "os", m+"/internal/authkeys"),
				ours("internal/authkeys", "io", m+"/internal/version", m+"/internal/authkeys/keyfile"),
				ours("internal/authkeys/keyfile", "os"),
				ours("internal/version"),
				std("os", "io"), std("io"),
			),
		},
		{
			name:  "key lookup: another Bunkhouse package, directly",
			check: checkAuthorizedKeys,
			graph: graphOf(
				ours(authorizedKeys, "os", m+"/internal/cli"),
				ours("internal/cli", "fmt"),
				std("os"), std("fmt"),
			),
			want: []string{
				m + "/cmd/bunkhouse-authorized-keys must not link " + m + "/internal/cli: " + keysWhy +
					"\n\timport chain: " + m + "/cmd/bunkhouse-authorized-keys -> " + m + "/internal/cli",
			},
		},
		{
			name:  "key lookup: a third-party module, through an allowed package",
			check: checkAuthorizedKeys,
			graph: graphOf(
				ours(authorizedKeys, m+"/internal/authkeys"),
				ours("internal/authkeys", "example.test/yaml"),
				other("example.test/yaml", "example.test/yaml/internal"),
				other("example.test/yaml/internal"),
			),
			want: []string{
				m + "/cmd/bunkhouse-authorized-keys must not link example.test/yaml: " + keysWhy +
					"\n\timport chain: " + m + "/cmd/bunkhouse-authorized-keys -> " + m + "/internal/authkeys -> example.test/yaml",
			},
		},
		{
			name:  "key lookup: a package whose name only starts like an allowed one",
			check: checkAuthorizedKeys,
			graph: graphOf(
				ours(authorizedKeys, m+"/internal/versioning"),
				ours("internal/versioning"),
			),
			want: []string{
				m + "/cmd/bunkhouse-authorized-keys must not link " + m + "/internal/versioning: " + keysWhy +
					"\n\timport chain: " + m + "/cmd/bunkhouse-authorized-keys -> " + m + "/internal/versioning",
			},
		},
		{
			name:  "agent: shared packages and a listed third-party module",
			check: withModules("example.test/age"),
			graph: graphOf(
				ours(agentDaemon, "os", m+"/internal/agent/core", m+"/internal/version"),
				ours("internal/agent/core", m+"/internal/signing", m+"/internal/paths", "example.test/age"),
				ours("internal/signing", m+"/internal/cli"),
				ours("internal/cli", "fmt"),
				ours("internal/paths"), ours("internal/version"),
				other("example.test/age"),
				std("os"), std("fmt"),
			),
		},
		{
			name:  "agent: a third-party module that is not listed, reached indirectly",
			check: withModules("example.test/age"),
			graph: graphOf(
				ours(agentDaemon, m+"/internal/agent/core"),
				ours("internal/agent/core", "example.test/age", "example.test/sops/decrypt"),
				other("example.test/age"),
				inModule("example.test/sops", "example.test/sops/decrypt", "example.test/cloud"),
				other("example.test/cloud"),
			),
			want: []string{
				m + "/cmd/bunkhoused must not link example.test/sops/decrypt: its module, example.test/sops, is not in agentMayLinkModules" +
					"\n\timport chain: " + m + "/cmd/bunkhoused -> " + m + "/internal/agent/core -> example.test/sops/decrypt",
			},
		},
		{
			name:  "agent: a third-party module that agentMayLinkModules does not list is refused",
			check: checkAgentDaemon,
			graph: graphOf(
				ours(agentDaemon, "os", "example.test/age"),
				other("example.test/age"),
				std("os"),
			),
			want: []string{
				m + "/cmd/bunkhoused must not link example.test/age: its module, example.test/age, is not in agentMayLinkModules" +
					"\n\timport chain: " + m + "/cmd/bunkhoused -> example.test/age",
			},
		},
		{
			name:  "agent: a CLI-only package, reached indirectly",
			check: checkAgentDaemon,
			graph: graphOf(
				ours(agentDaemon, m+"/internal/agent/core"),
				ours("internal/agent/core", m+"/internal/signing"),
				ours("internal/signing", m+"/internal/policy"),
				ours("internal/policy", "example.test/yaml"),
				other("example.test/yaml"),
			),
			want: []string{
				m + "/cmd/bunkhoused must not link " + m + "/internal/policy: that package is CLI-only" +
					"\n\timport chain: " + m + "/cmd/bunkhoused -> " + m + "/internal/agent/core -> " +
					m + "/internal/signing -> " + m + "/internal/policy",
			},
		},
		{
			name:  "agent: a package below a CLI-only one, and two violations at once",
			check: checkAgentDaemon,
			graph: graphOf(
				ours(agentDaemon, m+"/internal/dirsync/google", m+"/internal/secrets"),
				ours("internal/dirsync/google"),
				ours("internal/secrets"),
			),
			want: []string{
				m + "/cmd/bunkhoused must not link " + m + "/internal/dirsync/google: that package is CLI-only" +
					"\n\timport chain: " + m + "/cmd/bunkhoused -> " + m + "/internal/dirsync/google",
				m + "/cmd/bunkhoused must not link " + m + "/internal/secrets: that package is CLI-only" +
					"\n\timport chain: " + m + "/cmd/bunkhoused -> " + m + "/internal/secrets",
			},
		},
		{
			name:  "agent: a package whose name only starts like a CLI-only one",
			check: checkAgentDaemon,
			graph: graphOf(
				ours(agentDaemon, m+"/internal/dirsyncer", m+"/internal/buildinfo"),
				ours("internal/dirsyncer"), ours("internal/buildinfo"),
			),
		},
		{
			name:  "agent: a CLI-only path in another module is judged as a third-party module",
			check: withModules("example.test/other"),
			graph: graphOf(
				ours(agentDaemon, "example.test/other/internal/dirsync"),
				inModule("example.test/other", "example.test/other/internal/dirsync"),
			),
		},
		{
			name:  "laptop: the agent's portable packages and the rest of the module",
			check: checkLaptopCLI,
			graph: graphOf(
				ours(laptopCLI, m+"/internal/setup", m+"/internal/agentry"),
				ours("internal/setup", m+"/internal/agent/accountview", "example.test/yaml"),
				ours("internal/agent/accountview", "os"),
				ours("internal/agentry"),
				other("example.test/yaml"),
				std("os"),
			),
		},
		{
			name:  "laptop: the agent, and a package below it reached another way",
			check: checkLaptopCLI,
			graph: graphOf(
				ours(laptopCLI, m+"/internal/agent", m+"/internal/dotfiles"),
				ours("internal/agent", m+"/internal/agent/daemon"),
				ours("internal/agent/daemon"),
				ours("internal/dotfiles", m+"/internal/agent/nofollow"),
				ours("internal/agent/nofollow"),
			),
			want: []string{
				m + "/cmd/bunkhouse must not link " + m + "/internal/agent: " + laptopWhy +
					"\n\timport chain: " + m + "/cmd/bunkhouse -> " + m + "/internal/agent",
				m + "/cmd/bunkhouse must not link " + m + "/internal/agent/nofollow: " + laptopWhy +
					"\n\timport chain: " + m + "/cmd/bunkhouse -> " + m + "/internal/dotfiles -> " + m + "/internal/agent/nofollow",
			},
		},
		{
			name:  "a program that is missing checks nothing, which is a failure",
			check: checkAgentDaemon,
			graph: graphOf(ours("cmd/bunkhouse")),
			want: []string{
				m + "/cmd/bunkhoused is not among the packages `go list` returned, so its fence checked nothing",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.check(tt.graph, m)
			if !slices.Equal(got, tt.want) {
				t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}
		})
	}
}
