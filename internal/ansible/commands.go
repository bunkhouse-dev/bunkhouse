package ansible

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"bunkhouse.io/internal/build/accepted"
	"bunkhouse.io/internal/build/history"
	"bunkhouse.io/internal/build/release"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/signing"
)

// now is the command's clock. Tests replace it.
var now = time.Now

// Commands returns the bunkhouse commands this package owns.
func Commands() []cli.Command {
	return []cli.Command{{
		Name:    "ansible",
		Summary: "Ansible's inventory of the machines, from the accepted policy.",
		Subcommands: []cli.Command{{
			Name:    "inventory",
			Summary: "Print the machines as an Ansible inventory script does: --list or --host NAME.",
			Run:     inventory,
		}},
	}}
}

const usage = `usage: %s [--list | --host NAME] [options]

Prints Ansible's dynamic inventory, made from the accepted policy, in the
form Ansible asks an inventory script for. With --list (the default):

  - a group for each tag, named as the tag without tag:, holding the
    machines with that tag, with the variable bunkhouse_kind, protected or
    delegated;
  - the groups bunkhouse_protected and bunkhouse_delegated, whose children
    are the tags of that kind;
  - for each machine, the variable bunkhouse_tags, its tags without tag:,
    and with --domain, ansible_host.

With --host NAME, the variables of one machine, or {} for a name the
policy does not have.

A machine is listed once an admin has accepted it, and a tag's kind is the
one admins signed: both come from the signed snapshot of the accepted
policy, which is read and checked as bunkhouse build reads it.

Ansible runs an inventory script with --list alone, so give it a script
that adds the other options:

  #!/bin/sh
  exec bunkhouse ansible inventory --dir /path/to/policy "$@"

and run ansible -i that-script ... or ansible-playbook -i that-script ....

Options:
  --list           print the whole inventory (the default)
  --host NAME      print the variables of the machine NAME
  --dir DIR        the policy directory (default: the current directory)
  --history KIND   where the accepted states are: git, dir or auto
                   (default auto: git when DIR is in a Git work tree)
  --rev REV        the accepted policy, with git history (default: the
                   branch origin/HEAD names, such as origin/main; fetch
                   first)
  --anchor ANCHOR  the anchor (default: $BUNKHOUSE_ANCHOR, then the anchor
                   file in the user's configuration directory)
  --domain DOMAIN  give each machine ansible_host NAME.DOMAIN, such as a
                   tailnet's MagicDNS domain
`

type options struct {
	list                                  bool
	host                                  string
	dir, historyKind, rev, anchor, domain string
}

// domainPattern is a DNS domain: labels of letters, digits and hyphens,
// joined by dots.
var domainPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

func parse(env *cli.Env, args []string) (*options, int) {
	o := &options{}
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&o.list, "list", false, "")
	fs.StringVar(&o.host, "host", "", "")
	fs.StringVar(&o.dir, "dir", ".", "")
	fs.StringVar(&o.historyKind, "history", "auto", "")
	fs.StringVar(&o.rev, "rev", "", "")
	fs.StringVar(&o.anchor, "anchor", "", "")
	fs.StringVar(&o.domain, "domain", "", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(env.Stdout, usage, env.Prog)
			return nil, cli.ExitOK
		}
		return nil, usageError(env, err.Error())
	}
	if fs.NArg() > 0 {
		return nil, usageError(env, fmt.Sprintf("unexpected argument %q", fs.Arg(0)))
	}
	hostGiven := false
	fs.Visit(func(f *flag.Flag) { hostGiven = hostGiven || f.Name == "host" })
	if o.list && hostGiven {
		return nil, usageError(env, "--list and --host are two questions; give one")
	}
	if hostGiven && o.host == "" {
		return nil, usageError(env, "--host needs a machine's name")
	}
	if err := accepted.CheckKind(o.historyKind); err != nil {
		return nil, usageError(env, err.Error())
	}
	if o.domain = strings.TrimSuffix(o.domain, "."); o.domain != "" && !domainPattern.MatchString(o.domain) {
		return nil, usageError(env, fmt.Sprintf("--domain %q is not a DNS domain", o.domain))
	}
	return o, -1
}

func usageError(env *cli.Env, msg string) int {
	fmt.Fprintf(env.Stderr, "%s: %s\nRun '%s -h' for the options.\n", env.Prog, msg, env.Prog)
	return cli.ExitUsage
}

func fail(env *cli.Env, err error) int {
	fmt.Fprintf(env.Stderr, "%s: %v\n", env.Prog, err)
	return cli.ExitFailure
}

func inventory(ctx context.Context, env *cli.Env, args []string) int {
	o, code := parse(env, args)
	if o == nil {
		return code
	}
	anchor, err := accepted.Anchor(o.anchor)
	if err != nil {
		return usageError(env, err.Error())
	}
	h, closeHistory, err := accepted.Open(ctx, o.dir, o.historyKind, o.rev)
	if err != nil {
		if errors.Is(err, accepted.ErrNoRev) {
			return usageError(env, err.Error())
		}
		return fail(env, err)
	}
	defer closeHistory()
	p, err := readAccepted(ctx, h, anchor)
	if err != nil {
		return fail(env, err)
	}

	var out []byte
	if o.host != "" {
		out, err = HostVars(p, Options{Domain: o.domain}, o.host)
	} else {
		out, err = List(p, Options{Domain: o.domain})
	}
	if err != nil {
		return fail(env, err)
	}
	if _, err := env.Stdout.Write(out); err != nil {
		return fail(env, err)
	}
	return cli.ExitOK
}

// readAccepted runs the release check on the accepted policy of h, as the build
// does, and takes the machines and tags from its signed snapshot.
func readAccepted(ctx context.Context, h history.History, anchor signing.Anchor) (Policy, error) {
	v, err := release.Check(ctx, h, anchor, now())
	if err != nil {
		return Policy{}, err
	}
	defer v.Close()
	var p Policy
	for _, t := range v.Snapshot.Tags {
		kind := Protected
		if t.Kind == signing.Delegated {
			kind = Delegated
		}
		p.Tags = append(p.Tags, Tag{Name: t.Name, Kind: kind})
	}
	for _, host := range v.Snapshot.Hosts {
		p.Hosts = append(p.Hosts, Host{Name: host.Name, Tags: host.Tags})
	}
	return p, nil
}
