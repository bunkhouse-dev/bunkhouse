// Package policyhost is where the policy lives: the place that holds the
// accepted policy, guards who may change it, and runs the job that builds
// and publishes the bundle. C1, Conventions: "A policy directory is often
// held in Git, where the accepted policy is the main branch and a proposed
// change is a branch".
//
// Where that is, is a team's choice, so Host is a small interface and each
// place is a backend in its own package below this one: localgit for a Git
// repository on the admin's machine only, and github for a private GitHub
// repository with its build job. Another Git host is one more package.
//
// The practical guide's "Before the first machine" is what a backend sets
// up: a private repository whose main branch takes a reviewed merge, one job
// that holds the bundle key and runs where code from pull requests never
// runs, and a place machines fetch the bundle from, each with access of its
// own that can be taken away alone. What a backend cannot set up through its
// host's API it says, in plain words, through the UI.
//
// It is CLI-only: the host agent must not link it (internal/fence).
package policyhost

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"bunkhouse.io/internal/build/location"
)

// ErrNoBuildJob is returned by a host that runs no build job, where the
// bundle key is kept by whoever runs bunkhouse build.
var ErrNoBuildJob = errors.New("the policy's host runs no build job: store the bundle key where the job that runs bunkhouse build reads it")

// UI is how a backend talks to the person who runs init.
type UI interface {
	// Say writes a line or more for the person to read.
	Say(format string, args ...any)

	// Confirm asks a yes or no question. def is the answer to an empty
	// line.
	Confirm(prompt string, def bool) (bool, error)
}

// Settings are the choices init made that a backend carries out.
type Settings struct {
	// Branch is the default branch: the accepted policy.
	Branch string

	// Approvals is how many approvals a merge needs.
	Approvals int

	// Mergers are the accounts on the host who may merge.
	Mergers []string

	// CodeOwners are the admins' accounts on the host, who review changes
	// to the signed files and admins.yaml.
	CodeOwners []string

	// BunkhouseVersion is the release of bunkhouse the jobs install.
	BunkhouseVersion string

	// Directory is the identity provider the sync job reads, "google" or
	// "microsoft", or "" for none. With one, the host runs the sync job
	// (C1, "sync.yaml"), and the job may commit to Branch and nothing else.
	Directory string
}

// Remote is where the local repository pushes the policy.
type Remote struct {
	// URL is the Git URL.
	URL string

	// Env is added to git's environment to authenticate. It may hold a
	// secret: never print it.
	Env []string
}

// Publishing is where the build job publishes the bundle and how machines
// read it.
type Publishing struct {
	// Location is what bunkhouse build --publish takes.
	Location string

	// FetchURL is where a machine fetches the bundle: what bunkhoused
	// enroll -bundle takes.
	FetchURL string
}

// Machine is a host as machines/enrolled.yaml in the accepted policy lists
// it: its name and the fetch key it reads the bundle with, or "" for none.
type Machine struct {
	Name, FetchKey string
}

// Want is what the host should hold beside what init set up: the anchor
// configured, or "", and the machines of the accepted policy.
type Want struct {
	Anchor   string
	Machines []Machine

	// MachinesRead says that Machines are the accepted policy's. Without
	// it, as when the working copy is gone or the default branch is not
	// on the host yet, the machines are not known, and no machine's access
	// is judged missing or extra: an empty list would take every
	// machine's away.
	MachinesRead bool

	// Leaving are the machines of Machines, by name, that a proposal open
	// on the host removes: machine remove took their access away at once,
	// and it is not given back while the removal waits.
	Leaving []string
}

// Proposal is one proposed change open on the host.
type Proposal struct {
	// Branch is its branch in the policy repository.
	Branch string

	// Title is its title, and Link where a person reads it; either may be
	// "" on a host that keeps none.
	Title, Link string

	// Number is the host's number for it, which PullRequest takes, or 0 on
	// a host that numbers none.
	Number int
}

// ErrNoPullRequests is returned by PullRequest on a host that has no pull
// requests: a change there is signed in a working copy of its branch.
var ErrNoPullRequests = errors.New("the policy's host has no pull requests")

// PullRequest is one proposed change as the host keeps it, found by its
// number.
type PullRequest struct {
	Number      int
	Title, Link string

	// Branch is the branch it proposes, and Head the commit that branch
	// is at as the host answered.
	Branch, Head string

	// Base is the branch it would be merged into.
	Base string

	// Open is false once it is closed, and Merged true once it is merged.
	Open, Merged bool

	// Fork is set when Branch is in another repository than the policy's,
	// and HeadRepo names that repository, or is "" when it is gone.
	Fork     bool
	HeadRepo string
}

// A Drift is one way the host differs from what init set up.
type Drift struct {
	// ID names the kind of drift, for Repair and for tests.
	ID string

	// Problem says in plain words what is wrong.
	Problem string

	// Fix says what Repair does, or what a person has to do when Repair
	// cannot.
	Fix string

	// Repairable is whether Repair can fix it.
	Repairable bool

	// Warning marks a drift that needs attention but is not wrong yet,
	// such as a token that expires soon.
	Warning bool
}

// Host is one place where the policy lives.
type Host interface {
	// String names the place for messages. It holds no secret.
	String() string

	// Plan says, a line each, what Prepare and Finish will set up, for the
	// summary init shows before it creates anything.
	Plan() []string

	// Preflight checks, before anything is created, that everything can
	// be: access, the plan of the account, the visibility of repositories
	// that exist already.
	Preflight(ctx context.Context, ui UI) error

	// Prepare sets up everything that must exist before the first push:
	// the repositories, the build job's environment and its secrets,
	// among them the bundle key. It may ask the person for what the host
	// cannot make itself. Running it again changes nothing that is right.
	// It returns where the bundle is published, or nil when the host has
	// no build job.
	Prepare(ctx context.Context, ui UI, bundleKey ed25519.PrivateKey) (*Publishing, error)

	// SetBundleKey stores key as the bundle key the build job signs with,
	// in place of the one it holds, as Prepare stores the first. A host
	// without a build job returns ErrNoBuildJob.
	SetBundleKey(ctx context.Context, key ed25519.PrivateKey) error

	// Files are what the host adds to the first commit, by slash path:
	// workflows and the like.
	Files() map[string][]byte

	// Remote is where the local repository pushes, or nil when the policy
	// lives only in the local repository.
	Remote() *Remote

	// Finish runs once the first commit is pushed: the protections that
	// would have refused that push, the anchor, the first build. anchor
	// is empty while the first record waits for co-signers.
	Finish(ctx context.Context, ui UI, anchor string) error

	// Inspect reads the host again and returns every way it differs from
	// what Prepare and Finish set up, and from want, judged at now.
	Inspect(ctx context.Context, want Want, now time.Time) ([]Drift, error)

	// Repair fixes the drifts given that are repairable.
	Repair(ctx context.Context, ui UI, drifts []Drift, want Want) error

	// Reviewed reports whether a change reaches the default branch only
	// through review on the host. When it does, the day-to-day commands
	// commit on a branch of their own and Propose it; when it does not,
	// they commit to the default branch.
	Reviewed() bool

	// Propose asks for branch, which is pushed already, to be merged into
	// the default branch: on GitHub it opens a pull request, or finds the
	// one that is open for branch. It returns a link a person can follow,
	// or "" when the host has nowhere to show one.
	Propose(ctx context.Context, branch, title, body string) (string, error)

	// Proposals are the proposals open on the host into the default
	// branch, from the policy repository itself; none on a host that has
	// nowhere to propose.
	Proposals(ctx context.Context) ([]Proposal, error)

	// PullRequest is the proposal number, whatever its state: an admin
	// signs it with bunkhouse sign --pr. A host without pull requests
	// returns ErrNoPullRequests.
	PullRequest(ctx context.Context, number int) (*PullRequest, error)

	// Decline closes the proposal number without merging it, and leaves
	// comment on it for its author: an admin turns a request down with
	// bunkhouse approve --deny. A host without pull requests returns
	// ErrNoPullRequests.
	Decline(ctx context.Context, number int, comment string) error

	// Bundle is where the build job publishes the bundle, opened with the
	// person's own access to read what it published (C2, Publishing). It
	// is for reading: what the build job publishes, only the build job
	// writes. A host without a build job returns ErrNoBuildJob.
	Bundle(ctx context.Context) (location.Location, error)

	// RegisterMachine gives the machine name the access it fetches the
	// bundle with, by fetchKey, the key its entry carries; an empty key
	// asks for nothing. Access is matched by the key itself, never by the
	// name it was given under. Registering a machine again with the same
	// key changes nothing. previous is the key the machine's entry carried
	// before, when it is enrolled again with another: its access is taken
	// away, once the new key's is given. A key that another machine has is
	// refused. Access under the machine's name by any other key is left
	// alone, since nothing says whose it is, and returned as stale, a line
	// each for a person: Inspect reports it as no machine's.
	//
	// UnregisterMachine takes the access of fetchKey away when the machine
	// name is removed, as Inspect finds it: by the key. A host where
	// machines fetch without a key of their own does nothing.
	RegisterMachine(ctx context.Context, name, fetchKey, previous string) (stale []string, err error)
	UnregisterMachine(ctx context.Context, name, fetchKey string) error
}
