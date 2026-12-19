package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/author"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policyhost/localgit"
	"bunkhouse.io/internal/signing"
)

// The starter kind of machine init offers, and the group it is for.
const (
	starterTag   = "dev"
	starterGroup = "team"
)

// starterLater is how to make the starter kind by hand, once init is done.
const starterLater = "bunkhouse group add " + starterGroup + " --member user:NAME, then bunkhouse tag add " + starterTag + " --delegated --login group:" + starterGroup + " --sudo group:" + starterGroup

// offerStarter asks, once the organisation is started, whether to make a
// first kind of machine, so that the first machine needs no YAML: the
// delegated tag dev, where the group team logs in and has sudo. init makes
// no group of its own, so team is made too, with the first admin in it when
// init added them as a person (person, or "" when it did not). With --yes
// it is made unless --no-starter-tag is given. The tag's kind is signed, so
// the change is signed here with init's key, against the commits init just
// made, and committed on its own; init pushes it with the rest.
//
// It is never offered for an organisation init did not just start, and
// it is skipped, with the commands that do it later, where it cannot be
// signed now: a policy directory outside Git, and a first admins record
// that waits for other admins' signatures. Nothing here stops init: a
// starter that fails is reported, with the same commands.
func offerStarter(ctx context.Context, env *cli.Env, d deps, o *options, ui *prompter, p *plan, repo *localgit.Repo, anchor *signing.Anchor, person string, now time.Time) {
	if o.noStarterTag {
		return
	}
	switch {
	case repo == nil:
		ui.Say("\nNo starter kind of machine: the policy directory is not in Git, so init cannot sign one here. To make one: %s, then bunkhouse sign.", starterLater)
		return
	case anchor == nil:
		ui.Say("\nNo starter kind of machine yet: the first admins record waits for the other admins' signatures. Once they have co-signed: %s.", starterLater)
		return
	}
	if !o.yes {
		ok, err := ui.Confirm("\nMake a `"+starterTag+"` machine kind where the team can log in and use sudo?", true)
		if err != nil || !ok {
			ui.Say("No starter kind of machine. bunkhouse tag add NAME --delegated or --protected makes one.")
			return
		}
	}
	if err := makeStarter(ctx, env, d, ui, p, repo, person, now); err != nil {
		ui.Say("\nThe starter kind of machine was not made (%v). To make it: %s.", err, starterLater)
	}
}

// makeStarter writes the group and the tag, signs them and commits them.
func makeStarter(ctx context.Context, env *cli.Env, d deps, ui *prompter, p *plan, repo *localgit.Repo, person string, now time.Time) error {
	src, err := dirsource.Open(p.dir)
	if err != nil {
		return err
	}
	defer src.Close()
	pol, _ := load.Load(src)
	if len(pol.Tags) > 0 || pol.Has(edit.TagFile(starterTag)) {
		return errors.New("the policy has a tag already")
	}
	var members []string
	if person != "" {
		members = []string{"user:" + person}
	}
	group, err := edit.AddGroup(src, now, starterGroup, members)
	if err != nil {
		return err
	}
	tag, err := edit.AddTag(edit.With(src, group), now, edit.NewTag{
		Name: starterTag, Kind: "delegated",
		Login: []string{"group:" + starterGroup}, Sudo: []string{"group:" + starterGroup},
	})
	if err != nil {
		return err
	}
	c := &edit.Change{Files: maps.Clone(group.Files)}
	maps.Copy(c.Files, tag.Files)
	if err := edit.CheckBeforeSigning(src, c, now); err != nil {
		return err
	}
	written := c.Paths()
	undo := func() { repo.Discard(ctx, written) }
	for _, path := range written {
		if err := writeIn(p.dir, path, c.Files[path]); err != nil {
			undo()
			return err
		}
	}
	finisher := &collect{}
	req := author.SignRequest{Dir: p.dir, BaseRef: p.branch, Key: p.signWith, Yes: true, Finisher: finisher}
	if d.signer != nil {
		s, err := d.signer(p.signWith)
		if err != nil {
			undo()
			return err
		}
		req.Signer = s
	}
	// What is signed is what init wrote, so sign's review and the anchor
	// of the change are kept out of init's account, which gives the
	// organisation's anchor; they are shown only if signing fails.
	var out bytes.Buffer
	quiet := &cli.Env{Prog: env.Prog, Stdin: env.Stdin, Stdout: &out, Stderr: &out}
	if code := author.SignChange(ctx, quiet, req); code != cli.ExitOK {
		// What sign may have written goes back to the last commit too.
		repo.Discard(ctx, append(written, "privileged.sig.json", "admins.chain.json"))
		fmt.Fprint(env.Stderr, out.String())
		return errors.New("it was not signed")
	}
	for _, f := range finisher.files {
		if !slices.Contains(written, f) {
			written = append(written, f)
		}
	}
	msg := "Add the delegated tag " + starterTag + " and the group " + starterGroup + "\n\nWritten by bunkhouse init.\n\n[skip ci]"
	if err := repo.Commit(ctx, written, msg); err != nil {
		undo()
		return err
	}
	who := "empty for now: once the sync job has mirrored your directory's groups, bunkhouse group set " + starterGroup + " --add-member group:NAME puts one in it"
	if person != "" {
		who = "with you as its member: bunkhouse group set " + starterGroup + " --add-member user:NAME adds the others"
	}
	ui.Say("\nMade the kind of machine %s, delegated: everyone in group:%s logs in there and has sudo (%s, signed with your key). init makes no group of its own, so it made the group %s, %s (%s).",
		starterTag, starterGroup, edit.TagFile(starterTag), starterGroup, who, strings.Join([]string{edit.GroupsFile, edit.RetiredFile}, ", "))
	ui.Say("Add a machine with bunkhouse machine add --tags %s. Make another kind with bunkhouse tag add NAME --delegated or --protected.", starterTag)
	return nil
}
