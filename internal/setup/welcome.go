package setup

import (
	"context"
	"flag"
	"fmt"
	"strings"

	"bunkhouse.io/internal/cli"
)

// sshGuide is the page that sets up SSH on a person's computer, which the
// welcome note links to.
const sshGuide = "https://bunkhouse.io/docs/ssh-setup/"

const personWelcomeUsage = `usage: bunkhouse person welcome USERNAME [options]

Prints the note to send a person so that they can log in: their username,
the machines they may log in to under the accepted policy, as bunkhouse
access --person shows them, how to log in, entries for their SSH config,
as bunkhouse ssh-config writes them with the usual key names, and a link
to the guide that sets up SSH on their computer. bunkhouse person add
prints the same note on a terminal, for the policy as its change leaves it.

For a person who may log in nowhere yet, it says so instead, with each
tag's login, which decides who logs in.

Options:
`

func personWelcome(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var dir, org string
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	fs.StringVar(&dir, "dir", "", "the policy directory (default: the current directory when it is one, or the one init set up)")
	fs.StringVar(&org, "org", "", "the organisation, when init set up more than one on this machine")
	pos, code := parseMixed(env, fs, personWelcomeUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	if len(pos) != 1 {
		return usageFail(env, "give one username")
	}
	src, from, err := openAccepted(ctx, env, d, dir, org)
	if err != nil {
		return fail(env, err)
	}
	r, err := gatherAccess(src, d.now())
	if err != nil {
		return fail(env, fmt.Errorf("the accepted policy (%s): %w", from, err))
	}
	text, _, err := welcome(r, pos[0])
	if err != nil {
		return fail(env, err)
	}
	fmt.Fprint(env.Stdout, text)
	return cli.ExitOK
}

// welcome is the note to send username, in plain text, and true; or, for
// a person who may log in nowhere, what says so and what would let them
// in, and false.
func welcome(r *accessReport, username string) (string, bool, error) {
	account, ok := r.accounts[username]
	switch {
	case ok && account.Service:
		return "", false, fmt.Errorf("%s is a service account: the welcome note is for people", username)
	case ok && !account.Active():
		return "", false, fmt.Errorf("%s is removed, and logs in nowhere", username)
	}
	a, err := r.sshAccess(username)
	if err != nil {
		return "", false, err
	}
	if len(a.login) == 0 && len(a.admin) == 0 {
		return nowhere(r, username), false, nil
	}
	var t accessText
	t.para(fmt.Sprintf("Hello %s,", account.Name))
	t.blank()
	if len(a.login) > 0 {
		t.para(fmt.Sprintf("You have an account on our machines. Your username is %s, and you can log in to %s:", username, listed(a.login)))
		t.blank()
		t.b.WriteString("    ssh " + username + "@" + a.login[0] + "\n")
		t.blank()
		t.para(fmt.Sprintf("Add this to ~/.ssh/config on your computer ($HOME\\.ssh\\config on Windows), and ssh %s is enough:", a.login[0]))
	} else {
		t.para(fmt.Sprintf("You have an admin account on our machines, %s, with root on %s:", a.adminAccount, listed(a.admin)))
		t.blank()
		t.b.WriteString("    ssh " + a.adminAccount + "@" + a.admin[0] + "\n")
		t.blank()
		t.para("Add this to ~/.ssh/config on your computer ($HOME\\.ssh\\config on Windows), so that your admin key logs in to it:")
	}
	t.b.WriteString(a.entries(sshKeys{login: defaultLoginKey, admin: defaultAdminKey}))
	t.blank()
	t.para("Setting up SSH on your computer, on macOS, Linux or Windows:")
	t.para(sshGuide)
	return t.b.String(), true, nil
}

// nowhere says that username may log in to no machine, and names the
// login of each tag that has machines a normal account logs in to.
func nowhere(r *accessReport, username string) string {
	var t accessText
	var tags []accessTag
	for _, tag := range r.Tags {
		if len(tag.Machines) > 0 && !tag.AdminOnly {
			tags = append(tags, tag)
		}
	}
	if len(tags) == 0 {
		t.para(fmt.Sprintf("%s may log in to no machine yet, and no machine has a tag that lets a normal account log in. Once one does, bunkhouse person welcome %s prints a note to send them.", username, username))
		return t.b.String()
	}
	t.para(fmt.Sprintf("%s may log in to no machine yet, so there is no note to send. A tag's login says who logs in to its machines:", username))
	for _, tag := range tags {
		t.field("tag:"+tag.Name, nameList(r.logins[tag.Name], "nobody"))
	}
	t.blank()
	t.para(fmt.Sprintf("Add %s to one of those groups (bunkhouse group set GROUP --add-member user:%s) or to a tag's login (bunkhouse tag set TAG --add-login user:%s). Once that is accepted, bunkhouse person welcome %s prints the note.", username, username, username, username))
	return t.b.String()
}

// welcomeAfterAdd says what person add says about the note, from r, the
// policy as its change leaves it: on a terminal the note itself, and
// otherwise how to print it.
func welcomeAfterAdd(ui *prompter, terminal bool, r *accessReport, username string) {
	if !terminal {
		ui.Say("bunkhouse person welcome %s prints a note to send %s, once the change is accepted.", username, username)
		return
	}
	text, note, err := welcome(r, username)
	if err != nil {
		return
	}
	var t accessText
	t.blank()
	if note {
		t.para(fmt.Sprintf("Send %s this note once the change is accepted; bunkhouse person welcome %s prints it again.", username, username))
		t.blank()
	}
	ui.Say("%s", strings.TrimSuffix(t.b.String()+text, "\n"))
}
