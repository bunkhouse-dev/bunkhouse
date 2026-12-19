package setup

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
)

const personAdminKeyUsage = `usage: bunkhouse person admin-key USERNAME --key FILE [options]
       bunkhouse person admin-key USERNAME --remove [options]

Gives the person USERNAME an admin account, USERNAME-admin: it writes the
keys in FILE, a .pub file with one key a line, to
people/admin-keys/USERNAME.pub, with LF line endings whatever FILE has. A
file that is there already gets the keys it lacks. The key types are a
login key's: ssh-ed25519, ecdsa-sha2-nistp256 and their security-key forms.

--remove takes the admin account away: it deletes the file, takes
user:USERNAME out of every tag's standing admins, and deletes the account's
admin dotfiles.

An admin account is signed. When you are an admin, with --sign-key or the
key init set up, the change is signed in the same step, as bunkhouse sign
does. Anyone else's change is proposed unsigned, and the command names the
admins who can sign it. Then it commits the change, and pushes it or opens
a pull request.

An admin account gives no root by itself: it works where a tag names its
owner a standing admin, and where an approval runs (bunkhouse approve).

Options:
`

func personAdminKey(ctx context.Context, env *cli.Env, d deps, args []string) int {
	var o common
	var keyFiles multiFlag
	var remove, yes bool
	var signKey string
	fs := flag.NewFlagSet(env.Prog, flag.ContinueOnError)
	o.define(fs)
	fs.Var(&keyFiles, "key", "a .pub file of the keys the person logs in to their admin account with, one a line; may be repeated")
	fs.BoolVar(&remove, "remove", false, "take the admin account away")
	fs.StringVar(&signKey, "sign-key", "", "your signing key, as ssh-keygen -f takes it, when you are an admin (default: the one init used)")
	fs.BoolVar(&yes, "yes", false, "sign without asking")
	pos, code := parseMixed(env, fs, personAdminKeyUsage, args)
	if pos == nil && code >= 0 {
		return code
	}
	switch {
	case len(pos) != 1:
		return usageFail(env, "give the person's username, once")
	case remove == (len(keyFiles) > 0):
		return usageFail(env, "give the keys with --key FILE, or --remove: one of them")
	}
	username := strings.TrimSuffix(pos[0], names.AdminSuffix)
	var keys []string
	for _, f := range keyFiles {
		lines, err := readKeyFile(f)
		if err != nil {
			return fail(env, err)
		}
		keys = append(keys, lines...)
	}
	ui := newPrompter(env, d)
	w, err := openWorkspace(ctx, d, ui, o.dir, o.org, o.writeOnly)
	if err != nil {
		return fail(env, err)
	}
	src, err := dirsource.Open(w.dir)
	if err != nil {
		return fail(env, err)
	}
	p, _ := load.Load(src)
	src.Close()

	// Who signs: an admin whose key is here.
	key := signKey
	if key == "" {
		k, cleanup, err := w.signKey()
		if err != nil {
			return fail(env, err)
		}
		defer cleanup()
		key = k
	}
	signedBy := ""
	if key != "" {
		line, _, err := readKeyArg(key)
		if err != nil {
			return fail(env, fmt.Errorf("the signing key %s: %v", key, err))
		}
		signedBy = adminOf(p, line)
		if signedBy == "" && signKey != "" {
			return fail(env, fmt.Errorf("the key %s is not an admin's key in admins.yaml, so it cannot sign: leave out --sign-key, and an admin signs the change after you", key))
		}
	}

	now := d.now().UTC().Truncate(time.Second)
	spec := changeSpec{
		command: "person admin-key", slug: "admin-key-" + username, writeOnly: o.writeOnly,
		make: func(src *dirsource.Dir) (*edit.Change, error) {
			var c *edit.Change
			var err error
			if remove {
				c, err = edit.RemoveAdminKeys(src, now, username)
			} else {
				c, err = edit.SetAdminKeys(src, now, username, keys)
			}
			if err != nil {
				return nil, err
			}
			return c, edit.Check(src, c, now)
		},
	}
	signed := false
	if signedBy != "" && !o.writeOnly {
		spec.after = signAfter(ctx, env, d, w, ui, key, yes, &signed)
	}
	if err := w.change(ctx, env, spec); err != nil {
		if errors.Is(err, edit.ErrNothing) {
			ui.Say("Nothing was changed: %v.", strings.TrimPrefix(err.Error(), edit.ErrNothing.Error()+": "))
			return cli.ExitOK
		}
		return fail(env, err)
	}
	w.whoSigns(p, signed, signedBy, o.writeOnly)
	if !remove && !o.writeOnly {
		ui.Say("%s-admin gives no root by itself: it works where a tag names %s a standing admin (bunkhouse tag set TAG --add-standing-admin user:%s), and where an approval runs (bunkhouse approve %s --tag TAG ...).", username, username, username, username)
	}
	return cli.ExitOK
}

// whoSigns says who still signs a change to a signed file that the command
// committed, signed by signedBy when signed: on a pull request, with
// bunkhouse sign --pr, and elsewhere with bunkhouse sign on its branch.
func (w *workspace) whoSigns(p *load.Policy, signed bool, signedBy string, writeOnly bool) {
	var others []string
	quorum := int64(1)
	if p.Admins != nil {
		for _, a := range p.Admins.Admins {
			if a.Name != signedBy {
				others = append(others, a.Name)
			}
		}
		quorum = max(1, p.Admins.Quorum.Privileged.V)
	}
	sign, cosign := "bunkhouse sign", "bunkhouse sign --cosign"
	switch n := prNumber(w.proposal); {
	case n > 0:
		sign, cosign = fmt.Sprintf("bunkhouse sign --pr %d", n), fmt.Sprintf("bunkhouse sign --cosign --pr %d", n)
	case w.proposal != "":
		sign, cosign = sign+" on "+w.proposal, cosign+" on "+w.proposal
	case w.target != "":
		sign, cosign = sign+" on "+w.target, cosign+" on "+w.target
	}
	switch {
	case writeOnly:
		w.ui.Say("An admin's signature is needed: once the files are committed, an admin runs bunkhouse sign on them.")
	case !signed && w.proposal != "":
		w.ui.Say("An admin signs it before it is merged: %s runs %s.", oneOf(others), sign)
	case !signed:
		w.ui.Say("An admin signs it before it is built: %s runs %s.", oneOf(others), sign)
	case quorum > 1:
		w.ui.Say("Signed by %s. It needs %d more admin %s before a build accepts it: %s runs %s.",
			signedBy, quorum-1, plural(int(quorum-1), "signature", "signatures"), oneOf(others), cosign)
	default:
		w.ui.Say("Signed by %s.", signedBy)
	}
}

// pullLink is the end of a pull request's address on GitHub.
var pullLink = regexp.MustCompile(`/pull/([1-9][0-9]*)$`)

// prNumber is the number of the pull request link names, or 0.
func prNumber(link string) int {
	m := pullLink.FindStringSubmatch(link)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}
