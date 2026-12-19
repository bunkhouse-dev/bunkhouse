package check

import (
	"fmt"
	"slices"
	"strings"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/load"
)

// accessFile is secrets/access.yaml.
const accessFile = "secrets/access.yaml"

// secretPath is the file of the secret called name.
func secretPath(name string) string { return "secrets/" + name + ".sops.yaml" }

// Secrets makes the checks of one state on secrets/access.yaml and the
// secret files that load does not make as it reads them:
//
//   - Check 2: a secret's name "matches its rule", ^[a-z][a-z0-9-]{0,62}$,
//     in its entry and in the name of its file.
//   - Check 5: "Every reference resolves": each tag: of machines names a
//     file machines/<tag>.yaml, and reader_group a group of groups.yaml. A
//     removed entry stays, and its references are held to the rule too.
//   - Check 11: "Every secret file has an entry in secrets/access.yaml that
//     is not removed".
//   - Follow-up 3: "A secret in secrets/access.yaml with no file yet."
//   - Follow-up 7: "A secret whose tags include both kinds. Root on its
//     delegated machines can read it."
//
// Load makes the rest of check 11 and of the limits of check 15 on secrets:
// the SOPS profile without a key, services and restart, at least one tag,
// and at most 1 MiB a file. The comparisons with the base are AgainstBase's,
// and follow-up 1 is Recipients'.
func Secrets(p *load.Policy) []load.Finding {
	var r report
	ix := newIndex(p)
	entries := map[string]*load.SecretEntry{}
	if a := p.SecretAccess; a != nil {
		for i := range a.Secrets {
			e := &a.Secrets[i]
			entries[e.Name] = e
			secretEntry(&r, p, ix, e)
		}
	}
	files := map[string]bool{}
	for _, f := range p.SecretFiles {
		files[f.Name] = true
		if names.TagHostSecret(f.Name) != nil {
			r.block(2, f.Pos, "the secret name %s, from the file's name, does not match ^[a-z][a-z0-9-]{0,62}$ (a lower-case letter, then up to 62 lower-case letters, digits and \"-\"): rename the file and its entry in %s", load.Quote(f.Name), accessFile)
			continue
		}
		e := entries[f.Name]
		switch {
		case p.SecretAccess == nil && p.Has(accessFile):
			// access.yaml did not load; its own findings say why.
		case e == nil:
			r.block(11, f.Pos, "the secret file has no entry in %s, so no machine may receive it: add the entry with `bunkhouse secret add %s`, or delete the file", accessFile, f.Name)
		case e.Removed:
			r.block(11, f.Pos, "the secret %s is marked removed in %s (%s), and a removed secret has no file: delete the file", load.Quote(f.Name), accessFile, e.Pos)
		}
	}
	if a := p.SecretAccess; a != nil {
		for _, e := range a.Secrets {
			if !e.Removed && !files[e.Name] && !p.Has(secretPath(e.Name)) {
				r.followUp(3, e.Pos, "the secret %s has no file %s yet, so no machine receives it: give its value with `bunkhouse secret set %s` (after `bunkhouse sign`, when its entry is new or changed)", load.Quote(e.Name), secretPath(e.Name), e.Name)
			}
		}
	}
	return r.Findings
}

// secretEntry makes checks 2 and 5 and follow-up 7 on one entry of
// secrets/access.yaml.
func secretEntry(r *report, p *load.Policy, ix index, e *load.SecretEntry) {
	what := "the secret " + load.Quote(e.Name)
	if names.TagHostSecret(e.Name) != nil {
		r.block(2, e.Pos, "%s does not have a valid name: a secret's name matches ^[a-z][a-z0-9-]{0,62}$ (a lower-case letter, then up to 62 lower-case letters, digits and \"-\"). Rename the entry and its file", what)
	}
	kinds := map[string][]string{}
	for _, ref := range e.Machines {
		t := ix.tags[ref.Name]
		if t == nil {
			r.block(5, ref.Pos, "%s names %s, and there is no file machines/%s.yaml%s: name a tag that exists, or add the tag first with %s, or by writing the file", what, load.Quote(ref.String()), ref.Name, didYouMean(ref.Name, tagNames(p)), tagAddHint(ref.Name))
			continue
		}
		if !slices.Contains(kinds[t.Kind], t.Name) {
			kinds[t.Kind] = append(kinds[t.Kind], t.Name)
		}
	}
	if g := e.ReaderGroup; g != nil && ix.groups[g.Name] == nil {
		r.block(5, g.Pos, "%s is read by %s, and there is no such group in groups.yaml or people/idp-groups.yaml%s: name a group that exists, or leave reader_group out so that root alone reads it", what, load.Quote(g.String()), didYouMean(g.Name, groupNames(p)))
	}
	if !e.Removed && len(kinds["protected"]) > 0 && len(kinds["delegated"]) > 0 {
		r.followUp(7, e.Pos, "%s goes to protected tags (%s) and delegated tags (%s): root on the delegated machines follows the unsigned files, so whoever can change those files can read it there. Give it protected tags only, unless that is meant",
			what, strings.Join(kinds["protected"], ", "), strings.Join(kinds["delegated"], ", "))
	}
}

// tagAddHint is the command that makes the tag name; package edit, which
// says the same, imports this one.
func tagAddHint(name string) string {
	return "`bunkhouse tag add " + name + " --delegated|--protected --login REF ...`"
}

func tagNames(p *load.Policy) []string {
	var out []string
	for _, t := range p.Tags {
		out = append(out, t.Name)
	}
	return out
}

func groupNames(p *load.Policy) []string {
	var out []string
	for _, g := range p.Groups {
		out = append(out, g.Name)
	}
	return out
}

// didYouMean returns "; did you mean X?" for the one candidate closest to
// name within two edits, or "".
func didYouMean(name string, candidates []string) string {
	best, bestD := "", 3
	for _, c := range candidates {
		if d := editDistance(name, c); d < bestD {
			best, bestD = c, d
		}
	}
	if best == "" || best == name {
		return ""
	}
	return fmt.Sprintf(" (did you mean %s?)", load.Quote(best))
}

// editDistance is the Levenshtein distance between a and b, in bytes.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}
