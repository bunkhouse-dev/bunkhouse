// Package load reads a state of the policy directory into typed values, by
// the rules of C1 (docs/contracts/C1-policy-repo.md).
//
// Load walks the tree through a source.Source, so that a plain directory, a
// Git commit or the hosted service can each be the state. It reads the files
// that the first logins need:
//
//	admins.yaml
//	retired-ids
//	groups.yaml
//	people/people.yaml
//	people/service-accounts.yaml
//	people/extras.yaml
//	people/keys/<username>.pub and .age
//	machines/<tag>.yaml
//	machines/enrolled.yaml
//	people/admin-keys/<username>.pub
//	approvals/<approval_id>.json
//	approvals/revoked
//
// For each it applies the YAML profile (package yamlprofile) or the rules of
// line files, the types of every field, and the rules of the file's section
// in C1 that need that file alone. Each problem is a Finding of check 1,
// "Every file parses under the rules above", at its line and column, or of
// check 5 for a reference with the wrong prefix. The rules across files are
// in package check.
//
// A ticket file that does not parse, is not in its fixed form or is not
// named after its approval_id is a finding of check 14.
//
// It also reads secrets/access.yaml under its value rules and fixed form,
// each secret file under the SOPS profile as far as it can be checked
// without a key, and the three trees of dotfiles (dotfiles/,
// people/dotfiles/<username>/ and people/admin-dotfiles/<username>/) as
// paths, modes and bytes, each file no further than its size limit (check
// 15; check 11 for a secret file). The rules across files for them are in
// package check.
//
// It reads sync.yaml under its rules, people/idp-groups.yaml under its rules
// and fixed form (its groups join those of groups.yaml, marked Mirrored),
// and keeps the bytes of usernames.go for check 7.
//
// admins.chain.json and privileged.sig.json are the signed objects of C2;
// they must exist and be regular files, and are not read here.
//
// Where C1 leaves a rule open, this package takes the stricter reading and
// says so where it does it.
//
// It is CLI-only, like everything under internal/policy.
package load
