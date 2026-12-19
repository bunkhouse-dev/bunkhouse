package load

import (
	"bytes"
	"errors"
	"slices"

	"bunkhouse.io/internal/policy/source"
)

// Load reads a state of the policy directory into typed values. It walks the
// tree by C1's "The tree", reads each file it supports under that file's
// section of C1, and returns what it read with a finding for every way the
// state breaks those rules. The findings are sorted by place.
//
// The rules that tie files together (names, IDs, references, tags, limits)
// are not made here; package check makes them on the Policy returned.
//
// admins.chain.json and privileged.sig.json must exist and be regular files;
// their content is C2's and is not read here.
func Load(src source.Source) (*Policy, []Finding) {
	r := &Report{}
	p := &Policy{}
	files := walk(src, r)
	for _, fl := range files {
		p.Files = append(p.Files, fl.path)
		if fl.role == roleAdminKeys {
			// The file's existence registers the account, whether or not
			// it loads.
			p.AdminKeyFiles = append(p.AdminKeyFiles, fl.name)
		}
		if fl.role == roleChain || fl.role == roleSnapshot {
			continue
		}
		if fl.dir {
			emptyTree(p, fl)
			continue
		}
		most := maxSize(fl.role)
		data, err := src.ReadFile(fl.path, most)
		if err != nil {
			switch {
			case errors.Is(err, source.ErrTooLarge) && most != MaxFileSize:
				tooLarge(r, fl, most)
			case errors.Is(err, source.ErrTooLarge):
				r.Block(1, Pos{File: fl.path}, "the file is larger than %d bytes, the most a policy file may hold for the tools to read it", MaxFileSize)
			default:
				r.Block(1, Pos{File: fl.path}, "the file could not be read: %s", Quote(err.Error()))
			}
			continue
		}
		lineEndings(r, fl, data)
		switch fl.role {
		case roleAdmins:
			p.Admins = admins(r, fl.path, data)
		case roleRetiredIDs:
			p.RetiredIDs, _ = retiredIDs(r, fl.path, data)
		case rolePeople:
			p.People = people(r, fl.path, data)
		case roleServiceAccounts:
			p.ServiceAccounts = serviceAccounts(r, fl.path, data)
		case roleGroups:
			p.Groups = append(p.Groups, groups(r, fl.path, data)...)
		case roleExtras:
			p.Extras = extras(r, fl.path, data)
		case roleKeys:
			if kf, ok := keyFile(r, fl.path, fl.name, data); ok {
				p.Keys = append(p.Keys, kf)
			}
		case roleRecipients:
			if rf, ok := recipientFile(r, fl.path, fl.name, data); ok {
				p.Recipients = append(p.Recipients, rf)
			}
		case roleTag:
			if t, ok := tag(r, fl.path, fl.name, data); ok {
				p.Tags = append(p.Tags, t)
			}
		case roleEnrolled:
			p.Hosts = enrolled(r, fl.path, data)
		case roleAdminKeys:
			if kf, ok := adminKeyFile(r, fl.path, fl.name, data); ok {
				p.AdminKeys = append(p.AdminKeys, kf)
			}
		case roleTicket:
			p.Tickets = append(p.Tickets, ticketFile(r, fl.path, fl.name, data))
		case roleRevoked:
			p.Revoked, _ = revoked(r, fl.path, data)
		case roleRequest:
			p.Requests = append(p.Requests, request(r, fl.path, fl.name, data))
		case roleSyncYAML:
			p.SyncYAML = true
			p.Sync = syncFile(r, fl.path, data)
		case roleUsernamesGo:
			p.UsernamesGo = true
			p.UsernamesSource = data
		case roleIDPGroups:
			p.IDPGroups = true
			p.Groups = append(p.Groups, idpGroups(r, fl.path, data)...)
		case roleSecretAccess:
			p.SecretAccess = secretAccess(r, fl.path, data)
		case roleSecretFile:
			p.SecretFiles = append(p.SecretFiles, secretFile(r, fl, data))
		case roleDotfile, roleOwnDotfile, roleAdminDotfile:
			treeFile(p, fl, data)
		}
	}
	sortTrees(p)
	slices.Sort(p.Files)
	Sort(r.Findings)
	return p, r.Findings
}

// lineEndings reports a policy file with CRLF line endings, and its likely
// cause. C1: "Policy files are UTF-8 without a byte order mark, with LF line
// endings and a final newline", and a policy directory in Git has the
// .gitattributes that keeps Git from converting them. The dotfiles are
// arbitrary bytes and are not looked at.
func lineEndings(r *Report, fl file, data []byte) {
	switch fl.role {
	case roleDotfile, roleOwnDotfile, roleAdminDotfile:
		return
	}
	if bytes.Contains(data, []byte("\r\n")) {
		r.Block(1, Pos{File: fl.path}, "the file has CRLF line endings, and a policy file's lines end with LF alone. The likely cause is Git's core.autocrlf, on Windows: keep the line `* -text` in .gitattributes at the policy's root (bunkhouse init writes it), then check the files out again")
	}
}
