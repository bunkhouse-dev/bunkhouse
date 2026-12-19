package derive

import (
	"fmt"
	"slices"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
)

// ExpectedRecipients returns the expected recipients of the secret called
// name: C1, "The SOPS profile", "Expected recipients", the one calculation
// that the secrets CLI and bunkhouse check use.
//
//  1. hosts: "the age_recipient of every host in the verified signed snapshot
//     that has at least one of the secret's tags";
//  2. laptops: "if the secret has a reader_group: every line of
//     people/keys/<username>.age for each active member of that group". "A
//     root-only secret has no laptop recipients."
//
// s must be a snapshot whose signatures have been checked from a trusted
// anchor: "Host recipients are never taken from machines/enrolled.yaml
// directly". The secret's tags and its reader group are taken from its entry
// in s, and the members of the group and their laptop keys from p. Both
// lists are sorted, without duplicates. A secret that s does not have, and a
// reader group that p does not have, are errors.
func ExpectedRecipients(s *signing.Snapshot, p *load.Policy, name string) (hosts, laptops []string, err error) {
	i := slices.IndexFunc(s.Secrets, func(x signing.SnapshotSecret) bool { return x.Name == name })
	if i < 0 {
		return nil, nil, fmt.Errorf("derive: the signed snapshot has no secret %s", load.Quote(name))
	}
	secret := s.Secrets[i]
	for _, h := range s.Hosts {
		if slices.ContainsFunc(h.Tags, func(tag string) bool { return slices.Contains(secret.Tags, tag) }) {
			hosts = append(hosts, h.AgeRecipient)
		}
	}
	slices.Sort(hosts)
	hosts = slices.Compact(hosts)
	if secret.Readers != signing.ReadersGroup {
		return hosts, nil, nil
	}
	members, err := newResolver(p).flatten([]load.Ref{{Prefix: "group", Name: secret.Group}})
	if err != nil {
		return nil, nil, fmt.Errorf("derive: the reader group of %s: %w", name, err)
	}
	for _, f := range p.Recipients {
		if slices.Contains(members, f.Username) {
			for _, r := range f.Recipients {
				laptops = append(laptops, r.V)
			}
		}
	}
	slices.Sort(laptops)
	return hosts, slices.Compact(laptops), nil
}
