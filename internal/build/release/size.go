package release

import (
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

// ErrTooLarge: the bundle the builder would write is over C1's limit, "The
// bundle: at most 64 MiB" (check 15).
var ErrTooLarge = errors.New("release: the bundle would be larger than 64 MiB")

// Part is one part of a bundle and the bytes it takes in bundle.json.
type Part struct {
	// What names the part for a person: a file or directory of the policy
	// directory.
	What  string
	Bytes int
}

// Size is how large bundle.json would be, and its largest parts.
type Size struct {
	Bytes int

	// Parts holds what the bundle carries, largest first: each secret
	// file, the team's dotfiles, each account's own dotfiles, the admin
	// dotfiles, the tickets, the snapshot, the admins chain, and the rest
	// (accounts, groups and tags) together.
	Parts []Part
}

// BundleSize measures bundle.json for the payload p with the admins chain:
// C1, "bunkhouse check measures ... the bundle as the builder would write
// it". lineage is left out of the measure, because the builder carries only
// as much of it as fits (C2, "Outer bundle"). The serial, issued_at and
// source_id of p may be placeholders: each takes a few bytes.
//
// Each part is measured as its JSON in the payload, which bundle.json
// carries in base64, so a part takes four thirds of its bytes there.
func BundleSize(p *outer.Payload, chain []signing.Envelope) (Size, error) {
	q := *p
	q.Lineage, q.Approvals, q.Secrets, q.Dotfiles, q.OwnDotfiles, q.AdminDotfiles = nil, nil, nil, nil, nil, nil
	if q.Serial < 1 {
		q.Serial = 1
	}
	if q.SourceID == "" {
		q.SourceID = "measure"
	}
	rest, err := outer.Build(&q)
	if err != nil {
		return Size{}, fmt.Errorf("release: measuring the bundle: %w", err)
	}
	var parts []Part
	member := func(what string, v signing.Value) error {
		b, err := signing.Canonical(v)
		if err != nil {
			return fmt.Errorf("release: measuring %s: %w", what, err)
		}
		parts = append(parts, Part{what, len(b) + 1}) // and a comma
		return nil
	}
	privileged, err := q.Privileged.Value(signing.MaxSnapshot)
	if err != nil {
		return Size{}, fmt.Errorf("release: measuring the snapshot: %w", err)
	}
	b, err := signing.Canonical(privileged)
	if err != nil {
		return Size{}, fmt.Errorf("release: measuring the snapshot: %w", err)
	}
	// The snapshot is in rest, and is shown as a part of its own.
	parts = append(parts, Part{"privileged.sig.json", len(b)}, Part{"accounts, groups and tags", len(rest) - len(b)})
	for _, s := range p.Secrets {
		if err := member("secrets/"+s.Name+".sops.yaml", signing.Object{
			{Name: "name", Value: signing.String(s.Name)},
			{Name: "sops", Value: signing.String(signing.EncodeBase64(s.SOPS))},
		}); err != nil {
			return Size{}, err
		}
	}
	if err := member("dotfiles/", dotfiles(p.Dotfiles)); err != nil {
		return Size{}, err
	}
	for _, a := range p.OwnDotfiles {
		if err := member("people/dotfiles/"+a.Username+"/", signing.Object{
			{Name: "username", Value: signing.String(a.Username)},
			{Name: "files", Value: dotfiles(a.Files)},
		}); err != nil {
			return Size{}, err
		}
	}
	admin := make(signing.Array, 0, len(p.AdminDotfiles))
	for _, f := range p.AdminDotfiles {
		admin = append(admin, signing.Object{
			{Name: "hash", Value: signing.String(f.Hash.String())},
			{Name: "content", Value: signing.String(signing.EncodeBase64(f.Content))},
		})
	}
	if err := member("people/admin-dotfiles/", admin); err != nil {
		return Size{}, err
	}
	tickets := make(signing.Array, 0, len(p.Approvals))
	for _, e := range p.Approvals {
		v, err := e.Value(signing.MaxTicket)
		if err != nil {
			return Size{}, fmt.Errorf("release: measuring the tickets: %w", err)
		}
		tickets = append(tickets, v)
	}
	if err := member("approvals/", tickets); err != nil {
		return Size{}, err
	}

	payload := 0
	for i := range parts {
		payload += parts[i].Bytes
		parts[i].Bytes = base64.StdEncoding.EncodedLen(parts[i].Bytes)
	}
	records := make(signing.Array, 0, len(chain))
	for _, e := range chain {
		v, err := e.Value(signing.MaxAdminsRecord)
		if err != nil {
			return Size{}, fmt.Errorf("release: measuring the admins chain: %w", err)
		}
		records = append(records, v)
	}
	// bundle.json with an empty payload and one signature by the bundle
	// key, whose id is at most 32 characters.
	frame, err := signing.Canonical(signing.Object{
		{Name: "admins_chain", Value: records},
		{Name: "payload", Value: signing.String("")},
		{Name: "signatures", Value: signing.Array{signing.Object{
			{Name: "ed25519", Value: signing.String(signing.EncodeBase64(make([]byte, 64)))},
			{Name: "key_id", Value: signing.String(strings.Repeat("k", 32))},
		}}},
	})
	if err != nil {
		return Size{}, fmt.Errorf("release: measuring the admins chain: %w", err)
	}
	parts = append(parts, Part{"admins.chain.json", len(frame)})
	slices.SortStableFunc(parts, func(a, b Part) int { return cmp.Compare(b.Bytes, a.Bytes) })
	return Size{Bytes: len(frame) + base64.StdEncoding.EncodedLen(payload), Parts: parts}, nil
}

// Check fails with ErrTooLarge, naming the largest parts and what to do,
// when the bundle is over C2's limit on bundle.json.
func (s Size) Check() error {
	if s.Bytes <= signing.MaxBundleFile {
		return nil
	}
	var big []string
	for _, p := range s.Parts[:min(5, len(s.Parts))] {
		big = append(big, fmt.Sprintf("%s %s", p.What, mib(p.Bytes)))
	}
	return fmt.Errorf("%w: it would be %s. The largest parts: %s. Remove the secrets and dotfiles that machines no longer need (bunkhouse secret remove NAME), or make them smaller",
		ErrTooLarge, mib(s.Bytes), strings.Join(big, ", "))
}

func mib(n int) string {
	if n < 1<<20 {
		return fmt.Sprintf("%d KiB", (n+1023)>>10)
	}
	return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
}

// dotfiles is a list of dotfiles as the payload writes it.
func dotfiles(list []outer.Dotfile) signing.Array {
	a := make(signing.Array, 0, len(list))
	for _, f := range list {
		a = append(a, signing.Object{
			{Name: "path", Value: signing.String(f.Path)},
			{Name: "mode", Value: signing.Int(f.Mode)},
			{Name: "content", Value: signing.String(signing.EncodeBase64(f.Content))},
		})
	}
	return a
}
