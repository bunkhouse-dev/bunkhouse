package ansible

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
)

// Kind is a tag's kind, as C1 names it.
type Kind string

// The two kinds.
const (
	Protected Kind = "protected"
	Delegated Kind = "delegated"
)

// Tag is a tag of the accepted policy.
type Tag struct {
	Name string // without tag:
	Kind Kind
}

// Host is a machine of the accepted policy.
type Host struct {
	Name string
	Tags []string // without tag:, sorted
}

// Policy is what the inventory is made from.
type Policy struct {
	Tags  []Tag
	Hosts []Host
}

// Options change what the inventory says about each host.
type Options struct {
	// Domain, when set, gives each host ansible_host NAME.Domain, such as
	// a tailnet's MagicDNS name.
	Domain string
}

// The variables and groups the inventory adds. Kind groups have an
// underscore, which no tag name has (C1, "Names"), so they never clash
// with a tag's group.
const (
	varKind    = "bunkhouse_kind"
	varTags    = "bunkhouse_tags"
	varHost    = "ansible_host"
	kindPrefix = "bunkhouse_"
)

// group is a group of Ansible's inventory script output.
type group struct {
	Hosts    []string       `json:"hosts,omitempty"`
	Children []string       `json:"children,omitempty"`
	Vars     map[string]any `json:"vars,omitempty"`
}

// check refuses a policy whose groups Ansible would read in another way:
// "all" is Ansible's own group of every host, and a valid tag name.
func (p Policy) check() error {
	for _, t := range p.Tags {
		if t.Name == "all" {
			return fmt.Errorf("the tag all would be Ansible's group of every host; rename the tag to use the inventory")
		}
		if t.Kind != Protected && t.Kind != Delegated {
			return fmt.Errorf("the tag %s has the kind %q", t.Name, t.Kind)
		}
	}
	return nil
}

// List returns the inventory for --list: a group per tag with its hosts and
// the variable bunkhouse_kind, the groups bunkhouse_protected and
// bunkhouse_delegated with the tags of that kind as children, and under
// _meta each host's variables, so that Ansible never runs --host.
func List(p Policy, o Options) ([]byte, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	out := map[string]any{}
	kinds := map[Kind][]string{Protected: {}, Delegated: {}}
	for _, t := range p.Tags {
		out[t.Name] = &group{Hosts: []string{}, Vars: map[string]any{varKind: string(t.Kind)}}
		kinds[t.Kind] = append(kinds[t.Kind], t.Name)
	}
	hostvars := map[string]any{}
	for _, h := range p.Hosts {
		for _, t := range h.Tags {
			if g, ok := out[t].(*group); ok {
				g.Hosts = append(g.Hosts, h.Name)
			} else {
				return nil, fmt.Errorf("the machine %s has the tag %s, which the policy does not have", h.Name, t)
			}
		}
		hostvars[h.Name] = vars(h, o)
	}
	for _, g := range out {
		slices.Sort(g.(*group).Hosts)
	}
	for k, tags := range kinds {
		slices.Sort(tags)
		out[kindPrefix+string(k)] = &group{Children: tags}
	}
	out["_meta"] = map[string]any{"hostvars": hostvars}
	return encode(out)
}

// HostVars returns the inventory for --host NAME: the host's variables, or
// {} for a host the policy does not have, as Ansible expects.
func HostVars(p Policy, o Options, name string) ([]byte, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	for _, h := range p.Hosts {
		if h.Name == name {
			return encode(vars(h, o))
		}
	}
	return encode(map[string]any{})
}

func vars(h Host, o Options) map[string]any {
	v := map[string]any{varTags: append([]string{}, h.Tags...)}
	if o.Domain != "" {
		v[varHost] = h.Name + "." + o.Domain
	}
	return v
}

// encode writes v as JSON with two-space indentation and a final newline.
// Maps are written with their keys sorted, so the output is the same for
// the same policy.
func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
