package github

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/policyhost"
)

// The deploy keys of the publishing repository. Each machine reads it with
// a read-only key of its own, titled MachineKeyPrefix and its name; the
// build job writes it with the one key titled WriteKeyTitle, which has
// write access. The title of a machine's key cannot be the build job's: a
// machine's name has no space.
const (
	MachineKeyPrefix = "bunkhouse "
	WriteKeyTitle    = "bunkhouse build job"
)

// deployKey is a deploy key as the API writes it.
type deployKey struct {
	ID       int64  `json:"id"`
	Key      string `json:"key"`
	Title    string `json:"title"`
	ReadOnly bool   `json:"read_only"`
}

// keysPath is the path of the publishing repository's deploy keys.
func (h *Host) keysPath() string { return h.repoPath(h.c.PublishRepo) + "/keys" }

// deployKeys lists the deploy keys at keys: the path of a repository's.
func (h *Host) deployKeys(ctx context.Context, keys string) ([]deployKey, error) {
	var all []deployKey
	for page := 1; ; page++ {
		var got []deployKey
		if _, err := h.api.call(ctx, "GET", fmt.Sprintf("%s?per_page=100&page=%d", keys, page), nil, &got); err != nil {
			return nil, err
		}
		all = append(all, got...)
		if len(got) < 100 {
			return all, nil
		}
	}
}

func (h *Host) addDeployKey(ctx context.Context, keys, title, key string, readOnly bool) error {
	a, err := h.api.call(ctx, "POST", keys, map[string]any{"title": title, "key": key, "read_only": readOnly}, nil)
	if err != nil && a != nil && a.status == http.StatusUnprocessableEntity && strings.Contains(strings.ToLower(string(a.body)), "already in use") {
		return fmt.Errorf("GitHub has this key already, on another repository or account, and takes a key once: %w", err)
	}
	return err
}

func (h *Host) deleteDeployKey(ctx context.Context, keys string, id int64) error {
	_, err := h.api.call(ctx, "DELETE", fmt.Sprintf("%s/%d", keys, id), nil, nil)
	if errors.Is(err, errNotFound) {
		return nil
	}
	return err
}

// keyOf is a key line without its comment, as GitHub lists a key, or "".
func keyOf(line string) string {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

// newDeployKey makes a deploy key of the build job: its public half as a
// key line, and its private half as an OpenSSH private key with comment,
// which only the build job's secret ever holds.
func newDeployKey(comment string) (public string, private []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return "", nil, err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))), pem.EncodeToMemory(block), nil
}

// ensureWriteKey gives the build job a write key, unless it has one and
// renew is false: a new deploy key on the publishing repository and the
// secret, in that order, and then it takes away every other deploy key with
// write access. The private half goes from memory into the sealed secret
// and nowhere else.
func (h *Host) ensureWriteKey(ctx context.Context, renew bool) error {
	before, err := h.deployKeys(ctx, h.keysPath())
	if err != nil {
		return err
	}
	if !renew && slices.ContainsFunc(before, func(k deployKey) bool { return k.Title == WriteKeyTitle && !k.ReadOnly }) {
		names, err := h.secretNames(ctx, !h.noEnvironment)
		if err != nil {
			return err
		}
		if slices.Contains(names, PublishKeySecret) {
			return nil
		}
	}
	public, private, err := newDeployKey(WriteKeyTitle)
	if err != nil {
		return err
	}
	if err := h.addDeployKey(ctx, h.keysPath(), WriteKeyTitle, public, false); err != nil {
		return err
	}
	if err := h.setSecret(ctx, PublishKeySecret, private); err != nil {
		return err
	}
	for _, k := range before {
		if !k.ReadOnly {
			if err := h.deleteDeployKey(ctx, h.keysPath(), k.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// RegisterMachine adds the machine's fetch key to the publishing repository
// as a read-only deploy key titled "bunkhouse NAME". It changes nothing when
// the key is there for the machine, and refuses a key that is there for
// something else. Keys are matched by the key, not by the title: once the
// new key reads, the deploy keys that hold previous, the machine's key
// before it was enrolled again, are deleted, and a key titled for the
// machine that is neither is left and returned as stale.
func (h *Host) RegisterMachine(ctx context.Context, name, fetchKey, previous string) ([]string, error) {
	if fetchKey == "" && previous == "" {
		return nil, nil
	}
	if _, err := h.WhoAmI(ctx); err != nil {
		return nil, err
	}
	key := ""
	if fetchKey != "" {
		if key = keyOf(fetchKey); key == "" {
			return nil, fmt.Errorf("the fetch key of %s is not a public key", name)
		}
	}
	old := keyOf(previous)
	if old == key {
		old = ""
	}
	title := MachineKeyPrefix + name
	keys, err := h.deployKeys(ctx, h.keysPath())
	if err != nil {
		return nil, err
	}
	have := false
	for _, k := range keys {
		if key == "" || keyOf(k.Key) != key {
			continue
		}
		if k.Title != title {
			return nil, fmt.Errorf("the fetch key of %s is on %s already as the deploy key %q: a key reads for one machine only", name, h.full(h.c.PublishRepo), k.Title)
		}
		if !k.ReadOnly {
			return nil, fmt.Errorf("the fetch key of %s is on %s with write access: take that deploy key away on GitHub first", name, h.full(h.c.PublishRepo))
		}
		have = true
	}
	if key != "" && !have {
		if err := h.addDeployKey(ctx, h.keysPath(), title, key, true); err != nil {
			return nil, err
		}
	}
	var stale []string
	for _, k := range keys {
		switch material := keyOf(k.Key); {
		case old != "" && material == old:
			// The machine's key before it was enrolled again.
			if err := h.deleteDeployKey(ctx, h.keysPath(), k.ID); err != nil {
				return stale, err
			}
		case k.Title == title && material != key:
			stale = append(stale, fmt.Sprintf("the deploy key %q (id %d) on %s is titled for %s and is not its fetch key: a key of an earlier enrollment, or one someone added under its name. It reads the bundle until it is deleted; bunkhouse init --check reports it, and --repair deletes it once the machine's entry is accepted", k.Title, k.ID, h.full(h.c.PublishRepo), name))
		}
	}
	return stale, nil
}

// UnregisterMachine deletes the deploy keys that read with the machine's
// fetch key, whatever their titles: the keys Inspect counts as the
// machine's. A key that has only the machine's title is left to Inspect,
// which reports it as no machine's.
func (h *Host) UnregisterMachine(ctx context.Context, name, fetchKey string) error {
	key := keyOf(fetchKey)
	if key == "" {
		return nil
	}
	if _, err := h.WhoAmI(ctx); err != nil {
		return err
	}
	keys, err := h.deployKeys(ctx, h.keysPath())
	if err != nil {
		return err
	}
	for _, k := range keys {
		if keyOf(k.Key) == key {
			if err := h.deleteDeployKey(ctx, h.keysPath(), k.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// keyDrifts compares the publishing repository's deploy keys with the build
// job's write key and, when they were read, the machines of the accepted
// policy.
func (h *Host) keyDrifts(ctx context.Context, want policyhost.Want) ([]policyhost.Drift, error) {
	keys, err := h.deployKeys(ctx, h.keysPath())
	if err != nil {
		return nil, err
	}
	var d []policyhost.Drift
	repo := h.full(h.c.PublishRepo)
	writers := 0
	for _, k := range keys {
		if k.ReadOnly {
			continue
		}
		if k.Title == WriteKeyTitle && writers == 0 {
			writers++
			continue
		}
		d = append(d, policyhost.Drift{ID: fmt.Sprintf("%s%d", DriftExtraWriteKeyPrefix, k.ID),
			Problem:    fmt.Sprintf("the deploy key %q can write to %s, and only the build job's key may", k.Title, repo),
			Fix:        "delete it",
			Repairable: true})
	}
	if writers == 0 {
		d = append(d, policyhost.Drift{ID: DriftWriteKey,
			Problem:    fmt.Sprintf("the build job has no deploy key on %s, so it publishes nothing", repo),
			Fix:        "make a new one and store it as the build job's secret",
			Repairable: true})
	}
	if !want.MachinesRead {
		d = append(d, policyhost.Drift{ID: DriftMachinesUnread,
			Problem: "the machines of the accepted policy could not be read, so the machines' deploy keys are not checked",
			Fix:     "run --check again with the working copy, once its default branch is on GitHub", Warning: true})
		return d, nil
	}
	machines := want.Machines
	byKey := map[string]string{} // key to machine
	for _, m := range machines {
		if k := keyOf(m.FetchKey); k != "" {
			byKey[k] = m.Name
		}
	}
	found := map[string]bool{}
	for _, k := range keys {
		if !k.ReadOnly {
			continue
		}
		name, ok := byKey[keyOf(k.Key)]
		if ok {
			found[name] = true
			continue
		}
		// A key is a machine's by the key, whatever its title says.
		problem := fmt.Sprintf("the deploy key %q reads %s and is the fetch key of no machine in machines/enrolled.yaml: whoever holds it reads the bundle. A machine accepted in a change that is not merged yet has its key already: merge that change first", k.Title, repo)
		if m, titled := strings.CutPrefix(k.Title, MachineKeyPrefix); titled && slices.ContainsFunc(machines, func(x policyhost.Machine) bool { return x.Name == m }) {
			problem = fmt.Sprintf("the deploy key %q reads %s and is titled for %s, and machines/enrolled.yaml gives %s another fetch key: a stale key of an earlier enrollment, one someone added under that name, or the new key of a change that enrolls %s again and is not merged yet (merge that change first). Whoever holds it reads the bundle", k.Title, repo, m, m, m)
		}
		d = append(d, policyhost.Drift{ID: fmt.Sprintf("%s%d", DriftExtraKeyPrefix, k.ID),
			Problem: problem, Fix: "delete it", Repairable: true})
	}
	for _, m := range machines {
		if m.FetchKey == "" || found[m.Name] || keyOf(m.FetchKey) == "" {
			continue
		}
		if slices.Contains(want.Leaving, m.Name) {
			d = append(d, policyhost.Drift{ID: DriftMachineKeyPrefix + m.Name,
				Problem: fmt.Sprintf("%s has no deploy key on %s, and a pull request that is open removes it: machine remove took the key away", m.Name, repo),
				Fix:     "merge that pull request; if it is closed instead, --repair gives the key back", Warning: true})
			continue
		}
		d = append(d, policyhost.Drift{ID: DriftMachineKeyPrefix + m.Name,
			Problem:    fmt.Sprintf("%s has no deploy key on %s, so it fetches no bundle", m.Name, repo),
			Fix:        "add its fetch_key as a read-only deploy key",
			Repairable: true})
	}
	return d, nil
}

// repairKeys fixes the drifts of keyDrifts.
func (h *Host) repairKeys(ctx context.Context, ui policyhost.UI, ids map[string]bool, want policyhost.Want) error {
	if ids[DriftWriteKey] || ids[DriftPublishKeySecret] || ids[DriftRepoSecretPrefix+PublishKeySecret] {
		if err := h.ensureWriteKey(ctx, true); err != nil {
			return err
		}
		ui.Say("Made the build job a new deploy key on %s and stored it as its secret %s.", h.full(h.c.PublishRepo), PublishKeySecret)
	}
	keys, err := h.deployKeys(ctx, h.keysPath())
	if err != nil {
		return err
	}
	for _, k := range keys {
		if ids[fmt.Sprintf("%s%d", DriftExtraWriteKeyPrefix, k.ID)] || want.MachinesRead && ids[fmt.Sprintf("%s%d", DriftExtraKeyPrefix, k.ID)] {
			if err := h.deleteDeployKey(ctx, h.keysPath(), k.ID); err != nil {
				return err
			}
			ui.Say("Deleted the deploy key %q.", k.Title)
		}
	}
	for _, m := range want.Machines {
		if !want.MachinesRead || !ids[DriftMachineKeyPrefix+m.Name] || slices.Contains(want.Leaving, m.Name) {
			continue
		}
		// The keys under the machine's name that are not its own are
		// Inspect's drifts, repaired above when asked for.
		if _, err := h.RegisterMachine(ctx, m.Name, m.FetchKey, ""); err != nil {
			return err
		}
		ui.Say("Added the deploy key of %s.", m.Name)
	}
	return nil
}
