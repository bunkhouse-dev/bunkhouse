package apply

import (
	"bufio"
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
)

// limitsHeader is the first line of every drop-in of per-person limits.
const limitsHeader = "# Written by the Bunkhouse agent: the per-person limits of this host's tags.\n"

// LimitsContent is the drop-in that holds an account's user slice to its
// limits. C3, "Per-person limits": "with a line for each limit that is
// set: MemoryMax= the bytes of memory_max, CPUQuota= cpu_quota and a %,
// TasksMax= tasks_max".
func LimitsContent(l core.UserLimits) []byte {
	var b bytes.Buffer
	b.WriteString(limitsHeader)
	b.WriteString("[Slice]\n")
	if l.MemoryMax != 0 {
		fmt.Fprintf(&b, "MemoryMax=%d\n", l.MemoryMax)
	}
	if l.CPUQuota != 0 {
		fmt.Fprintf(&b, "CPUQuota=%d%%\n", l.CPUQuota)
	}
	if l.TasksMax != 0 {
		fmt.Fprintf(&b, "TasksMax=%d\n", l.TasksMax)
	}
	return b.Bytes()
}

// keepLimits brings the drop-ins of per-person limits in line with the
// plan, when the plan keeps them: it removes each one for an account that
// should have none, writes each one that is missing or differs, and then
// reloads systemd once if it changed any. C3, "Per-person limits": "The
// disk is the record."
func (r *run) keepLimits() {
	p := r.plan
	if !p.KeepLimits {
		return
	}
	if !r.Sys.SystemdRunning() {
		if len(p.Limits) > 0 {
			r.Log.Warn("per-person limits not set: systemd does not run on this host")
		}
		return
	}
	disk, err := r.Sys.Limits()
	if err != nil {
		r.fail("list the per-person limits", err)
		return
	}
	changed := false
	for _, uid := range slices.Sorted(maps.Keys(disk)) {
		if _, ok := p.Limits[uid]; ok {
			continue
		}
		if err := r.Sys.RemoveLimits(uid); err != nil {
			r.fail(fmt.Sprintf("remove the per-person limits of UID %d", uid), err)
			continue
		}
		r.Log.Info("per-person limits removed", "uid", uid)
		changed = true
	}
	for _, uid := range slices.Sorted(maps.Keys(p.Limits)) {
		l := p.Limits[uid]
		content := LimitsContent(l)
		if had, ok := disk[uid]; ok && bytes.Equal(had, content) {
			continue
		}
		if err := r.Sys.WriteLimits(uid, content); err != nil {
			r.fail("write the per-person limits of "+l.Name, err)
			continue
		}
		r.Log.Info("per-person limits set", "account", l.Name, "uid", uid)
		changed = true
	}
	if changed {
		if err := r.Sys.DaemonReload(); err != nil {
			r.fail("reload systemd after changing per-person limits", err)
		}
	}
}

// AccountLimits is one account's per-person limits as its drop-in sets
// them, for bunkhouse status. A limit that is not set is 0.
type AccountLimits struct {
	Account   string `json:"account,omitempty"`
	UID       uint32 `json:"uid"`
	MemoryMax int64  `json:"memory_max,omitempty"`
	CPUQuota  int64  `json:"cpu_quota,omitempty"`
	TasksMax  int64  `json:"tasks_max,omitempty"`
}

// LimitsReport reads the drop-ins of per-person limits that are on the
// host, sorted by UID, with each account's name from the bindings.
func LimitsReport(st state.State, sys system.Systemd) ([]AccountLimits, error) {
	if !sys.SystemdRunning() {
		return nil, nil
	}
	disk, err := sys.Limits()
	if err != nil {
		return nil, err
	}
	names := map[int64]string{}
	for _, b := range st.Bindings.Accounts {
		names[b.ID] = b.Name
	}
	var out []AccountLimits
	for _, uid := range slices.Sorted(maps.Keys(disk)) {
		a := AccountLimits{Account: names[int64(uid)], UID: uid}
		sc := bufio.NewScanner(bytes.NewReader(disk[uid]))
		for sc.Scan() {
			key, value, ok := strings.Cut(sc.Text(), "=")
			if !ok {
				continue
			}
			n, err := strconv.ParseInt(strings.TrimSuffix(value, "%"), 10, 64)
			if err != nil {
				continue
			}
			switch key {
			case "MemoryMax":
				a.MemoryMax = n
			case "CPUQuota":
				a.CPUQuota = n
			case "TasksMax":
				a.TasksMax = n
			}
		}
		out = append(out, a)
	}
	return out, nil
}
