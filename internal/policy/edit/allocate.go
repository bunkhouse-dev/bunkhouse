package edit

import (
	"errors"
	"fmt"
	"time"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
)

// Allocator hands out the next UID, sub-ID block and GID of a state. C1:
// "Allocation is monotonic. The next UID, GID or sub-ID block is the one
// after the highest ever allocated in its range, as recorded in
// retired-ids. Gaps are never filled." The files are looked at too, so that
// an ID in use is never handed out even if its line is missing; check 3
// reports that case. People and service accounts take their UIDs from the
// one sequence (C1, "people/service-accounts.yaml"). The by-hand command,
// the sync job and bunkhouse service-account all allocate with it.
type Allocator struct {
	uid, block, gid int64
}

// NewAllocator returns the allocator of a loaded state.
func NewAllocator(p *load.Policy) *Allocator {
	a := &Allocator{uid: FirstUID, block: FirstSubID, gid: FirstGID}
	for _, l := range p.RetiredIDs {
		switch {
		case l.Kind == "uid" && l.ID >= FirstUID && l.ID <= LastUID:
			a.uid = max(a.uid, l.ID+1)
		case l.Kind == "subid" && l.ID >= FirstSubID:
			a.block = max(a.block, l.ID+SubIDBlock)
		case l.Kind == "gid" && l.ID >= FirstGID && l.ID <= LastGID:
			a.gid = max(a.gid, l.ID+1)
		}
	}
	for _, x := range p.Accounts() {
		a.uid = max(a.uid, x.UID.V+1)
		if x.SubIDStart.V != 0 {
			a.block = max(a.block, x.SubIDStart.V+SubIDBlock)
		}
	}
	for _, g := range p.Groups {
		a.gid = max(a.gid, g.GID.V+1)
	}
	return a
}

// Person returns the next UID and sub-ID block, and takes them.
func (a *Allocator) Person() (uid, block int64, err error) {
	return a.ServiceAccount(true)
}

// ServiceAccount returns the next UID, from the sequence people take from
// too, and takes it. With subids it also takes the next sub-ID block;
// without, block is 0. C1: "A service account gets one only when asked for
// at allocation."
func (a *Allocator) ServiceAccount(subids bool) (uid, block int64, err error) {
	if a.uid > LastUID {
		return 0, 0, fmt.Errorf("the UIDs for people and service accounts, %d to %d, are all allocated", FirstUID, LastUID)
	}
	if subids && a.block+SubIDBlock-1 > LastSubIDStop {
		return 0, 0, errors.New("the 4,094 sub-ID blocks are all allocated")
	}
	uid = a.uid
	a.uid++
	if subids {
		block = a.block
		a.block += SubIDBlock
	}
	return uid, block, nil
}

// Group returns the next GID, and takes it.
func (a *Allocator) Group() (int64, error) {
	if a.gid > LastGID {
		return 0, fmt.Errorf("the GIDs for groups, %d to %d, are all allocated", FirstGID, LastGID)
	}
	a.gid++
	return a.gid - 1, nil
}

// RetiredPerson and RetiredGroup are the retired-ids lines of an
// allocation, dated now.
func RetiredPerson(username string, uid, block int64, now time.Time) []string {
	day := date(now)
	return []string{
		fmt.Sprintf("uid %d %s %s", uid, username, day),
		fmt.Sprintf("subid %d %s %s", block, username, day),
	}
}

// RetiredGroup is the retired-ids line of a group's GID.
func RetiredGroup(name string, gid int64, now time.Time) string {
	return fmt.Sprintf("gid %d %s %s", gid, name, date(now))
}

// AppendRetired adds lines to retired-ids in c, after what c or src
// already holds. C1: "only ever appended to".
func AppendRetired(src source.Source, c *Change, lines []string) error {
	if len(lines) == 0 {
		return nil
	}
	s := &state{src: src}
	return s.retired(c, lines)
}
