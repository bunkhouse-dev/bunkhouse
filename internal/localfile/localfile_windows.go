//go:build windows

package localfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The SIDs that may always reach a private file besides its user: the
// operating system and the local Administrators group, which can take any
// file anyway.
const (
	sidSystem         = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"
)

// currentUser returns the SID of the user this process runs as.
func currentUser() (*windows.SID, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("the current user: %w", err)
	}
	return u.User.Sid.Copy()
}

// privateSD returns a security descriptor whose access control list grants
// full control to the current user, SYSTEM and Administrators, and is
// protected: it takes nothing from the directory above. With inherit, the
// list also passes to every file and directory made inside.
func privateSD(inherit bool) (*windows.SECURITY_DESCRIPTOR, error) {
	user, err := currentUser()
	if err != nil {
		return nil, err
	}
	flags := ""
	if inherit {
		flags = "OICI"
	}
	var sddl strings.Builder
	sddl.WriteString("D:P")
	for _, sid := range []string{user.String(), sidSystem, sidAdministrators} {
		fmt.Fprintf(&sddl, "(A;%s;FA;;;%s)", flags, sid)
	}
	return windows.SecurityDescriptorFromString(sddl.String())
}

// PrivateDir makes dir, with any parent it lacks, and gives dir an access
// control list that grants its user, SYSTEM and Administrators alone, and
// that every file and directory made in it inherits. A directory that is
// there already gets the same list, and so does what it holds.
func PrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sd, err := privateSD(true)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	err = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		return &fs.PathError{Op: "set the access control list of", Path: dir, Err: err}
	}
	return nil
}

// CreatePrivate creates name, which must not exist, for reading and
// writing, with an access control list that grants its user, SYSTEM and
// Administrators alone. The list is the file's from the moment it exists,
// so no one else can open it in between.
func CreatePrivate(name string) (*os.File, error) {
	sd, err := privateSD(false)
	if err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return os.NewFile(uintptr(h), name), nil
}

// readOrWrite are the rights that let someone read a file's content,
// change it, or change who may: what mode 0600 keeps from others on Unix.
const readOrWrite = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA |
	windows.WRITE_DAC | windows.WRITE_OWNER |
	windows.GENERIC_READ | windows.GENERIC_WRITE | windows.GENERIC_ALL

// The ACE types that grant rights: plain, object, callback and callback
// object.
var allowTypes = map[uint8]bool{0x0: true, 0x5: true, 0x9: true, 0xB: true}

// inheritOnly marks an ACE that applies only to what is made inside, not
// to the object itself.
const inheritOnly = 0x08

// CheckPrivate returns nil when the access control list of f grants
// reading or writing to nobody but the current user, SYSTEM and
// Administrators, and otherwise an error that names who else may, with the
// icacls command that takes them off.
func CheckPrivate(f *os.File) error {
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return &fs.PathError{Op: "read the access control list of", Path: f.Name(), Err: err}
	}
	user, err := currentUser()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) || err == nil && dacl == nil {
		// No list at all lets everyone in.
		return fmt.Errorf("%s has no access control list, so anyone can read it. Run: icacls \"%s\" /inheritance:r /grant:r *%s:F", f.Name(), f.Name(), user)
	}
	if err != nil {
		return &fs.PathError{Op: "read the access control list of", Path: f.Name(), Err: err}
	}
	var others []*windows.SID
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return &fs.PathError{Op: "read the access control list of", Path: f.Name(), Err: err}
		}
		if !allowTypes[ace.Header.AceType] || ace.Header.AceFlags&inheritOnly != 0 || ace.Mask&readOrWrite == 0 {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			// The SID of an object or callback ACE is not at SidStart;
			// such an entry is unusual on a file, so it counts as someone
			// else's.
			return fmt.Errorf("%s has an access control entry that this command cannot read, so it cannot tell who may read the file. Run: icacls \"%s\" /reset, then icacls \"%s\" /inheritance:r /grant:r *%s:F", f.Name(), f.Name(), f.Name(), user)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		switch s := sid.String(); {
		case sid.Equals(user), s == sidSystem, s == sidAdministrators:
			continue
		}
		if !containsSID(others, sid) {
			c, err := sid.Copy()
			if err != nil {
				return err
			}
			others = append(others, c)
		}
	}
	if len(others) == 0 {
		return nil
	}
	var names, removes []string
	for _, sid := range others {
		names = append(names, accountName(sid))
		removes = append(removes, "*"+sid.String())
	}
	return fmt.Errorf("%s can be read or written by %s, not by you alone. Run: icacls \"%s\" /inheritance:r /grant:r *%s:F /remove:g %s",
		f.Name(), strings.Join(names, ", "), f.Name(), user, strings.Join(removes, " "))
}

func containsSID(list []*windows.SID, sid *windows.SID) bool {
	for _, s := range list {
		if s.Equals(sid) {
			return true
		}
	}
	return false
}

// accountName is DOMAIN\name for a SID, or the SID itself when it names no
// account here.
func accountName(sid *windows.SID) string {
	account, domain, _, err := sid.LookupAccount("")
	switch {
	case err != nil:
		return sid.String()
	case domain == "":
		return account
	}
	return domain + `\` + account
}

// lockOffsetHigh puts the lock far past the end of any file (at 2^62),
// since a lock on Windows also stops other handles from reading the bytes
// it covers.
const lockOffsetHigh = 1 << 30

// Lock takes an exclusive lock on f and waits for it. The lock goes with
// the open file, so it is released if the process dies.
func Lock(f *os.File) error {
	ol := &windows.Overlapped{OffsetHigh: lockOffsetHigh}
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, ol)
}

// Unlock releases the lock that Lock took.
func Unlock(f *os.File) error {
	ol := &windows.Overlapped{OffsetHigh: lockOffsetHigh}
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}

// SyncDir does nothing: Windows cannot flush a directory, and NTFS keeps
// its own journal of a rename.
func SyncDir(string) error { return nil }

// OpenNoFollow opens a file for reading without following a symbolic link
// or a junction at its last element: such a file is refused.
func OpenNoFollow(name string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(h)
		return nil, &fs.PathError{Op: "open", Path: name, Err: syscall.ELOOP}
	}
	return os.NewFile(uintptr(h), name), nil
}
