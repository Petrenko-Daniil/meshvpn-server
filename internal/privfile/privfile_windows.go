//go:build windows

// Package privfile reads and atomically writes secret files while enforcing
// owner-only access (POSIX 0600 on Unix, protected owner/SYSTEM/Administrators
// DACL on Windows).
package privfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// privateFileSDDLBase restricts a newly created secret file to
// NT AUTHORITY\SYSTEM and BUILTIN\Administrators with a protected DACL
// (blocking inheritance from parent directories).
const privateFileSDDLBase = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

// privateDirSDDLBase restricts a private state directory (and objects created
// inside it via object/container inheritance) to NT AUTHORITY\SYSTEM and
// BUILTIN\Administrators with a protected DACL.
const privateDirSDDLBase = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// readOrEscalateMask matches ACE masks that grant reading file contents (or
// extended attributes) or modifying the DACL/owner to gain read access.
const readOrEscalateMask = windows.FILE_READ_DATA |
	windows.FILE_READ_EA |
	windows.GENERIC_READ |
	windows.GENERIC_ALL |
	windows.MAXIMUM_ALLOWED |
	windows.WRITE_DAC |
	windows.WRITE_OWNER

// Read opens path, verifies on the open handle that its DACL does not grant
// read access (or WRITE_DAC/WRITE_OWNER) to anyone other than the file owner,
// NT AUTHORITY\SYSTEM, or BUILTIN\Administrators, and returns its contents.
func Read(path string) ([]byte, error) {
	f, err := OpenChecked(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return raw, nil
}

// Check opens path and verifies on the open handle that its DACL does not grant
// read access (or WRITE_DAC/WRITE_OWNER) to anyone other than the file owner,
// NT AUTHORITY\SYSTEM, or BUILTIN\Administrators.
func Check(path string) error {
	f, err := OpenChecked(path)
	if err != nil {
		return err
	}
	return f.Close()
}

// OpenChecked checks access permissions on the returned file handle. The caller closes it.
func OpenChecked(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("query security info for %s: %w", path, err)
	}
	if err := checkSecurityDescriptor(path, sd); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func checkSecurityDescriptor(path string, sd *windows.SECURITY_DESCRIPTOR) error {
	if sd == nil {
		return fmt.Errorf("%s has no security descriptor", path)
	}
	defer runtime.KeepAlive(sd)
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read owner SID for %s: %w", path, err)
	}
	if owner == nil || !owner.IsValid() {
		return fmt.Errorf("%s has missing or invalid owner SID", path)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read DACL for %s: %w", path, err)
	}
	if dacl == nil {
		return fmt.Errorf("%s has insecure ACL: null DACL grants access to everyone", path)
	}
	return checkDACL(path, owner, dacl)
}

func checkDACL(path string, owner *windows.SID, dacl *windows.ACL) error {
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return fmt.Errorf("read ACE %d on %s: %w", i, path, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
				continue
			}
			if ace.Mask&readOrEscalateMask == 0 {
				continue
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) //nolint:gosec // Win32 ACCESS_ALLOWED_ACE trailing SID
			if !sid.IsValid() {
				return fmt.Errorf("%s has insecure ACL: invalid SID in ACE %d", path, i)
			}
			if isAllowedTrustee(sid, owner) {
				continue
			}
			return fmt.Errorf("%s has insecure ACL: ACE %d grants %#x to %s (only owner, SYSTEM, and Administrators allowed)", path, i, ace.Mask, sid.String())
		default:
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
				continue
			}
			return fmt.Errorf("%s has insecure ACL: unsupported ACE %d type %d", path, i, ace.Header.AceType)
		}
	}
	return nil
}

func isAllowedTrustee(sid, owner *windows.SID) bool {
	return sid.Equals(owner) ||
		sid.IsWellKnown(windows.WinLocalSystemSid) ||
		sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

// CreateExclusive creates path exclusively for writing with a protected DACL
// restricting access to SYSTEM and Administrators (plus the current user SID
// when not running as SYSTEM or with an enabled Administrators group).
func CreateExclusive(path string) (*os.File, error) {
	sd, err := privateSD()
	if err != nil {
		return nil, err
	}
	defer runtime.KeepAlive(sd)
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})), //nolint:gosec // constant struct size
		SecurityDescriptor: sd,
	}
	return createExclusiveWithSA(path, sa)
}

// WriteAtomic writes data to path atomically via a temporary file created with
// a protected DACL restricting access to SYSTEM and Administrators (plus the
// current user SID when not running as SYSTEM or with an enabled
// Administrators group).
func WriteAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	sd, err := privateSD()
	if err != nil {
		return err
	}
	defer runtime.KeepAlive(sd)
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})), //nolint:gosec // constant struct size
		SecurityDescriptor: sd,
	}

	tmp, tmpName, err := createTempPrivateFile(dir, sa)
	if err != nil {
		return fmt.Errorf("create temp in %s: %w", dir, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func privateSD() (*windows.SECURITY_DESCRIPTOR, error) {
	sddl, err := privateSDDL()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("parse private file SDDL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, fmt.Errorf("private file DACL: %w", err)
	}
	if dacl == nil {
		return nil, errors.New("private file SDDL produced a null DACL")
	}
	return sd, nil
}

func createExclusiveWithSA(path string, sa *windows.SecurityAttributes) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ,
		sa,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

func createTempPrivateFile(dir string, sa *windows.SecurityAttributes) (*os.File, string, error) {
	var buf [16]byte
	for range 16 {
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, "", err
		}
		tmpName := filepath.Join(dir, ".tmp-"+hex.EncodeToString(buf[:]))
		f, err := createExclusiveWithSA(tmpName, sa)
		if errors.Is(err, windows.ERROR_FILE_EXISTS) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return f, tmpName, nil
	}
	return nil, "", errors.New("could not allocate unique temporary file name")
}

func privateSDDL() (string, error) {
	return privateSDDLWith(privateFileSDDLBase, "")
}

func privateDirSDDL() (string, error) {
	return privateSDDLWith(privateDirSDDLBase, "OICI")
}

func privateSDDLWith(base, aceFlags string) (string, error) {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("query current token user: %w", err)
	}
	if tu.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return base, nil
	}
	groups, err := tok.GetTokenGroups()
	if err != nil {
		return "", fmt.Errorf("query current token groups: %w", err)
	}
	for _, g := range groups.AllGroups() {
		if g.Sid != nil && g.Sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) && g.Attributes&windows.SE_GROUP_ENABLED != 0 {
			return base, nil
		}
	}
	return base + "(A;" + aceFlags + ";FA;;;" + tu.User.Sid.String() + ")", nil
}

// MkdirAll creates dir (and any missing parents) and applies a protected
// inheritable DACL restricting access to SYSTEM, Administrators, and the
// current user (when not running as SYSTEM or with an enabled Administrators
// group).
func MkdirAll(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sddl, err := privateDirSDDL()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse private dir SDDL: %w", err)
	}
	defer runtime.KeepAlive(sd)
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("private dir DACL: %w", err)
	}
	if dacl == nil {
		return errors.New("private dir SDDL produced a null DACL")
	}
	return windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

// SyncDir is a no-op on Windows because fsync on a directory handle fails with
// ERROR_ACCESS_DENIED.
func SyncDir(string) error {
	return nil
}
