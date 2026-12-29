//go:build windows

package privfile

import (
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/windows"
)

func TestCheckSecurityDescriptor(t *testing.T) {
	t.Parallel()
	const userSID = "S-1-5-21-1000-2000-3000-1001"
	const otherSID = "S-1-5-21-1000-2000-3000-1002"

	cases := []struct {
		name    string
		sddl    string
		wantErr bool
	}{
		{
			name: "protected SYSTEM and Administrators",
			sddl: "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
		},
		{
			name: "protected owner SYSTEM and Administrators",
			sddl: "O:" + userSID + "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + userSID + ")",
		},
		{
			name: "inherited SYSTEM Administrators and owner",
			sddl: "O:" + userSID + "D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;" + userSID + ")",
		},
		{
			name: "deny Everyone read alongside allowed principals",
			sddl: "O:BAD:P(D;;FR;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)",
		},
		{
			name: "inherit-only ACE for Users does not apply to file",
			sddl: "O:BAD:P(A;IO;FR;;;BU)(A;;FA;;;SY)(A;;FA;;;BA)",
		},
		{
			name: "write-only or read-attributes ACE for other user",
			// Use explicit hex rights because SDDL "WD" is WRITE_DAC (not
			// FILE_WRITE_DATA=0x2) and "RA" is not a valid SDDL right.
			sddl: "O:BAD:P(A;;0x2;;;BU)(A;;0x80;;;AU)(A;;FA;;;SY)(A;;FA;;;BA)",
		},
		{
			name: "empty DACL denies everyone",
			sddl: "O:BAD:",
		},
		{
			name:    "missing DACL",
			sddl:    "O:BA",
			wantErr: true,
		},
		{
			name:    "Users read",
			sddl:    "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)",
			wantErr: true,
		},
		{
			name:    "inherited Authenticated Users read",
			sddl:    "O:BAD:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FR;;;AU)",
			wantErr: true,
		},
		{
			name:    "Everyone read",
			sddl:    "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)",
			wantErr: true,
		},
		{
			name:    "other user FILE_READ_DATA",
			sddl:    "O:" + userSID + "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + userSID + ")(A;;0x1;;;" + otherSID + ")",
			wantErr: true,
		},
		{
			name:    "other user WRITE_DAC",
			sddl:    "O:" + userSID + "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + userSID + ")(A;;WD;;;" + otherSID + ")",
			wantErr: true,
		},
		{
			name:    "other user WRITE_OWNER",
			sddl:    "O:" + userSID + "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + userSID + ")(A;;WO;;;" + otherSID + ")",
			wantErr: true,
		},
		{
			name:    "other user GENERIC_READ",
			sddl:    "O:" + userSID + "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + userSID + ")(A;;GR;;;" + otherSID + ")",
			wantErr: true,
		},
		{
			name:    "other user GENERIC_ALL",
			sddl:    "O:" + userSID + "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + userSID + ")(A;;GA;;;" + otherSID + ")",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sd, err := windows.SecurityDescriptorFromString(tc.sddl)
			if err != nil {
				t.Fatalf("SecurityDescriptorFromString(%q): %v", tc.sddl, err)
			}
			err = checkSecurityDescriptor("test.key", sd)
			if tc.wantErr && err == nil {
				t.Fatalf("checkSecurityDescriptor(%q) = nil, want error", tc.sddl)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("checkSecurityDescriptor(%q) unexpected error: %v", tc.sddl, err)
			}
		})
	}

	t.Run("null DACL", func(t *testing.T) {
		t.Parallel()
		sd, err := windows.NewSecurityDescriptor()
		if err != nil {
			t.Fatalf("NewSecurityDescriptor: %v", err)
		}
		owner, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if err != nil {
			t.Fatalf("CreateWellKnownSid: %v", err)
		}
		defer runtime.KeepAlive(owner)
		if err := sd.SetOwner(owner, false); err != nil {
			t.Fatalf("SetOwner: %v", err)
		}
		if err := sd.SetDACL(nil, true, false); err != nil {
			t.Fatalf("SetDACL: %v", err)
		}
		if err := checkSecurityDescriptor("test.key", sd); err == nil {
			t.Fatal("checkSecurityDescriptor(null DACL) = nil, want error")
		}
	})

	if err := checkSecurityDescriptor("test.key", nil); err == nil {
		t.Fatal("checkSecurityDescriptor(nil) = nil, want error")
	}
}

func TestWriteAtomicAndReadWindows(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.key")

	if err := WriteAtomic(path, []byte("top-secret")); err != nil {
		t.Fatalf("WriteAtomic: %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo: %v", err)
	}
	defer runtime.KeepAlive(sd)
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("Control: %v", err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("DACL is not protected (control=%#x)", ctrl)
	}
	got, err := Read(path)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(got) != "top-secret" {
		t.Fatalf("Read = %q, want %q", got, "top-secret")
	}

	// Granting Everyone read must cause Read to reject the file.
	badSD, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString: %v", err)
	}
	defer runtime.KeepAlive(badSD)
	badDACL, _, err := badSD.DACL()
	if err != nil {
		t.Fatalf("DACL: %v", err)
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		badDACL,
		nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo: %v", err)
	}
	if _, err := Read(path); err == nil {
		t.Fatal("Read accepted file readable by Everyone")
	}
}

func TestCreateExclusiveAndCheckWindows(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "archive.tar")

	f, err := CreateExclusive(path)
	if err != nil {
		t.Fatalf("CreateExclusive: %v", err)
	}
	if _, err := f.WriteString("secret-data"); err != nil {
		_ = f.Close()
		t.Fatalf("WriteString: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := CreateExclusive(path); err == nil {
		t.Fatal("CreateExclusive overwrote existing file")
	}
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo: %v", err)
	}
	defer runtime.KeepAlive(sd)
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("Control: %v", err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("DACL is not protected (control=%#x)", ctrl)
	}
	if err := Check(path); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestSyncDirNoop(t *testing.T) {
	t.Parallel()
	if err := SyncDir(t.TempDir()); err != nil {
		t.Fatalf("SyncDir: %v", err)
	}
}

func TestMkdirAllProtectedDACLWindows(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "state")
	if err := MkdirAll(dir); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo: %v", err)
	}
	defer runtime.KeepAlive(sd)
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("Control: %v", err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("dir DACL is not protected (control=%#x)", ctrl)
	}
	if err := checkSecurityDescriptor(dir, sd); err != nil {
		t.Fatalf("checkSecurityDescriptor: %v", err)
	}
}
