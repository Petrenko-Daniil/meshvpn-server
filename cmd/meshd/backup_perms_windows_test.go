//go:build windows

package main

import (
	"runtime"
	"testing"

	"golang.org/x/sys/windows"

	"meshvpn.local/server/internal/privfile"
)

func assertPrivateFile(t *testing.T, path string) {
	t.Helper()
	if err := privfile.Check(path); err != nil {
		t.Fatalf("%s DACL check failed: %v", path, err)
	}
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	defer runtime.KeepAlive(sd)
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("Control(%s): %v", path, err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("%s DACL is not protected (control=%#x)", path, ctrl)
	}
}
