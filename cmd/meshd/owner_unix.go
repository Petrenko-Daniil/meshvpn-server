//go:build unix

package main

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// adoptOwner gives path the owner and group of the existing directory refDir.
// Ownership is changed only when restore runs as root; otherwise the file
// already belongs to the caller and the call is a no-op after the check.
//
// refDir must be a real directory: a symlink is refused rather than followed,
// so a link planted in the target location cannot pick the owner. path is
// changed with Lchown, so a symlink at path is re-owned itself and its target
// is never touched.
func adoptOwner(path, refDir string) error {
	fi, err := os.Lstat(refDir)
	if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink; refusing to take ownership from it", refDir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", refDir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot read owner of %s", refDir)
	}
	if os.Geteuid() != 0 {
		return nil
	}
	return os.Lchown(path, int(st.Uid), int(st.Gid)) //nolint:gosec // uid/gid come from the kernel
}
