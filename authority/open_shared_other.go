//go:build !windows

package authority

import "os"

func openSharedRead(path string) (*os.File, error) {
	return os.Open(path) //nolint:gosec // G304: operator-configured TLS cert/key path
}
