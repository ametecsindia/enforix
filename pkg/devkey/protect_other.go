//go:build !windows

package devkey

// Non-Windows builds (development/test only) store the key with 0600 permissions.
func protect(b []byte) ([]byte, error)   { return b, nil }
func unprotect(b []byte) ([]byte, error) { return b, nil }
