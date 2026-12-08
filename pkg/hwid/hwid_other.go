//go:build !windows

package hwid

// Get is unavailable off Windows; trial activation then fails closed.
func Get() string { return "" }
