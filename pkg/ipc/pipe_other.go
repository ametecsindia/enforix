//go:build !windows

package ipc

import "errors"

// Call is only available on Windows.
func Call(cmd string, args any) (*Response, error) {
	return nil, errors.New("the ENFORIX service pipe is only available on Windows")
}
