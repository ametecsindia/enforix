//go:build !windows

package posture

import (
	"context"
	"errors"
)

// Collect is only available on Windows.
func Collect(ctx context.Context) (*Facts, error) {
	return nil, errors.New("posture collection requires Windows")
}
