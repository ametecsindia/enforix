//go:build !windows

package engine

import "sync"

// memCI stands in for App Control on non-Windows development builds so the
// pipeline can be exercised; it never claims enforcement.
type memCI struct {
	mu sync.Mutex
	m  map[string]string
}

var platformCI CIRunner = &memCI{m: map[string]string{}}

func (c *memCI) Activate(id, xml string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[id] = xml
	return nil
}
func (c *memCI) Remove(id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, id)
	return nil
}
func (c *memCI) Active(id string) (bool, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.m[id]; ok {
		return true, "development build: policy recorded, not enforced"
	}
	return false, "not deployed"
}

func refreshPolicy(devices bool) {}

// WatchPrograms is Windows-only; development builds have nothing to end.
func WatchPrograms(stop <-chan struct{}, ended, audited func(p RunningProgram, path, rule string)) {}

func syncBrowserGPO(want Desired) (bool, error) { return false, nil }
