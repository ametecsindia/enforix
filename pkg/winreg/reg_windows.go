//go:build windows

package winreg

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

// HKLM is the real machine registry, 64-bit view.
type HKLM struct{}

func (HKLM) Values(key string) (map[string]Value, error) {
	out := map[string]Value{}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if s, _, err := k.GetStringValue(n); err == nil {
			out[n] = SZ(s)
		} else if d, _, err := k.GetIntegerValue(n); err == nil {
			out[n] = DWORD(uint32(d))
		}
	}
	return out, nil
}

func (HKLM) Set(key, name string, v Value) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, key, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer k.Close()
	if v.Type == "dword" {
		return k.SetDWordValue(name, v.D)
	}
	return k.SetStringValue(name, v.S)
}

func (HKLM) Delete(key, name string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.SET_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}
