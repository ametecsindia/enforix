//go:build windows

package winreg

import (
	"errors"
	"strings"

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
	k.Close()
	pruneEmpty(key)
	return nil
}

// pruneEmpty removes policy keys left with no values and no subkeys (e.g.
// SOFTWARE\Policies\Google\Chrome after recovery or uninstall), walking up
// but never above SOFTWARE\Policies. Keys with any content are untouched.
func pruneEmpty(key string) {
	const root = `software\policies`
	for {
		key = strings.Trim(key, `\`)
		lk := strings.ToLower(key)
		if !strings.HasPrefix(lk, root+`\`) {
			return
		}
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
		if err != nil {
			return
		}
		st, err := k.Stat()
		k.Close()
		if err != nil || st.SubKeyCount > 0 || st.ValueCount > 0 {
			return
		}
		if registry.DeleteKey(registry.LOCAL_MACHINE, key) != nil {
			return
		}
		key = key[:strings.LastIndex(key, `\`)]
	}
}

// PruneEmptyTree removes every key under key (and key itself) that holds no values,
// deepest first. Used on uninstall after Group Policy has removed ENFORIX's
// browser values and left their empty keys behind. Keys with values stay.
func PruneEmptyTree(key string) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
	if err != nil {
		return
	}
	subs, _ := k.ReadSubKeyNames(-1)
	k.Close()
	for _, s := range subs {
		PruneEmptyTree(key + `\` + s)
	}
	pruneEmpty(key)
}
