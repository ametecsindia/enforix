// Package winreg abstracts the HKLM registry so enforcement logic can be
// unit-tested on any OS. The Windows implementation is in reg_windows.go.
package winreg

import (
	"sort"
	"strings"
	"sync"
)

type Value struct {
	Type string `json:"t"` // "dword" | "sz"
	D    uint32 `json:"d,omitempty"`
	S    string `json:"s,omitempty"`
}

func DWORD(v uint32) Value { return Value{Type: "dword", D: v} }
func SZ(s string) Value    { return Value{Type: "sz", S: s} }

// Registry operates on HKEY_LOCAL_MACHINE paths like `SOFTWARE\Policies\...`.
type Registry interface {
	Values(key string) (map[string]Value, error) // missing key => empty map, nil
	Set(key, name string, v Value) error         // creates key as needed
	Delete(key, name string) error               // missing => nil
}

// Mem is an in-memory Registry for tests and non-Windows builds.
type Mem struct {
	mu sync.Mutex
	m  map[string]map[string]Value
}

func NewMem() *Mem { return &Mem{m: map[string]map[string]Value{}} }

func norm(k string) string { return strings.ToLower(strings.Trim(k, `\`)) }

func (r *Mem) Values(key string) (map[string]Value, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]Value{}
	for n, v := range r.m[norm(key)] {
		out[n] = v
	}
	return out, nil
}

func (r *Mem) Set(key, name string, v Value) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := norm(key)
	if r.m[k] == nil {
		r.m[k] = map[string]Value{}
	}
	r.m[k][name] = v
	return nil
}

func (r *Mem) Delete(key, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.m[norm(key)], name)
	return nil
}

// Dump is for test diagnostics.
func (r *Mem) Dump() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for k, vs := range r.m {
		for n, v := range vs {
			out = append(out, k+`\`+n+"="+v.S+string(rune('0'+v.D)))
		}
	}
	sort.Strings(out)
	return out
}
