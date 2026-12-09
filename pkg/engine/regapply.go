package engine

import (
	"encoding/json"
	"fmt"
	"sort"

	"enforix.in/enforix/pkg/winreg"
)

// Scope is a registry area an adapter manages. Name "*" means every value in
// the key (used for numbered list policies like URLBlocklist).
type Scope struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	// Default, when set, is the value Windows itself puts there (outside
	// Policies keys, e.g. ConsentStore "Allow"). That value is not a foreign
	// policy: ENFORIX may change it, and puts it back when it lets go.
	Default *winreg.Value `json:"default,omitempty"`
}

func scopeDefault(scopes []Scope, key, name string) *winreg.Value {
	for _, s := range scopes {
		if s.Key == key && s.Name == name {
			return s.Default
		}
	}
	return nil
}

// Desired is key -> name -> value.
type Desired map[string]map[string]winreg.Value

func (d Desired) set(key, name string, v winreg.Value) {
	if d[key] == nil {
		d[key] = map[string]winreg.Value{}
	}
	d[key][name] = v
}

// RegState is persisted by the engine between runs: what ENFORIX wrote.
type RegState struct {
	Written Desired `json:"written"`
}

// Snapshot holds the pre-apply values of the managed scope for rollback.
type Snapshot struct {
	Values map[string]map[string]winreg.Value `json:"values"`
}

type Conflict struct {
	Key, Name string
	Current   winreg.Value
	Wanted    *winreg.Value
}

func (c Conflict) String() string {
	return fmt.Sprintf(`HKLM\%s\%s is set by another policy source (value %v); ENFORIX did not overwrite it`, c.Key, c.Name, valStr(c.Current))
}

func valStr(v winreg.Value) string {
	if v.Type == "dword" {
		return fmt.Sprint(v.D)
	}
	return fmt.Sprintf("%q", v.S)
}

func scopeValues(r winreg.Registry, scopes []Scope) (map[string]map[string]winreg.Value, error) {
	out := map[string]map[string]winreg.Value{}
	for _, s := range scopes {
		vs, err := r.Values(s.Key)
		if err != nil {
			return nil, err
		}
		if out[s.Key] == nil {
			out[s.Key] = map[string]winreg.Value{}
		}
		for n, v := range vs {
			if s.Name == "*" || s.Name == n {
				out[s.Key][n] = v
			}
		}
	}
	return out, nil
}

func inScope(scopes []Scope, key, name string) bool {
	for _, s := range scopes {
		if s.Key == key && (s.Name == "*" || s.Name == name) {
			return true
		}
	}
	return false
}

// Change is one planned registry modification (for impact preview).
type Change struct {
	Key, Name string
	Old, New  *winreg.Value
}

func (c Change) String() string {
	switch {
	case c.New == nil:
		return fmt.Sprintf(`remove HKLM\%s\%s`, c.Key, c.Name)
	case c.Old == nil:
		return fmt.Sprintf(`set HKLM\%s\%s = %s`, c.Key, c.Name, valStr(*c.New))
	default:
		return fmt.Sprintf(`change HKLM\%s\%s %s -> %s`, c.Key, c.Name, valStr(*c.Old), valStr(*c.New))
	}
}

// plan computes the changes needed, never touching values that ENFORIX did
// not write itself (those are reported as conflicts: §19 "never silently
// overwrite existing enterprise policies").
func plan(r winreg.Registry, scopes []Scope, want Desired, st RegState) ([]Change, []Conflict, error) {
	cur, err := scopeValues(r, scopes)
	if err != nil {
		return nil, nil, err
	}
	type kn struct{ k, n string }
	names := map[kn]bool{}
	for k, vs := range cur {
		for n := range vs {
			names[kn{k, n}] = true
		}
	}
	for k, vs := range want {
		for n := range vs {
			if !inScope(scopes, k, n) {
				return nil, nil, fmt.Errorf("adapter bug: %s\\%s outside managed scope", k, n)
			}
			names[kn{k, n}] = true
		}
	}
	for k, vs := range st.Written {
		for n := range vs {
			names[kn{k, n}] = true
		}
	}
	keys := make([]kn, 0, len(names))
	for x := range names {
		keys = append(keys, x)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].k+"\\"+keys[i].n < keys[j].k+"\\"+keys[j].n })
	// A list key (scope "*") holding any value ENFORIX didn't write belongs
	// to another policy source (GPO/MDM); merging into it is unsafe, so the
	// whole key is left alone.
	foreignList := map[string]bool{}
	for _, s := range scopes {
		if s.Name != "*" {
			continue
		}
		for n, v := range cur[s.Key] {
			if w, ok := st.Written[s.Key][n]; !ok || w != v {
				foreignList[s.Key] = true
			}
		}
	}
	var ch []Change
	var cf []Conflict
	for _, x := range keys {
		if foreignList[x.k] {
			if c, ok := cur[x.k][x.n]; ok {
				if w, ok2 := st.Written[x.k][x.n]; !ok2 || w != c {
					cf = append(cf, Conflict{x.k, x.n, c, nil})
				}
			}
			continue
		}
		c, hasC := cur[x.k][x.n]
		d, hasD := want[x.k][x.n]
		w, hasW := st.Written[x.k][x.n]
		dflt := scopeDefault(scopes, x.k, x.n)
		if !hasD && dflt != nil {
			if !hasW {
				continue // never ours: leave whatever is there
			}
			d, hasD = *dflt, true // letting go: put the Windows default back
		}
		if hasC == hasD && c == d {
			continue
		}
		if hasC && !(hasW && w == c) && !(dflt != nil && !hasW && c == *dflt) {
			// present value we didn't write (or someone changed ours)
			var wp *winreg.Value
			if hasD {
				wp = &d
			}
			cf = append(cf, Conflict{x.k, x.n, c, wp})
			continue
		}
		var op, np *winreg.Value
		if hasC {
			cc := c
			op = &cc
		}
		if hasD {
			dd := d
			np = &dd
		}
		ch = append(ch, Change{x.k, x.n, op, np})
	}
	return ch, cf, nil
}

// apply executes changes and returns the new RegState. Values held by
// conflicts are excluded from Written.
func apply(r winreg.Registry, changes []Change, want Desired) (RegState, error) {
	for _, c := range changes {
		var err error
		if c.New == nil {
			err = r.Delete(c.Key, c.Name)
		} else {
			err = r.Set(c.Key, c.Name, *c.New)
		}
		if err != nil {
			return RegState{}, fmt.Errorf("%s: %w", c, err)
		}
	}
	st := RegState{Written: Desired{}}
	for k, vs := range want {
		for n, v := range vs {
			cur, _ := r.Values(k)
			if cur[n] == v {
				st.Written.set(k, n, v)
			}
		}
	}
	return st, nil
}

func restore(r winreg.Registry, scopes []Scope, snap Snapshot) error {
	cur, err := scopeValues(r, scopes)
	if err != nil {
		return err
	}
	for k, vs := range cur {
		for n := range vs {
			if _, ok := snap.Values[k][n]; !ok {
				if err := r.Delete(k, n); err != nil {
					return err
				}
			}
		}
	}
	for k, vs := range snap.Values {
		for n, v := range vs {
			if err := r.Set(k, n, v); err != nil {
				return err
			}
		}
	}
	return nil
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
