package central

import (
	"bytes"
	"encoding/json"
	"strings"
)

var acronyms = map[string]string{"pc": "PC", "pcs": "PCs", "mfa": "MFA", "id": "ID", "gstin": "GSTIN", "url": "URL"}

// auditAction turns "customer.deleted" into "Customer deleted".
func auditAction(a string) string {
	w := strings.Fields(strings.NewReplacer(".", " ", "_", " ").Replace(a))
	for i, x := range w {
		if up, ok := acronyms[strings.ToLower(x)]; ok {
			w[i] = up
		}
	}
	s := strings.Join(w, " ")
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// auditDetail shows an entry's JSON detail as plain "Name: value" lines, in
// the order it was written. Anything that isn't a JSON object is shown as text.
// The raw JSON stays in the CSV export.
func auditDetail(det string) string {
	det = strings.TrimSpace(det)
	if det == "" || det == "null" {
		return ""
	}
	dec := json.NewDecoder(strings.NewReader(det))
	dec.UseNumber()
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return e(clip(det, 300))
	}
	var out []string
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return e(clip(det, 300))
		}
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			return e(clip(det, 300))
		}
		var v string
		var list []string
		if json.Unmarshal(raw, &list) == nil {
			v = strings.Join(list, ", ")
		} else if json.Unmarshal(raw, &v) != nil { // number, bool, other list or object
			var b bytes.Buffer
			json.Compact(&b, raw)
			v = b.String()
			switch v {
			case "true":
				v = "Yes"
			case "false":
				v = "No"
			}
		}
		if v == "" || v == "null" {
			continue
		}
		name := auditAction(k.(string))
		out = append(out, `<b>`+e(name)+`:</b> `+e(clip(v, 200)))
	}
	return strings.Join(out, "<br>")
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
