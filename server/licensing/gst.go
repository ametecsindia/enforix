package licensing

import (
	"regexp"
	"strings"
)

var gstinRe = regexp.MustCompile(`^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$`)

// ValidGSTIN checks the GSTIN structure and its mod-36 check character.
func ValidGSTIN(g string) bool {
	g = strings.ToUpper(strings.TrimSpace(g))
	if !gstinRe.MatchString(g) {
		return false
	}
	const cs = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	sum := 0
	for i := 0; i < 14; i++ {
		v := strings.IndexByte(cs, g[i])
		f := 1
		if i%2 == 1 {
			f = 2
		}
		p := v * f
		sum += p/36 + p%36
	}
	return cs[(36-sum%36)%36] == g[14]
}

// Tax is a GST split in paise (integer arithmetic, no float rounding drift).
type Tax struct {
	BasePaise  int64 `json:"base_paise"`
	CGSTPaise  int64 `json:"cgst_paise"`
	SGSTPaise  int64 `json:"sgst_paise"`
	IGSTPaise  int64 `json:"igst_paise"`
	TotalPaise int64 `json:"total_paise"`
	RateBP     int   `json:"rate_bp"` // basis points, 1800 = 18%
}

// ComputeGST: intra-state supply => CGST+SGST (half each); inter-state =>
// IGST. Rate and supplier state are configuration owned by Ametecs accounts.
func ComputeGST(basePaise int64, rateBP int, supplierState, placeOfSupply string) Tax {
	t := Tax{BasePaise: basePaise, RateBP: rateBP}
	tax := (basePaise*int64(rateBP) + 5000) / 10000 // round half up to the paisa
	if supplierState == placeOfSupply {
		t.CGSTPaise = tax / 2
		t.SGSTPaise = tax - t.CGSTPaise
	} else {
		t.IGSTPaise = tax
	}
	t.TotalPaise = basePaise + tax
	return t
}
