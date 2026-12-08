package licensing

import "testing"

func TestGSTIN(t *testing.T) {
	// valid published example GSTINs
	for _, g := range []string{"27AAPFU0939F1ZV", "29AAGCB7383J1Z4"} {
		if !ValidGSTIN(g) {
			t.Errorf("%s rejected", g)
		}
	}
	if ValidGSTIN("27AAPFU0939F1ZX") || ValidGSTIN("ABC") {
		t.Error("bad GSTIN accepted")
	}
}

func TestComputeGST(t *testing.T) {
	// ₹1,500 at 18% => ₹270 tax, ₹1,770 total (blueprint example)
	x := ComputeGST(150000, 1800, "36", "27")
	if x.IGSTPaise != 27000 || x.TotalPaise != 177000 {
		t.Fatalf("%+v", x)
	}
	y := ComputeGST(25*150000, 1800, "36", "36")
	if y.CGSTPaise+y.SGSTPaise != 675000 || y.TotalPaise != 4425000 || y.IGSTPaise != 0 {
		t.Fatalf("%+v", y)
	}
}
