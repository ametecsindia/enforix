package central

import "testing"

func TestAuditFormat(t *testing.T) {
	if g := auditAction("customer.pcs_revoked"); g != "Customer PCs revoked" {
		t.Fatal(g)
	}
	if g := auditAction("staff.mfa_id"); g != "Staff MFA ID" {
		t.Fatal(g)
	}
	if g := auditDetail(`{"name":"A<b>","block":["x.io","y.io"],"ok":true,"n":3,"empty":""}`); g != `<b>Name:</b> A&lt;b&gt;<br><b>Block:</b> x.io, y.io<br><b>Ok:</b> Yes<br><b>N:</b> 3` {
		t.Fatal(g)
	}
	if g := auditDetail(`"plain"`); g != `&#34;plain&#34;` {
		t.Fatal(g)
	}
}
