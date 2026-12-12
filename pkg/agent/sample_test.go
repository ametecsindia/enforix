package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"enforix.in/enforix/pkg/policy"
)

// The sample file must import as it is: same strict decoding as policy.preview/apply.
func TestSamplePolicyImports(t *testing.T) {
	b := SamplePolicy(time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC))
	src, err := parse[policySource](json.RawMessage(`{"policy":` + string(b) + `}`))
	if err != nil || src.Policy == nil {
		t.Fatal(err)
	}
	for _, i := range src.Policy.Validate() {
		if i.Severity == "error" {
			t.Fatalf("sample does not validate: %+v", i)
		}
	}
	if src.Policy.Mode != policy.ModeAudit || len(src.Policy.Rules) == 0 || len(src.Policy.Exceptions) != 1 || !strings.Contains(string(b), `"web_categories"`) {
		t.Fatalf("sample incomplete: %s", b)
	}
}
