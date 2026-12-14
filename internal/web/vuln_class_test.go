package web

import (
	"encoding/json"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

func TestVulnToSummaryPreservesAndInfersClass(t *testing.T) {
	tests := []struct {
		name string
		vuln reporting.Vulnerability
		want string
	}{
		{
			name: "explicit backend classification",
			vuln: reporting.Vulnerability{
				Title:     "Cross-account order access",
				VulnClass: "bola",
			},
			want: "bola",
		},
		{
			name: "legacy finding inferred from report",
			vuln: reporting.Vulnerability{
				Title:       "BFLA: regular user can invoke admin action",
				Description: "Broken function level authorization",
			},
			want: "bfla",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := vulnToSummary(tt.vuln)
			if got.VulnClass != tt.want {
				t.Fatalf("VulnClass = %q, want %q", got.VulnClass, tt.want)
			}
			payload, err := json.Marshal(got)
			if err != nil {
				t.Fatalf("marshal summary: %v", err)
			}
			var api map[string]any
			if err := json.Unmarshal(payload, &api); err != nil {
				t.Fatalf("unmarshal summary: %v", err)
			}
			if api["vuln_class"] != tt.want {
				t.Fatalf("API vuln_class = %v, want %q", api["vuln_class"], tt.want)
			}
		})
	}
}
