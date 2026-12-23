package reporting

import "testing"

func TestCollectReconSummaryIPv4DistinguishesVersionAndNonCanonicalAddress(t *testing.T) {
	summary := CollectReconSummary([]Event{{
		Type:   "tool_result",
		Output: "Target resolved to 10.0.0.1 and 169.254.169.254; version 1.2.3.4; noncanonical 010.0.0.1",
	}})
	if len(summary.IPAddresses) != 2 || summary.IPAddresses[0] != "10.0.0.1" || summary.IPAddresses[1] != "169.254.169.254" {
		t.Fatalf("unexpected IPv4 results: %#v", summary.IPAddresses)
	}
}
