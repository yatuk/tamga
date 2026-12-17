package main

import (
	"strings"
	"testing"
)

// The startup line names the state, and says so when the policy enables a
// classifier the proxy does not have.
func TestClassifierModeMessage(t *testing.T) {
	tests := []struct {
		enabled, configured bool
		want                string
	}{
		{false, false, "TAMGA_CLASSIFIER_ADDR is not set"},
		{false, true, "does not enable it"},
		{true, true, "enabled is true"},
		{true, false, "failed scan"},
	}
	for _, tt := range tests {
		if got := classifierModeMessage(tt.enabled, tt.configured); !strings.Contains(got, tt.want) {
			t.Errorf("enabled %v, configured %v: %q, want it to contain %q", tt.enabled, tt.configured, got, tt.want)
		}
	}
}
