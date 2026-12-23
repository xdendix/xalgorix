package config

import "testing"

// Bounded working context is on unless explicitly disabled.
func TestBoundedContextDefaultsOn(t *testing.T) {
	isolateEnvFiles(t)
	t.Setenv("XALGORIX_BOUNDED_CONTEXT", "")
	if !load().BoundedContext {
		t.Fatal("BoundedContext default = false, want true")
	}
	t.Setenv("XALGORIX_BOUNDED_CONTEXT", "false")
	if load().BoundedContext {
		t.Fatal("XALGORIX_BOUNDED_CONTEXT=false did not disable bounded context")
	}
}

func TestScanBudgetsDefaultToFiniteCapsAndZeroDisablesThem(t *testing.T) {
	isolateEnvFiles(t)
	for _, name := range []string{"XALGORIX_MAX_TOOL_CALLS", "XALGORIX_MAX_DURATION", "XALGORIX_MAX_TOKENS"} {
		t.Setenv(name, "")
	}
	cfg := load()
	if cfg.MaxToolCalls != 500 || cfg.MaxDurationSec != 3600 || cfg.MaxTokens != 2000000 {
		t.Fatalf("unexpected scan-budget defaults: calls=%d duration=%d tokens=%d", cfg.MaxToolCalls, cfg.MaxDurationSec, cfg.MaxTokens)
	}
	t.Setenv("XALGORIX_MAX_TOOL_CALLS", "0")
	t.Setenv("XALGORIX_MAX_DURATION", "0")
	t.Setenv("XALGORIX_MAX_TOKENS", "0")
	cfg = load()
	if cfg.MaxToolCalls != 0 || cfg.MaxDurationSec != 0 || cfg.MaxTokens != 0 {
		t.Fatalf("explicit zero must disable caps: calls=%d duration=%d tokens=%d", cfg.MaxToolCalls, cfg.MaxDurationSec, cfg.MaxTokens)
	}
}
