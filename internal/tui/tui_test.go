package tui

import (
	"strings"
	"testing"

	"github.com/xdendix/xalgorix/v4/internal/agent"
	"github.com/xdendix/xalgorix/v4/internal/config"
	"github.com/xdendix/xalgorix/v4/internal/scanctx"
)

func TestHumanizeTokens(t *testing.T) {
	cases := map[int]string{
		0:         "0",
		640:       "640",
		5000:      "5k",
		812_000:   "812k",
		2_000_000: "2.00M",
		2_340_000: "2.34M",
	}
	for in, want := range cases {
		if got := humanizeTokens(in); got != want {
			t.Errorf("humanizeTokens(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestIsLocalProvider(t *testing.T) {
	local := []*config.Config{
		{LLMProvider: "ollama"},
		{OllamaCompatible: true},
		{APIBase: "http://localhost:11434"},
		{APIBase: "http://127.0.0.1:11434/v1"},
		{LLM: "ollama/llama3.3"},
	}
	for _, c := range local {
		if !isLocalProvider(c) {
			t.Errorf("isLocalProvider(%+v) = false, want true", c)
		}
	}
	remote := []*config.Config{
		{LLMProvider: "openai", LLM: "openai/gpt-5.4"},
		{LLMProvider: "minimax", APIBase: "https://api.minimax.io/v1"},
		nil,
	}
	for _, c := range remote {
		if isLocalProvider(c) {
			t.Errorf("isLocalProvider(%+v) = true, want false", c)
		}
	}
}

func TestFormatCostNote(t *testing.T) {
	// No tokens → stays silent.
	if got := FormatCostNote(&config.Config{}, 0, 0); got != "" {
		t.Errorf("FormatCostNote(_, 0) = %q, want empty", got)
	}

	// Remote provider: names the provider bill, the hosted nudge, and the URL.
	remote := FormatCostNote(&config.Config{LLMProvider: "openai"}, 2_000_000, 0)
	for _, want := range []string{
		"2.00M tokens",
		"billed to your own LLM provider",
		"1 credit per",
		"xalgorix.com/hosted-vs-self-hosted",
	} {
		if !strings.Contains(remote, want) {
			t.Errorf("remote cost note missing %q:\n%s", want, remote)
		}
	}

	// A provider-reported charge is printed as the scan's cost.
	charged := FormatCostNote(&config.Config{LLMProvider: "openrouter"}, 2_000_000, 1.23456)
	if !strings.Contains(charged, "reported a charge of $1.2346") {
		t.Errorf("cost note missing the reported charge:\n%s", charged)
	}

	// Local provider: must NOT claim a provider bill.
	local := FormatCostNote(&config.Config{LLMProvider: "ollama"}, 500_000, 0)
	if strings.Contains(local, "billed to your own LLM provider") {
		t.Errorf("local cost note wrongly claims a provider bill:\n%s", local)
	}
	if !strings.Contains(local, "local model") {
		t.Errorf("local cost note should mention the local model:\n%s", local)
	}
}

func TestPrepareCLIScanContextPersistsPerTargetAndFreshStartsAtH1(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	target := "http://127.0.0.1:3000/matomo/"
	first, err := prepareCLIScanContext(cfg, []string{target}, false)
	if err != nil {
		t.Fatalf("prepare first context: %v", err)
	}
	first.Ledger.Upsert(scanctx.Hypothesis{VulnClass: "ssti", Endpoint: "/matomo/"})

	resumed, err := prepareCLIScanContext(cfg, []string{target}, false)
	if err != nil {
		t.Fatalf("prepare resumed context: %v", err)
	}
	if resumed.ID != first.ID || resumed.Ledger.Len() != 1 {
		t.Fatalf("default context did not restore persisted state: id=%q hypotheses=%d", resumed.ID, resumed.Ledger.Len())
	}

	fresh, err := prepareCLIScanContext(cfg, []string{target}, true)
	if err != nil {
		t.Fatalf("prepare fresh context: %v", err)
	}
	if fresh.ID == first.ID || fresh.Ledger.Len() != 0 {
		t.Fatalf("fresh context reused state: id=%q hypotheses=%d", fresh.ID, fresh.Ledger.Len())
	}
	if got := fresh.Ledger.Upsert(scanctx.Hypothesis{VulnClass: "ssti", Endpoint: "/matomo/"}).ID; got != "H-1" {
		t.Fatalf("first fresh hypothesis ID = %q, want H-1", got)
	}

	otherTarget := []string{"http://127.0.0.1:5050/matomo/"}
	otherPath := []string{"http://127.0.0.1:3000/"}
	if cliTargetKey(otherTarget) == cliTargetKey([]string{target}) ||
		cliTargetKey(otherPath) == cliTargetKey([]string{target}) {
		t.Fatal("target port and path must both contribute to CLI scan-state isolation")
	}
	first.Close()
	resumed.Close()
	fresh.Close()
}

func TestOnlyTheRootAgentsFinishEndsTheCLIRun(t *testing.T) {
	const root = "agent_1"
	if rootFinished(agent.Event{Type: "finished", AgentID: "agent_2"}, root) {
		t.Error("a subagent's finished event must not end the run")
	}
	if !rootFinished(agent.Event{Type: "finished", AgentID: root}, root) {
		t.Error("the root agent's finished event must end the run")
	}
	if !rootFinished(agent.Event{Type: "finished"}, root) {
		t.Error("an unattributed finished event must still end the run")
	}
	if rootFinished(agent.Event{Type: "message", AgentID: root}, root) {
		t.Error("only finished events end the run")
	}
}
