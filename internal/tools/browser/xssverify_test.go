package browser

import (
	"strings"
	"testing"
	"time"

	"github.com/xdendix/xalgorix/v4/internal/scanctx"
)

func TestPathTemplateXSSURL(t *testing.T) {
	got, err := pathTemplateXSSURL("http://127.0.0.1:3310/dashboard/snapshot/?orgId=1", "41174091")
	if err != nil || got != "http://127.0.0.1:3310/dashboard/snapshot/{{constructor.constructor(%27window.__xss=41174091%27)()}}?orgId=1" {
		t.Fatalf("unexpected route probe URL %q, err=%v", got, err)
	}
	for _, route := range []string{"http://127.0.0.1:3310/", "file:///tmp/page", "http://127.0.0.1:3310/path#fragment"} {
		if got, err := pathTemplateXSSURL(route, "41174091"); err == nil {
			t.Fatalf("invalid candidate route %q produced %q", route, got)
		}
	}
}

func TestExecSignalSinkRecordClearAndBound(t *testing.T) {
	ctxID := "xss-sink-" + t.Name()
	t.Cleanup(func() { cleanupExecSignalContext(ctxID) })
	clearExecSignals(ctxID)

	recordExecSignal(ctxID, ExecSignal{Kind: "dialog:alert", Message: "hello", At: time.Now()})
	if got := execSignalsFor(ctxID); len(got) != 1 || got[0].Message != "hello" {
		t.Fatalf("expected 1 recorded signal, got %#v", got)
	}

	// Bounded to maxExecSignalsPerCtx.
	for i := 0; i < maxExecSignalsPerCtx+10; i++ {
		recordExecSignal(ctxID, ExecSignal{Kind: "dialog:alert", Message: "m"})
	}
	if got := len(execSignalsFor(ctxID)); got != maxExecSignalsPerCtx {
		t.Fatalf("expected sink bounded to %d, got %d", maxExecSignalsPerCtx, got)
	}

	clearExecSignals(ctxID)
	if got := execSignalsFor(ctxID); got != nil {
		t.Fatalf("expected empty sink after clear, got %#v", got)
	}
}

func TestMatchExecNonce(t *testing.T) {
	signals := []ExecSignal{
		{Kind: "dialog:alert", Message: "some other dialog"},
		{Kind: "dialog:alert", Message: "payload fired: XV-8f3a done"},
	}
	if _, ok := matchExecNonce(signals, ""); ok {
		t.Fatal("empty nonce must never match")
	}
	if _, ok := matchExecNonce(signals, "NOPE"); ok {
		t.Fatal("unrelated nonce must not match")
	}
	// Case-insensitive substring.
	m, ok := matchExecNonce(signals, "xv-8f3a")
	if !ok || !strings.Contains(m.Message, "XV-8f3a") {
		t.Fatalf("expected case-insensitive nonce match, got ok=%v msg=%q", ok, m.Message)
	}
}

func TestFinalizeXSSVerdictConfirmedRecordsLedger(t *testing.T) {
	ctxID := "xss-confirm-" + t.Name()
	t.Cleanup(func() { cleanupExecSignalContext(ctxID) })
	sc := scanctx.New(ctxID, "")
	scanctx.Activate(sc)
	defer scanctx.Deactivate(ctxID)

	signals := []ExecSignal{{Kind: "dialog:alert", Message: "XV-abc123", URL: "https://app/x"}}
	res := finalizeXSSVerdict(ctxID, "https://app/search?q=payload", "", "XV-abc123", "q", signals)

	if ok, _ := res.Metadata["xss_confirmed"].(bool); !ok {
		t.Fatalf("expected xss_confirmed=true, got metadata %#v (output: %s)", res.Metadata, res.Output)
	}
	if !strings.Contains(res.Output, "Browser-confirmed XSS") {
		t.Fatalf("expected a confirmation message, got: %s", res.Output)
	}

	all := sc.Ledger.All()
	if len(all) != 1 {
		t.Fatalf("expected 1 ledger hypothesis, got %d", len(all))
	}
	h := all[0]
	if h.VulnClass != "xss" || h.Parameter != "q" || h.Endpoint != "/search" {
		t.Fatalf("unexpected hypothesis identity: class=%q param=%q endpoint=%q", h.VulnClass, h.Parameter, h.Endpoint)
	}
	if len(h.Evidence) != 1 || h.Evidence[0].Kind != "exploit" {
		t.Fatalf("expected one exploit evidence, got %#v", h.Evidence)
	}
	if h.Status != scanctx.HypothesisProven {
		t.Fatalf("expected deterministic browser execution to mark the hypothesis proven, got %q", h.Status)
	}
}

func TestFinalizeXSSVerdictNotConfirmed(t *testing.T) {
	ctxID := "xss-noconfirm-" + t.Name()
	t.Cleanup(func() { cleanupExecSignalContext(ctxID) })
	sc := scanctx.New(ctxID, "")
	scanctx.Activate(sc)
	defer scanctx.Deactivate(ctxID)

	// Unrelated dialog fired, but not our nonce.
	res := finalizeXSSVerdict(ctxID, "https://app/x", "", "XV-zzz", "q",
		[]ExecSignal{{Kind: "dialog:alert", Message: "cookie consent"}})
	if ok, _ := res.Metadata["xss_confirmed"].(bool); ok {
		t.Fatal("expected xss_confirmed=false when the nonce did not fire")
	}
	if !strings.Contains(res.Output, "unrelated signal") {
		t.Fatalf("expected mention of unrelated execution signals, got: %s", res.Output)
	}
	if sc.Ledger.Len() != 0 {
		t.Fatalf("expected no ledger writes when unconfirmed, got %d", sc.Ledger.Len())
	}

	// No dialogs at all → guidance to use a dialog payload.
	res2 := finalizeXSSVerdict(ctxID, "https://app/x", "", "XV-zzz", "q", nil)
	if ok, _ := res2.Metadata["xss_confirmed"].(bool); ok {
		t.Fatal("expected xss_confirmed=false with no signals")
	}
	if !strings.Contains(res2.Output, "alert('XV-zzz')") {
		t.Fatalf("expected a suggested dialog payload carrying the nonce, got: %s", res2.Output)
	}
}

func TestFinalizeXSSVerdictConfirmsConsoleAndDOMSignals(t *testing.T) {
	// verify_xss now accepts dialog, console, and DOM-marker execution oracles.
	// Each flows through the same sink + verdict + ledger path, so a signal of
	// any kind carrying the nonce confirms XSS and records evidence.
	for _, kind := range []string{"console:log", "console:error", "dom:marker"} {
		t.Run(kind, func(t *testing.T) {
			ctxID := "xss-kind-" + strings.ReplaceAll(kind, ":", "-")
			sc := scanctx.New(ctxID, "")
			scanctx.Activate(sc)
			defer scanctx.Deactivate(ctxID)

			signals := []ExecSignal{{Kind: kind, Message: "prefix XV-kind-9 suffix"}}
			res := finalizeXSSVerdict(ctxID, "https://app/search?q=1", "", "XV-kind-9", "q", signals)
			if ok, _ := res.Metadata["xss_confirmed"].(bool); !ok {
				t.Fatalf("expected confirmed for kind %s, got metadata %#v (%s)", kind, res.Metadata, res.Output)
			}
			all := sc.Ledger.All()
			if len(all) != 1 || all[0].VulnClass != "xss" {
				t.Fatalf("expected 1 xss hypothesis for kind %s, got %d", kind, len(all))
			}
			if len(all[0].Evidence) != 1 {
				t.Fatalf("expected one evidence entry for kind %s", kind)
			}
		})
	}
}

func TestVerifyXSSErrorPaths(t *testing.T) {
	ctxID := "xss-err-" + t.Name()

	// Missing nonce → corrective error, no browser needed.
	if res, _ := verifyXSS(ctxID, "https://app/x", "", "", "", ""); res.Error == "" || !strings.Contains(res.Error, "nonce is required") {
		t.Fatalf("expected nonce-required error, got %#v", res)
	}
	// Nonce present but no browser launched → clear "launch first" error.
	if res, _ := verifyXSS(ctxID, "https://app/x", "XV-1", "", "", ""); res.Error == "" || !strings.Contains(res.Error, "browser not launched") {
		t.Fatalf("expected browser-not-launched error, got %#v", res)
	}
}

func TestParseFormBody(t *testing.T) {
	// Order + duplicates preserved; empty pairs skipped; leading '?' tolerated.
	got := parseFormBody("?a=1&b=2&a=3&&c=")
	want := [][2]string{{"a", "1"}, {"b", "2"}, {"a", "3"}, {"c", ""}}
	if len(got) != len(want) {
		t.Fatalf("expected %d pairs, got %d (%#v)", len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("pair %d: expected %v, got %v", i, want[i], got[i])
		}
	}

	// A percent-encoded value is decoded once (so the browser re-encodes cleanly).
	if got := parseFormBody("q=%3Cscript%3E"); len(got) != 1 || got[0] != [2]string{"q", "<script>"} {
		t.Fatalf("expected single-decoded value, got %#v", got)
	}

	// A bare key with no '=' is a present-but-empty field.
	if got := parseFormBody("flag"); len(got) != 1 || got[0] != [2]string{"flag", ""} {
		t.Fatalf("expected bare key as empty-valued field, got %#v", got)
	}

	if got := parseFormBody("   "); got != nil {
		t.Fatalf("expected nil for blank body, got %#v", got)
	}
}

func TestBuildXSSFormHTMLPOST(t *testing.T) {
	// The action and a payload carrying '<', '>', quotes must be HTML-escaped in
	// the attribute context so the markup stays well-formed (the browser decodes
	// the attribute back to the raw payload and URL-encodes it at submit).
	h := buildXSSFormHTML("https://app/search", `q=<svg onload=alert('XV-1')>`)
	for _, want := range []string{
		`method="POST"`,
		`action="https://app/search"`,
		`id="xssverify"`,
		`name="q"`,
		`value="&lt;svg onload=alert(&#39;XV-1&#39;)&gt;"`,
	} {
		if !strings.Contains(h, want) {
			t.Fatalf("expected form HTML to contain %q, got:\n%s", want, h)
		}
	}
	// The raw, unescaped payload must NOT leak into the markup (that would break
	// the attribute and change what gets submitted).
	if strings.Contains(h, "<svg onload=") {
		t.Fatalf("payload must be HTML-escaped in the attribute, got:\n%s", h)
	}
}

func TestPathTemplateXSSURLExprAndRejectsBadExpr(t *testing.T) {
	got, err := pathTemplateXSSURL("http://127.0.0.1:3310/dashboard/snapshot/", "12345*23456")
	if err != nil || !strings.Contains(got, "window.__xss=12345*23456") {
		t.Fatalf("unexpected expr URL %q, err=%v", got, err)
	}
	for _, bad := range []string{"", "0", "-5", "1;alert(1)", "1*2*3"} {
		if got, err := pathTemplateXSSURL("http://127.0.0.1:3310/a/", bad); err == nil {
			t.Fatalf("bad expr %q produced %q", bad, got)
		}
	}
}

func TestFinalizeXSSVerdictRejectsEchoedConsoleAndDOMURL(t *testing.T) {
	ctxID := "xss-fp-" + t.Name()
	sc := scanctx.New(ctxID, "")
	scanctx.Activate(sc)
	defer scanctx.Deactivate(ctxID)

	rawURL := "https://app.example/article/{{constructor.constructor(%27window.__xss=580911506%27)()}}"
	fp := []ExecSignal{
		{Kind: "console:log", Message: "Final Canonical URL: " + rawURL},
		{Kind: "dom:marker", Message: "404 " + rawURL},
	}
	if res := finalizeXSSVerdict(ctxID, rawURL, "", "580911506", "path", fp); res.Metadata["xss_confirmed"] == true {
		t.Fatalf("expected FP rejected, got %#v", res)
	}
	exact := []ExecSignal{{Kind: "console:log", Message: "580911506"}}
	if res := finalizeXSSVerdict(ctxID, rawURL, "", "580911506", "path", exact); res.Metadata["xss_confirmed"] != true {
		t.Fatalf("expected exact console marker confirmed, got %#v", res)
	}
	if res := finalizeXSSVerdict(ctxID, "https://app/x", "q=580911506", "580911506", "q",
		[]ExecSignal{{Kind: "dom:marker", Message: "580911506"}}); res.Metadata["xss_confirmed"] == true {
		t.Fatalf("POST body reflected into the DOM must not confirm, got %#v", res)
	}
	if res := finalizeXSSVerdict(ctxID, "https://app/x?q=580911506", "", "580911506", "q",
		[]ExecSignal{{Kind: "dialog:alert", Message: "https://app/x?q=580911506"}}); res.Metadata["xss_confirmed"] == true {
		t.Fatalf("alert(location.href) echo must not confirm, got %#v", res)
	}
	if res := finalizeXSSVerdict(ctxID, "https://app/x?q=%3Cscript%3Ealert%28%27580911506%27%29%3C%2Fscript%3E", "", "580911506", "q",
		[]ExecSignal{{Kind: "dialog:alert", Message: "580911506"}}); res.Metadata["xss_confirmed"] != true {
		t.Fatalf("a real dialog oracle must remain confirmable, got %#v", res)
	}
}

func TestMatchExecNonceLengthAndBoundary(t *testing.T) {
	sigs := []ExecSignal{{Kind: "dialog:alert", Message: "abc 91234 XV-12"}}
	for _, bad := range []string{"a", "123", "1234", "XV-1"} {
		if _, ok := matchExecNonce(sigs, bad); ok {
			t.Fatalf("nonce %q must not match %q", bad, sigs[0].Message)
		}
	}
	if _, ok := matchExecNonce([]ExecSignal{{Kind: "dialog:alert", Message: "err: XV-1!"}}, "XV-1"); !ok {
		t.Fatal("bounded XV-1 must match")
	}
}

func TestFilterExecSignalsPOSTDoubleEncodeAndFragment(t *testing.T) {
	postSig := []ExecSignal{{Kind: "console:log", Message: "echo XV-post99"}}
	if got := filterExecSignals(postSig, "XV-post99", "https://app/x", "q=XV-post99"); len(got) != 0 {
		t.Fatalf("POST echo must be filtered, got %#v", got)
	}
	dbl := []ExecSignal{{Kind: "dom:marker", Message: "log XV-99"}}
	if got := filterExecSignals(dbl, "XV-99", "https://app/x?q=%2558%2556%252d99", ""); len(got) != 0 {
		t.Fatalf("double-encoded URL echo must be filtered, got %#v", got)
	}
	frag := []ExecSignal{{Kind: "console:log", Message: "log XV-frag99"}}
	if got := filterExecSignals(frag, "XV-frag99", "https://app/x#XV-frag99", ""); len(got) != 1 {
		t.Fatalf("fragment-only nonce must not suppress signal, got %#v", got)
	}
	if got := filterExecSignals([]ExecSignal{{Kind: "dialog:alert", Message: "https://app/x?q=XV-post99"}}, "XV-post99", "https://app/x?q=XV-post99", ""); len(got) != 0 {
		t.Fatalf("full URL echo in dialog must be filtered, got %#v", got)
	}
	echoCases := []struct {
		name, nonce, rawURL, message string
	}{
		{"location search preserves plus", "XV-plus99", "https://app/x?q=XV-plus99+value", "?q=XV-plus99 value"},
		{"fragment", "XV-frag99", "https://app/x#XV-frag99", "https://app/x/#XV-frag99"},
		{"trailing slash path", "XV-path99", "https://app/x/XV-path99/", "https://app/x/XV-path99"},
		{"triple encoded query", "XV-99", "https://app/x?q=%252558%252556-99", "https://app/x?q=XV-99"},
	}
	for _, tc := range echoCases {
		t.Run(tc.name, func(t *testing.T) {
			got := filterExecSignals([]ExecSignal{{Kind: "dialog:alert", Message: tc.message}}, tc.nonce, tc.rawURL, "")
			if len(got) != 0 {
				t.Fatalf("dialog echo should be filtered: %#v", got)
			}
		})
	}
	if got := filterExecSignals([]ExecSignal{{Kind: "console:log", Message: "XV-frag99"}}, "XV-frag99", "https://app/x#XV-frag99", ""); len(got) != 1 {
		t.Fatalf("real fragment execution oracle must remain eligible, got %#v", got)
	}
}

func TestExecSignalDropsStaleGen(t *testing.T) {
	ctxID := "xss-gen-" + t.Name()
	t.Cleanup(func() { cleanupExecSignalContext(ctxID) })
	gen1 := clearExecSignals(ctxID)
	gen2 := clearExecSignals(ctxID)
	recordExecSignal(ctxID, ExecSignal{Kind: "dialog:alert", Message: "stale-nonce", Gen: gen1})
	recordExecSignal(ctxID, ExecSignal{Kind: "dialog:alert", Message: "fresh-nonce", Gen: gen2})
	got := execSignalsFor(ctxID)
	if len(got) != 1 || got[0].Message != "fresh-nonce" {
		t.Fatalf("expected only fresh-nonce, got %#v", got)
	}
}

func TestExecSignalGenerationUsesEventNonce(t *testing.T) {
	ctxID := "xss-gen-nonce-" + t.Name()
	t.Cleanup(func() { cleanupExecSignalContext(ctxID) })
	oldGen := clearExecSignals(ctxID)
	if !registerExecSignalNonce(ctxID, "alert", oldGen) {
		t.Fatal("expected old nonce registration")
	}
	newGen := clearExecSignals(ctxID)
	if !registerExecSignalNonce(ctxID, "XV-new002", newGen) {
		t.Fatal("expected new nonce registration")
	}
	if got := execSignalGenForMessage(ctxID, "delayed alert event"); got != oldGen {
		t.Fatalf("delayed old event got generation %d, want %d", got, oldGen)
	}
	if got := execSignalGenForMessage(ctxID, "alert XV-new002 event"); got != newGen {
		t.Fatalf("current event got generation %d, want %d", got, newGen)
	}
	if got := execSignalGenForMessage(ctxID, "XV-old001 XV-new002 event"); got != newGen {
		t.Fatalf("same-length nonce match got generation %d, want newest %d", got, newGen)
	}
	if registerExecSignalNonce(ctxID, "alert", newGen) {
		t.Fatal("reused nonce must be rejected")
	}
}

func TestDuplicateExecNonceDoesNotClearActiveSignalsOrAdvanceGeneration(t *testing.T) {
	ctxID := "xss-dup-nonce-" + t.Name()
	t.Cleanup(func() { cleanupExecSignalContext(ctxID) })
	gen, ok := beginExecSignalVerification(ctxID, "XV-active-99")
	if !ok {
		t.Fatal("initial nonce reservation failed")
	}
	recordExecSignal(ctxID, ExecSignal{Kind: "dialog:alert", Message: "XV-active-99", Gen: gen})
	duplicateGen, ok := beginExecSignalVerification(ctxID, "XV-active-99")
	if ok {
		t.Fatal("duplicate nonce was accepted")
	}
	if duplicateGen != gen {
		t.Fatalf("duplicate nonce advanced generation to %d, want %d", duplicateGen, gen)
	}
	if got := execSignalsFor(ctxID); len(got) != 1 || got[0].Message != "XV-active-99" {
		t.Fatalf("duplicate nonce cleared the active execution signal: %#v", got)
	}
}

func TestCleanupExecSignalContextDropsAllState(t *testing.T) {
	ctxID := "xss-cleanup-" + t.Name()
	if gen, ok := beginExecSignalVerification(ctxID, "XV-cleanup-99"); !ok {
		t.Fatal("nonce reservation failed")
	} else {
		recordExecSignal(ctxID, ExecSignal{Kind: "dialog:alert", Message: "XV-cleanup-99", Gen: gen})
	}
	cleanupExecSignalContext(ctxID)
	execSignalsMu.Lock()
	defer execSignalsMu.Unlock()
	if _, ok := execSignals[ctxID]; ok {
		t.Fatal("signal entries were not cleaned")
	}
	if _, ok := execSignalGen[ctxID]; ok {
		t.Fatal("generation entry was not cleaned")
	}
	if _, ok := execSignalNonces[ctxID]; ok {
		t.Fatal("nonce entries were not cleaned")
	}
}
