package browser

import (
	"fmt"
	"html"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/xdendix/xalgorix/v4/internal/scanctx"
	"github.com/xdendix/xalgorix/v4/internal/tools"
)

// verifyPathTemplateXSS is a bounded, non-destructive AngularJS-style route
// check. It takes a candidate dynamic route, constructs a fresh browser-only
// numeric marker in one path segment, and delegates the execution oracle to
// verifyXSS. It never searches for product-specific routes or CVE payloads.
func verifyPathTemplateXSS(ctxID, routeURL string) (tools.Result, error) {
	// Keep the marker below JavaScript's integer precision limit. A raw
	// nanosecond timestamp can be rounded in the browser and never match the
	// decimal nonce the verifier expects.
	n := time.Now().UnixNano()
	a, b := n%40000+10001, (n/97)%40000+10001
	nonce := strconv.FormatInt(a*b, 10)
	payloadURL, err := pathTemplateXSSURL(routeURL, fmt.Sprintf("%d*%d", a, b))
	if err != nil {
		return tools.Result{Error: err.Error()}, nil
	}
	result, err := verifyXSS(ctxID, payloadURL, nonce, "path", "", "GET")
	if err != nil || result.Error != "" {
		return result, err
	}
	if confirmed, _ := result.Metadata["xss_confirmed"].(bool); confirmed {
		result.Output += " Report this route as CWE-79 with verification_method=exploited, the full payload URL as endpoint, and this browser-observed marker as exploitation_proof."
	}
	return result, nil
}

func pathTemplateXSSURL(routeURL, expr string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(routeURL))
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Fragment != "" {
		return "", fmt.Errorf("verify_path_template_xss requires an absolute HTTP(S) candidate route URL without a fragment")
	}
	if u.Path == "" || u.Path == "/" {
		return "", fmt.Errorf("verify_path_template_xss requires a discovered dynamic route path, not the site root")
	}
	parts := strings.Split(expr, "*")
	if expr == "" || len(parts) > 2 {
		return "", fmt.Errorf("verify_path_template_xss requires a numeric marker")
	}
	for _, part := range parts {
		if v, err := strconv.ParseInt(part, 10, 64); err != nil || v <= 0 {
			return "", fmt.Errorf("verify_path_template_xss requires a numeric marker")
		}
	}
	query := u.RawQuery
	u.RawQuery = ""
	u.ForceQuery = false
	u.RawPath = ""
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	// Keep the route's delimiters literal. Encode only the quote in the
	// AngularJS expression, as proven by the local vulnerable/fixed oracle.
	payloadURL := u.String() + "{{constructor.constructor(%27window.__xss=" + expr + "%27)()}}"
	if query != "" {
		payloadURL += "?" + query
	}
	return payloadURL, nil
}

// verifyXSS confirms that an XSS payload actually EXECUTES in the browser
// (rather than merely being reflected). The caller injects a payload that
// raises a JavaScript dialog carrying a unique nonce — e.g. alert('XV-8f3a') —
// and passes that nonce here. We clear prior signals, drive the browser to the
// payload (dialogs are captured + auto-dismissed by setupDialogHandler), then
// poll briefly for a dialog whose message carries the nonce. A match is
// concrete proof of execution and is recorded as browser-confirmed XSS evidence
// in the shared ledger. This directly addresses the low XSS precision of
// reflection-only scanners.
//
// Both request methods are supported. For GET (the default when no body is
// given) we navigate to rawURL. For POST — set method=POST or just pass a body
// via data — we stage a self-submitting cross-origin form and let the browser
// perform a real top-level POST, rendering the response as a document so a
// POST-reflected payload runs. Without this, POST-based reflected XSS could not
// be confirmed and the agent burned large budgets hand-building form
// submissions with dozens of browser_action calls.
func verifyXSS(ctxID, rawURL, nonce, parameter, data, method string) (tools.Result, error) {
	nonce = strings.TrimSpace(nonce)
	if nonce == "" {
		return tools.Result{Error: "nonce is required — inject a unique marker via alert()/confirm()/prompt() (e.g. alert('XV-8f3a')) and pass that same marker as nonce so execution can be confirmed unambiguously."}, nil
	}
	if len(nonce) < minExecNonceLen {
		return tools.Result{Error: fmt.Sprintf("nonce must be at least %d characters to avoid accidental matches.", minExecNonceLen)}, nil
	}

	if err := checkNavigationURL(rawURL); err != nil {
		return tools.Result{Error: err.Error()}, nil
	}
	rawURL = strings.TrimSpace(rawURL)

	s := getBrowserStoreByID(ctxID)
	if s == nil || s.page == nil {
		return tools.Result{Error: "browser not launched — run browser_action command=launch first, then verify_xss with the URL carrying your payload."}, nil
	}

	// Reserve the nonce before clearing so a duplicate verification cannot
	// erase a currently active oracle or advance its generation.
	gen, reserved := beginExecSignalVerification(ctxID, nonce)
	if !reserved {
		return tools.Result{Error: "nonce was already used by this browser scan; use a fresh nonce so delayed browser events cannot be attributed to this verification."}, nil
	}

	// Decide GET vs POST. A request body (data) implies POST unless method says
	// otherwise. The POST path is what lets verify_xss confirm POST-reflected XSS
	// in a single call instead of the agent hand-driving dozens of browser_action
	// steps to build and submit a form.
	method = strings.ToUpper(strings.TrimSpace(method))
	data = strings.TrimSpace(data)
	if method == "" {
		if data != "" {
			method = "POST"
		} else {
			method = "GET"
		}
	}

	var waitErr error
	if method == "GET" {
		// Navigate directly to the payload URL (original behavior).
		if strings.TrimSpace(rawURL) != "" {
			if err := s.page.Timeout(20 * time.Second).Navigate(rawURL); err != nil {
				return tools.Result{Error: fmt.Sprintf("navigation to %q failed: %v", rawURL, err)}, nil
			}
			waitErr = s.page.Timeout(10 * time.Second).WaitStable(time.Second)
		}
	} else {
		// Perform a real top-level POST navigation via a self-submitting,
		// cross-origin form. The browser renders the response as a document, so a
		// POST-reflected payload executes exactly as it would for a victim — which
		// a fetch()/XHR cannot reproduce (those never render or run the response).
		if strings.TrimSpace(rawURL) == "" {
			return tools.Result{Error: "url is required for a POST verify_xss — pass the form's action URL and the body via data (e.g. data=\"search=<payload>\")."}, nil
		}
		if err := s.page.Timeout(20 * time.Second).SetDocumentContent(buildXSSFormHTML(rawURL, data)); err != nil {
			return tools.Result{Error: fmt.Sprintf("could not stage the POST form for %q: %v", rawURL, err)}, nil
		}
		// Submit on a 0ms timer so this Eval returns before navigation tears down
		// the JS context (avoids a spurious "context destroyed" error).
		if _, err := s.page.Timeout(10 * time.Second).Eval(`() => { const f = document.forms['xssverify']; if (!f) { return false; } setTimeout(() => f.submit(), 0); return true; }`); err != nil {
			return tools.Result{Error: fmt.Sprintf("could not submit the POST form to %q: %v", rawURL, err)}, nil
		}
		waitErr = s.page.Timeout(15 * time.Second).WaitStable(time.Second)
	}
	if err := leaveLocalPage(s.page); err != nil {
		return tools.Result{Error: err.Error()}, nil
	}

	// Dialogs and console messages fire asynchronously during/after load; poll a
	// short window until the nonce matches (a dialog or console signal) or the
	// deadline elapses.
	waitMS := 6000
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("XALGORIX_XSS_WAIT_MS"))); err == nil && v > 0 {
		waitMS = v
	}
	deadline := time.Now().Add(time.Duration(waitMS) * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, ok := matchExecNonce(filterExecSignals(execSignalsFor(ctxID), nonce, rawURL, data), nonce); ok {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	// DOM-marker fallback: some payloads prove execution by mutating the DOM
	// (e.g. document.title=nonce or window.name=nonce) rather than firing a
	// dialog or logging to the console. If nothing matched yet, read those
	// markers once and record a signal when the nonce is present.
	if _, ok := matchExecNonce(filterExecSignals(execSignalsFor(ctxID), nonce, rawURL, data), nonce); !ok && s.page != nil {
		if res, err := s.page.Timeout(5 * time.Second).Eval(fmt.Sprintf(
			`() => { const n = %s.toLowerCase(); const exact = %t; for (const v of [document.title, window.name, window.__xss == null ? "" : String(window.__xss)]) { const t = String(v).trim(); if (t && (exact ? t.toLowerCase() === n : t.toLowerCase().includes(n))) return t; } return ""; }`,
			strconv.Quote(nonce), nonceInInput(rawURL, data, nonce),
		)); err == nil {
			if v := res.Value.String(); v != "" {
				recordExecSignal(ctxID, ExecSignal{Kind: "dom:marker", Message: v, At: time.Now(), Gen: gen})
			}
		}
	}

	res := finalizeXSSVerdict(ctxID, rawURL, data, nonce, parameter, execSignalsFor(ctxID))
	if confirmed, _ := res.Metadata["xss_confirmed"].(bool); !confirmed && waitErr != nil {
		res.Metadata["xss_oracle_incomplete"] = true
		res.Output += fmt.Sprintf(" (oracle note: WaitStable did not settle: %v; treat as inconclusive)", waitErr)
	}
	return res, nil
}

func containsAfterUnescape(src, ln string) bool {
	cur := src
	for i := 0; i < 3; i++ {
		if strings.Contains(strings.ToLower(cur), ln) {
			return true
		}
		next := cur
		if d, err := url.QueryUnescape(cur); err == nil {
			if strings.Contains(strings.ToLower(d), ln) {
				return true
			}
			next = d
		} else if d, err := url.PathUnescape(cur); err == nil {
			if strings.Contains(strings.ToLower(d), ln) {
				return true
			}
			next = d
		}
		if next == cur {
			break
		}
		cur = next
	}
	return false
}

func nonceInInput(rawURL, data, nonce string) bool {
	ln := strings.ToLower(strings.TrimSpace(nonce))
	if ln == "" {
		return false
	}
	return containsAfterUnescape(rawURL, ln) || (data != "" && containsAfterUnescape(data, ln))
}

func nonceInServerInput(rawURL, data, nonce string) bool {
	if i := strings.IndexByte(rawURL, '#'); i >= 0 {
		rawURL = rawURL[:i]
	}
	return nonceInInput(rawURL, data, nonce)
}

func filterExecSignals(signals []ExecSignal, nonce, rawURL, data string) []ExecSignal {
	n := strings.TrimSpace(nonce)
	inputs := xssInputEchoes(rawURL, data)
	var out []ExecSignal
	for _, s := range signals {
		message := strings.TrimSpace(s.Message)
		switch {
		case strings.HasPrefix(s.Kind, "console:"):
			if nonceInServerInput(rawURL, data, nonce) && !strings.EqualFold(message, n) {
				continue
			}
		case s.Kind == "dom:marker":
			// A DOM marker carrying the submitted nonce is indistinguishable
			// from an application echo when that nonce was part of the input.
			if nonceInInput(rawURL, data, nonce) && strings.Contains(strings.ToLower(message), strings.ToLower(n)) {
				continue
			}
		case strings.HasPrefix(s.Kind, "dialog:"):
			// Keep execution dialogs, but reject an application that merely
			// alerts the submitted URL or body verbatim (for example
			// alert(location.href), alert(location.search), or alert(body).
			echo := false
			for _, input := range inputs {
				if input != "" && equalAfterUnescape(message, strings.TrimSpace(input)) {
					echo = true
					break
				}
			}
			if echo {
				continue
			}
		}
		out = append(out, s)
	}
	return out
}

func xssInputEchoes(rawURL, data string) []string {
	echoes := []string{rawURL, data}
	if u, err := url.Parse(rawURL); err == nil {
		echoes = append(echoes, u.String(), u.RequestURI(), u.EscapedPath(), u.Path)
		if u.Path == "" {
			withSlash := *u
			withSlash.Path = "/"
			echoes = append(echoes, withSlash.String())
		} else if strings.HasSuffix(u.Path, "/") {
			withoutSlash := *u
			withoutSlash.Path = strings.TrimSuffix(u.Path, "/")
			echoes = append(echoes, withoutSlash.String())
		} else {
			withSlash := *u
			withSlash.Path += "/"
			echoes = append(echoes, withSlash.String())
		}
		if u.RawQuery != "" || u.ForceQuery {
			echoes = append(echoes, "?"+u.RawQuery)
			if decoded, err := url.QueryUnescape(u.RawQuery); err == nil {
				echoes = append(echoes, "?"+decoded)
			}
		}
		if u.Fragment != "" {
			echoes = append(echoes, "#"+u.EscapedFragment(), "#"+u.Fragment)
		}
	}
	if data != "" {
		if decoded, err := url.QueryUnescape(data); err == nil {
			echoes = append(echoes, decoded)
		}
	}
	return echoes
}

func equalAfterUnescape(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	for i := 0; i < 4; i++ {
		if strings.EqualFold(a, b) {
			return true
		}
		next, err := url.PathUnescape(b)
		if err != nil || next == b {
			break
		}
		b = next
	}
	return false
}

// finalizeXSSVerdict decides confirmed/not from the captured signals and, when
// confirmed, records browser-confirmed XSS evidence in the ledger. Split out
// from verifyXSS so the verdict + ledger logic is unit-testable without a real
// browser (the caller supplies the signals).
func finalizeXSSVerdict(ctxID, rawURL, data, nonce, parameter string, signals []ExecSignal) tools.Result {
	matched, ok := matchExecNonce(filterExecSignals(signals, nonce, rawURL, data), nonce)
	if !ok {
		msg := fmt.Sprintf("XSS NOT confirmed: no JavaScript execution signal carrying the nonce %q was observed.", nonce)
		if len(signals) > 0 {
			msg += fmt.Sprintf(" %d unrelated signal(s) were observed — check that your payload emits exactly this nonce.", len(signals))
		} else {
			msg += " The payload may be reflected but not executing (encoded/sanitized/CSP-blocked). Try an execution oracle carrying the nonce: a dialog (\"'><script>alert('" + nonce + "')</script>\") or a console call (console.log('" + nonce + "')). A DOM marker is only accepted when it is distinguishable from the submitted input."
		}
		return tools.Result{Output: msg, Metadata: map[string]any{"xss_confirmed": false}}
	}

	endpoint := rawURL
	if u, err := url.Parse(rawURL); err == nil && u.Path != "" {
		endpoint = u.EscapedPath()
	}
	confirm := fmt.Sprintf("Browser-confirmed XSS: a %s execution signal carrying the nonce %q was observed while loading %s.", matched.Kind, nonce, rawURL)

	if l := ledgerForCtx(ctxID); l != nil {
		h := l.Upsert(scanctx.Hypothesis{
			Title:      "Browser-confirmed XSS at " + endpoint,
			VulnClass:  "xss",
			Endpoint:   endpoint,
			Parameter:  parameter,
			Confidence: 0.9,
			Status:     scanctx.HypothesisTesting,
			Origin:     "verify_xss",
			NextAction: "Report as XSS using the browser-confirmed dialog execution as proof, then link the finding via add_hypothesis_evidence(kind=finding_ref).",
		})
		l.AddEvidence(h.ID, scanctx.Evidence{
			Kind:       "exploit",
			Summary:    confirm,
			Request:    rawURL,
			Response:   matched.Kind + " message: " + matched.Message,
			Confidence: 0.9,
			AgentID:    "browser",
			Source:     "verify_xss",
		})
		// A fresh nonce observed executing in a real browser is deterministic
		// exploitation proof, not merely a candidate that still needs testing.
		// Mark it proven so the ledger finish gate cannot allow the scan to end
		// before the finding is reported and linked.
		l.SetStatus(h.ID, scanctx.HypothesisProven, "fresh browser nonce executed")
	}

	return tools.Result{
		Output:   confirm + " Recorded in the ledger — report it and link the finding.",
		Metadata: map[string]any{"xss_confirmed": true},
	}
}

// ledgerForCtx resolves the shared hypothesis ledger for a scan context, or nil
// when the context is not active (mirrors ledger access elsewhere).
func ledgerForCtx(ctxID string) *scanctx.LedgerStore {
	if sc := scanctx.Get(ctxID); sc != nil {
		return sc.Ledger
	}
	return nil
}

// buildXSSFormHTML builds a self-submitting HTML form that POSTs `data` (a
// urlencoded request body, exactly what an application/x-www-form-urlencoded
// POST carries) to `action`. Loaded via SetDocumentContent and submitted from
// verifyXSS, the browser performs a real top-level POST navigation and renders
// the response as a document — the only context in which a POST-reflected
// payload executes. Field names/values are HTML-escaped for the attribute
// context; the browser URL-encodes them again at submit time, so the server
// receives the intended body (single-encoded).
func buildXSSFormHTML(action, data string) string {
	var b strings.Builder
	b.WriteString(`<!doctype html><html><head><meta charset="utf-8"></head><body>`)
	b.WriteString(`<form id="xssverify" method="POST" action="`)
	b.WriteString(html.EscapeString(action))
	b.WriteString(`">`)
	for _, kv := range parseFormBody(data) {
		b.WriteString(`<input type="hidden" name="`)
		b.WriteString(html.EscapeString(kv[0]))
		b.WriteString(`" value="`)
		b.WriteString(html.EscapeString(kv[1]))
		b.WriteString(`">`)
	}
	b.WriteString(`</form></body></html>`)
	return b.String()
}

// parseFormBody splits a urlencoded form body ("a=1&b=2") into ordered
// key/value pairs, URL-decoding each side once (so a payload the agent already
// percent-encoded is decoded now and re-encoded by the browser at submit,
// avoiding double-encoding). Order and duplicates are preserved so the request
// matches what the agent specified. Typical XSS payloads contain no '%' or '+'
// and pass through verbatim.
func parseFormBody(data string) [][2]string {
	data = strings.TrimSpace(data)
	data = strings.TrimPrefix(data, "?")
	if data == "" {
		return nil
	}
	var out [][2]string
	for _, pair := range strings.Split(data, "&") {
		if pair == "" {
			continue
		}
		key, val := pair, ""
		if i := strings.IndexByte(pair, '='); i >= 0 {
			key, val = pair[:i], pair[i+1:]
		}
		if dk, err := url.QueryUnescape(key); err == nil {
			key = dk
		}
		if dv, err := url.QueryUnescape(val); err == nil {
			val = dv
		}
		out = append(out, [2]string{key, val})
	}
	return out
}
