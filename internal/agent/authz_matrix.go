// Package agent — authz_matrix.go implements the multi-role authorization
// matrix: replay one request across every configured identity (primary session
// "role A", a second account "role B", and anonymous) and report the
// access-control differential.
//
// This is the core primitive for the classes autonomous scanners are weakest
// at — IDOR/BOLA (horizontal), BFLA/privilege escalation and auth bypass
// (vertical). Instead of asking the model to eyeball whether a request "looks
// authorized", it deterministically sends the SAME request as each identity and
// compares the outcomes: if a lower-privileged identity gets the same successful
// response as the authorized one on a resource that should be restricted, that
// is broken access control. Positive signals are recorded as role-scoped
// hypotheses in the shared ledger (with the differential as evidence) so the
// coordinator/specialist can confirm and report them.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/xdendix/xalgorix/v4/internal/scanctx"
	"github.com/xdendix/xalgorix/v4/internal/scopeguard"
	"github.com/xdendix/xalgorix/v4/internal/tools"
	"github.com/xdendix/xalgorix/v4/internal/tools/httpclient"
)

// authzIdentity is one identity the matrix replays a request as.
type authzIdentity struct {
	label   string            // human label, e.g. "second account (role B)"
	role    string            // ledger Role dimension: role-a | role-b | anonymous
	headers map[string]string // credential headers; nil for anonymous
}

// authzResult pairs an identity with its replay outcome.
type authzResult struct {
	identity       authzIdentity
	resp           *httpclient.RawResponse
	mutationBefore *httpclient.RawResponse
	mutation       *httpclient.RawResponse
	err            error
}

var (
	uuidDynamicRe      = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b`)
	isoTimeDynamicRe   = regexp.MustCompile(`(?i)\b\d{4}-\d{2}-\d{2}t\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:z|[+-]\d{2}:?\d{2})\b`)
	requestTokenRe     = regexp.MustCompile(`(?i)\b(?:nonce|csrf[_-]?token|request[_-]?id|trace[_-]?id|correlation[_-]?id|session[_-]?id)\s*[=:]\s*[a-z0-9._~+/-]+\b`)
	jwtDynamicRe       = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	dynamicVolatileKey = map[string]bool{
		"timestamp": true, "createdat": true, "updatedat": true, "modifiedat": true,
		"nonce": true, "csrftoken": true, "requestid": true, "traceid": true,
		"correlationid": true, "sessionid": true, "sessiontoken": true, "etag": true,
	}
	objectIDPathRe           = regexp.MustCompile(`(?:/|=)(?:\d+|[0-9a-f-]{12,})(?:/|$|\?)`)
	commonBoilerplateJSONKey = map[string]bool{
		"status": true, "ok": true, "success": true, "code": true, "error": true,
		"message": true, "type": true, "version": true, "page": true, "limit": true,
		"offset": true, "total": true, "currency": true, "locale": true,
		"timezone": true, "lang": true,
	}
	sensitiveJSONKeyParts = []string{
		"email", "phone", "mobile", "address", "ssn", "nik", "ktp", "npwp",
		"token", "secret", "apikey", "password", "passwd", "iban", "cardnumber",
		"creditcard", "accountnumber", "accountno", "invoice", "order", "salary",
		"dob", "birthdate", "fullname", "username", "taxid", "userid", "ownerid",
		"customerid",
	}
)

// registerAuthzMatrixTool registers the Agent-bound authz_matrix tool. It is
// Agent-bound (not a standalone package) because it needs BOTH configured
// account credentials (a.targetAuth / a.targetAuthB), the scope config
// (a.localGuard), and the shared ledger — all of which live on the Agent.
func (a *Agent) registerAuthzMatrixTool(reg *tools.Registry) {
	reg.Register(&tools.Tool{
		Name:        "authz_matrix",
		Description: "Test access control by replaying ONE request as every configured identity — your primary session (role A; from configured target auth, or a logged-in HAR registered via ingest_har), a second account (role B) if the scan has one (configured, or a second logged-in HAR ingested via ingest_har role=b), and anonymous (no credentials) — then report the differential. This is the definitive check for IDOR/BOLA (a second user reading role A's object) and auth bypass/BFLA (anonymous reaching a protected resource). Point it at a resource that SHOULD be restricted to role A (e.g. role A's own object by id); if a lower identity gets the same successful response, that is broken access control. Positive signals are recorded as role-scoped hypotheses in the ledger with the differential as proof.",
		Parameters: []tools.Parameter{
			{Name: "url", Description: "URL of the object/action under test, ideally one owned by/authorized for role A (e.g. https://app/api/orders/1042).", Required: true},
			{Name: "method", Description: "HTTP method (default GET).", Required: false},
			{Name: "body", Description: "Request body for POST/PUT/PATCH.", Required: false},
			{Name: "headers", Description: `Optional JSON object of EXTRA headers common to all identities (e.g. {"Content-Type":"application/json"}). Do NOT put credentials here — identity credentials come from the scan's configured accounts.`, Required: false},
			{Name: "parameter", Description: "The object identifier/parameter under test (e.g. 'id'), used to label the hypothesis.", Required: false},
			{Name: "expect", Description: "Optional free-text note describing what an authorized response contains (recorded as the baseline).", Required: false},
		},
		Execute: a.authzMatrixTool,
	})
}

func (a *Agent) authzMatrixTool(args map[string]string) (tools.Result, error) {
	rawURL := strings.TrimSpace(args["url"])
	if rawURL == "" {
		return tools.Result{Error: "url is required"}, nil
	}
	method := strings.ToUpper(strings.TrimSpace(args["method"]))
	if method == "" {
		method = "GET"
	}
	body := args["body"]
	parameter := strings.TrimSpace(args["parameter"])
	expect := strings.TrimSpace(args["expect"])

	extra := map[string]string{}
	if h := strings.TrimSpace(args["headers"]); h != "" {
		var m map[string]any
		if err := json.Unmarshal([]byte(h), &m); err != nil {
			// Some models emit the headers arg as XML elements rather than a
			// JSON object under native tool calling; recover that before erroring.
			rec, ok := httpclient.RecoverXMLHeaders(h)
			if !ok {
				return tools.Result{Error: "invalid headers JSON: " + err.Error()}, nil
			}
			for k, v := range rec {
				extra[k] = v
			}
		} else {
			for k, v := range m {
				extra[k] = fmt.Sprint(v)
			}
		}
	}
	if credential := conflictingCredentialHeader(extra); credential != "" {
		return tools.Result{Error: fmt.Sprintf("headers must not contain credential header %q; identity credentials come from role A, role B, and HAR session configuration", credential)}, nil
	}

	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return tools.Result{Error: fmt.Sprintf("invalid url %q", args["url"])}, nil
	}
	// Defense-in-depth scope check (the agent loop also gates this tool): never
	// probe the operator's own machine/listener.
	if scopeguard.IsLocalOrListener(a.localGuard, u.Host) {
		return tools.Result{Error: fmt.Sprintf("%q points at the operator's machine or local network — refusing to run an authorization matrix against it.", u.Host)}, nil
	}

	identities := a.authzIdentities()
	identities, duplicateIdentities := deduplicateAuthzIdentities(identities)
	if len(identities) < 2 {
		return tools.Result{
			Output:   "authz_matrix needs at least two distinct identities to compare. The configured accounts resolve to the same credentials or only anonymous access is available.",
			Metadata: map[string]any{"duplicate_identities": duplicateIdentities},
		}, nil
	}

	var delay time.Duration
	if a.scanCtx != nil {
		delay = a.scanCtx.RequestRatePolicy().Delay()
	}
	results := make([]authzResult, len(identities))
	mutating := isMutatingMethod(method)
	mutationBaseline := (*httpclient.RawResponse)(nil)
	currentState := (*httpclient.RawResponse)(nil)
	baselineIdx := -1
	for i, id := range identities {
		if id.role != "anonymous" {
			baselineIdx = i
			break
		}
	}
	// Run lowest-privilege identities first on mutating requests so an authorized
	// role-a write/delete does not destroy or contaminate the resource state before
	// lower-privilege identities are tested.
	execOrder := make([]int, len(identities))
	if mutating {
		for i := range identities {
			execOrder[i] = len(identities) - 1 - i
		}
	} else {
		for i := range identities {
			execOrder[i] = i
		}
	}
	sentAny := false
	if mutating && baselineIdx >= 0 {
		if a.ctx != nil && a.ctx.Err() != nil {
			return tools.Result{Error: "scan canceled during authorization matrix"}, nil
		}
		mutationBaseline, _ = a.sendRaw(httpclient.RawRequest{
			Method: "GET", URL: u.String(), Headers: mergeHeaders(extra, identities[baselineIdx].headers),
			FollowRedirects: false, TimeoutSec: 30,
		})
		currentState = mutationBaseline
		sentAny = true
	}
	for _, idx := range execOrder {
		id := identities[idx]
		if a.ctx != nil && a.ctx.Err() != nil {
			return tools.Result{Error: "scan canceled during authorization matrix"}, nil
		}
		if sentAny && delay > 0 && !sleepWithContext(a.ctx, delay) {
			return tools.Result{Error: "scan canceled during authorization matrix"}, nil
		}
		resp, sErr := a.sendRaw(httpclient.RawRequest{
			Method:          method,
			URL:             u.String(),
			Headers:         mergeHeaders(extra, id.headers),
			Body:            body,
			FollowRedirects: false, // observe 3xx→login as a restriction signal
			TimeoutSec:      30,
		})
		sentAny = true
		result := authzResult{identity: id, resp: resp, err: sErr}
		if mutating && sErr == nil && resp != nil && resp.StatusCode >= 200 && resp.StatusCode < 400 {
			if delay > 0 && !sleepWithContext(a.ctx, delay) {
				return tools.Result{Error: "scan canceled during authorization matrix"}, nil
			}
			observerHeaders := id.headers
			if baselineIdx >= 0 {
				observerHeaders = identities[baselineIdx].headers
			}
			result.mutationBefore = currentState
			result.mutation = a.recheckMutation(u.String(), extra, observerHeaders)
			if result.mutation != nil {
				currentState = result.mutation
			}
		}
		results[idx] = result
	}

	res := a.analyzeAuthzMatrix(u, method, parameter, expect, mutationBaseline, results)
	res.Metadata["duplicate_identities"] = duplicateIdentities
	return res, nil
}

// authzIdentities returns the identities to test, highest privilege first.
// Anonymous is always included; role A/B only when their credentials are set.
//
// Role A is the operator-configured primary account (a.targetAuth) when set;
// otherwise it falls back to the scan's authenticated session — the credentials
// registered by ingest_har from a logged-in HAR. Without that fallback an
// authenticated HAR would seed IDOR/BOLA hypotheses but the matrix meant to
// test them would have only anonymous access and refuse to run. Role B follows
// the same rule: the operator's second account (a.targetAuthB) when set, else a
// second session ingested via ingest_har role=b — enabling true two-account
// IDOR/BOLA proof from two logged-in HARs.
func (a *Agent) authzIdentities() []authzIdentity {
	var ids []authzIdentity
	if hdrs := httpclient.ParseAuthHeaders(a.targetAuth); len(hdrs) > 0 {
		ids = append(ids, authzIdentity{label: "primary session (role A)", role: "role-a", headers: hdrs})
	} else if hdrs := a.sessionAuthHeaders(); len(hdrs) > 0 {
		ids = append(ids, authzIdentity{label: "primary session (role A, ingested)", role: "role-a", headers: hdrs})
	}
	if hdrs := httpclient.ParseAuthHeaders(a.targetAuthB); len(hdrs) > 0 {
		ids = append(ids, authzIdentity{label: "second account (role B)", role: "role-b", headers: hdrs})
	} else if hdrs := a.sessionAuthBHeaders(); len(hdrs) > 0 {
		ids = append(ids, authzIdentity{label: "second account (role B, ingested)", role: "role-b", headers: hdrs})
	}
	ids = append(ids, authzIdentity{label: "anonymous", role: "anonymous", headers: nil})
	return ids
}

// sessionAuthHeaders returns the authenticated-session headers registered for
// this scan context (e.g. by ingest_har), or nil when none. This lets the
// authorization matrix adopt an ingested session as role A when the operator
// did not configure a separate primary account.
func (a *Agent) sessionAuthHeaders() map[string]string {
	if a.scanCtx == nil {
		return nil
	}
	return httpclient.SessionAuthForContext(a.scanCtx.ID)
}

// sessionAuthBHeaders returns the second-account (role B) headers registered for
// this scan context (e.g. by ingest_har role=b), or nil when none. This lets
// the authorization matrix use an ingested second session as role B — enabling
// true two-account IDOR/BOLA testing — when the operator did not configure a
// separate second account.
func (a *Agent) sessionAuthBHeaders() map[string]string {
	if a.scanCtx == nil {
		return nil
	}
	return httpclient.SessionAuthBForContext(a.scanCtx.ID)
}

func isMutatingMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

func (a *Agent) recheckMutation(target string, extra, creds map[string]string) *httpclient.RawResponse {
	resp, err := a.sendRaw(httpclient.RawRequest{
		Method: "GET", URL: target, Headers: mergeHeaders(extra, creds),
		FollowRedirects: false, TimeoutSec: 30,
	})
	if err != nil {
		return nil
	}
	return resp
}

var credentialHeaderNames = map[string]bool{
	"authorization": true, "proxy-authorization": true, "cookie": true,
	"x-api-key": true, "x-auth-token": true, "x-access-token": true,
}

func conflictingCredentialHeader(extra map[string]string) string {
	for name := range extra {
		if credentialHeaderNames[strings.ToLower(strings.TrimSpace(name))] {
			return name
		}
	}
	return ""
}

func deduplicateAuthzIdentities(ids []authzIdentity) ([]authzIdentity, int) {
	seen := map[string]bool{}
	out := make([]authzIdentity, 0, len(ids))
	duplicates := 0
	for _, id := range ids {
		key := identityFingerprint(id.headers)
		if seen[key] {
			duplicates++
			continue
		}
		seen[key] = true
		out = append(out, id)
	}
	return out, duplicates
}

func identityFingerprint(headers map[string]string) string {
	if len(headers) == 0 {
		return "<anonymous>"
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, strings.ToLower(strings.TrimSpace(k)))
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		for original, value := range headers {
			if strings.EqualFold(original, k) {
				fmt.Fprintf(&b, "%s=%s\n", k, value)
				break
			}
		}
	}
	return b.String()
}

// analyzeAuthzMatrix compares each identity against the authorized baseline
// (role A, or the first authenticated identity), renders a report, and records
// broken-access-control signals as role-scoped ledger hypotheses.
func (a *Agent) analyzeAuthzMatrix(u *url.URL, method, parameter, expect string, mutationBaseline *httpclient.RawResponse, results []authzResult) tools.Result {
	// Baseline = the first authenticated identity (role A preferred).
	var baseline *httpclient.RawResponse
	var baselineLabel string
	for _, r := range results {
		if r.identity.role != "anonymous" && r.resp != nil {
			baseline = r.resp
			baselineLabel = r.identity.label
			break
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Authorization matrix for %s %s (host %s):\n", method, u.EscapedPath(), u.Host)
	if expect != "" {
		fmt.Fprintf(&b, "Expected authorized response: %s\n", expect)
	}

	baselineDesc := "authorized baseline unavailable"
	if baseline != nil {
		baselineDesc = fmt.Sprintf("%s → status %d, %d bytes", baselineLabel, baseline.StatusCode, baseline.BodyLen)
	}

	l := a.ledger()
	recorded := 0
	mutating := isMutatingMethod(method)
	partialMatches := 0
	var allSensitiveShared []string
	for _, r := range results {
		if r.err != nil {
			fmt.Fprintf(&b, "  • %s: request error: %v\n", r.identity.label, r.err)
			continue
		}
		if r.resp == nil {
			fmt.Fprintf(&b, "  • %s: no response\n", r.identity.label)
			continue
		}
		// The baseline identity is annotated, not compared to itself.
		if r.identity.label == baselineLabel {
			fmt.Fprintf(&b, "  • %s: status %d, %d bytes  [authorized baseline]\n", r.identity.label, r.resp.StatusCode, r.resp.BodyLen)
			continue
		}
		pre := r.mutationBefore
		if pre == nil {
			pre = mutationBaseline
		}
		verdict, broken, confidence := classifyAccess(baseline, r.resp, pre, r.mutation)
		if !broken && mutating && r.resp.StatusCode >= 200 && r.resp.StatusCode < 300 {
			if isDeleteStateChanged(method, pre, r.mutation) {
				verdict = "DELETE succeeded and GET state changed from 2xx to 404/410 — likely broken access control"
				broken = true
				confidence = 0.95
			} else if isBaselineInvalidatedByMutation(baseline, pre, r.mutation) {
				verdict = "mutation changed authorized GET state and baseline identity was subsequently denied/conflicted — likely broken access control"
				broken = true
				confidence = 0.9
			}
		}
		fmt.Fprintf(&b, "  • %s: status %d, %d bytes  → %s\n", r.identity.label, r.resp.StatusCode, r.resp.BodyLen, verdict)
		if !broken && baseline != nil && baseline.StatusCode >= 200 && baseline.StatusCode < 300 &&
			r.resp.StatusCode >= 200 && r.resp.StatusCode < 300 && !bodiesEquivalent(baseline.Body, r.resp.Body) {
			shared, sensitive := sharedJSONFields(baseline.Body, r.resp.Body)
			if len(shared) > 0 {
				partialMatches += len(shared)
				if len(sensitive) > 0 {
					allSensitiveShared = append(allSensitiveShared, sensitive...)
					fmt.Fprintf(&b, "    ↳ partial JSON overlap (%d shared field(s), sensitive/id: %s) — verify for partial data leakage\n",
						len(shared), strings.Join(capStringSlice(sensitive, 12), ", "))
				} else {
					fmt.Fprintf(&b, "    ↳ partial JSON overlap (%d shared field(s): %s)\n",
						len(shared), strings.Join(capStringSlice(shared, 12), ", "))
				}
			}
		}

		if broken && l != nil {
			class := authzVulnClass(r.identity.role, method, parameter, u.EscapedPath())
			h := l.Upsert(scanctx.Hypothesis{
				Title:      fmt.Sprintf("%s can access %s", r.identity.label, u.EscapedPath()),
				VulnClass:  class,
				Target:     u.Host,
				Endpoint:   u.EscapedPath(),
				Parameter:  parameter,
				Role:       r.identity.role,
				Baseline:   baselineDesc,
				Confidence: confidence,
				Status:     scanctx.HypothesisTesting,
				Origin:     "authz_matrix",
				NextAction: "Confirm the resource is meant to be restricted, then report as broken access control using this cross-identity differential as proof.",
			})
			l.AddEvidence(h.ID, scanctx.Evidence{
				Kind:       "exploit",
				Summary:    fmt.Sprintf("%s; %s got status %d / %d bytes for the same request — %s", baselineDesc, r.identity.label, r.resp.StatusCode, r.resp.BodyLen, verdict),
				Request:    fmt.Sprintf("%s %s  (identity: %s)", method, u.String(), r.identity.label),
				Response:   truncateForEvidence(r.resp.Body),
				Confidence: confidence,
				AgentID:    a.ledgerOrigin(),
				Source:     "authz_matrix",
			})
			// A cross-identity response comparison needs the model to confirm
			// the resource is meant to be restricted, so it stays testing.
			a.settleVerifierHypothesis(l, h.ID, false, "")
			recorded++
		}
	}

	if recorded > 0 {
		fmt.Fprintf(&b, "\nRecorded %d broken-access-control hypothesis(es) in the ledger. Confirm the resource is restricted, then report with report_vulnerability and link the finding via add_hypothesis_evidence(kind=finding_ref).\n", recorded)
	} else {
		b.WriteString("\nNo cross-identity access-control difference detected (lower identities were denied or returned their own content). This is evidence the endpoint enforces authorization for the tested object.\n")
	}
	meta := map[string]any{"recorded_hypotheses": recorded}
	if partialMatches > 0 {
		meta["partial_json_overlap"] = partialMatches
	}
	if len(allSensitiveShared) > 0 {
		meta["sensitive_shared_fields"] = uniqueSortedStrings(allSensitiveShared)
	}
	return tools.Result{Output: b.String(), Metadata: meta}
}

// classifyAccess compares a lower identity's response to the authorized
// baseline and returns a human verdict, whether it looks like broken access
// control, and a confidence in [0,1].
func classifyAccess(baseline, other, mutationBaseline, mutationAfter *httpclient.RawResponse) (verdict string, broken bool, confidence float64) {
	switch {
	case other.StatusCode == 401 || other.StatusCode == 403:
		return "properly restricted (denied)", false, 0
	case other.StatusCode >= 300 && other.StatusCode < 400:
		return "redirected (likely to authentication) — restricted", false, 0
	case other.StatusCode >= 200 && other.StatusCode < 300:
		if baseline != nil && baseline.StatusCode >= 200 && baseline.StatusCode < 300 {
			if bodiesEquivalent(baseline.Body, other.Body) {
				if mutationBaseline != nil {
					if mutationAfter == nil {
						return "mutation response was inaccessible to re-check — state change is not proven", false, 0
					}
					if mutationBaseline.StatusCode < 200 || mutationBaseline.StatusCode >= 300 ||
						mutationAfter.StatusCode < 200 || mutationAfter.StatusCode >= 300 {
						return "mutation result could not be verified by a GET state check", false, 0
					}
					if bodiesEquivalent(mutationBaseline.Body, mutationAfter.Body) {
						return "2xx mutation but GET state check did not change — state change is not proven", false, 0
					}
					return "SAME successful response and GET state changed — likely broken access control", true, 0.95
				}
				return "SAME successful response as the authorized identity — likely broken access control", true, 0.85
			}
			return "accessible (2xx) but different content — may be this identity's own data; verify before reporting", false, 0.4
		}
		return "accessible (2xx) while the authorized baseline was not successful — verify", false, 0.5
	default:
		return fmt.Sprintf("status %d", other.StatusCode), false, 0
	}
}

// bodiesEquivalent compares canonicalized resource bodies. Dynamic JSON fields
// and common opaque tokens are removed before comparison; it deliberately does
// not use a loose length ratio, which caused unrelated large responses to match.
func bodiesEquivalent(a, b []byte) bool {
	return string(canonicalAuthzBody(a)) == string(canonicalAuthzBody(b))
}

func canonicalAuthzBody(body []byte) []byte {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return []byte{}
	}
	var decoded any
	if json.Unmarshal(trimmed, &decoded) == nil {
		removeVolatileJSONFields(decoded)
		if canonical, err := json.Marshal(decoded); err == nil {
			return canonical
		}
	}
	s := strings.ToLower(string(trimmed))
	s = uuidDynamicRe.ReplaceAllString(s, "<uuid>")
	s = isoTimeDynamicRe.ReplaceAllString(s, "<time>")
	s = jwtDynamicRe.ReplaceAllString(s, "<jwt>")
	s = requestTokenRe.ReplaceAllString(s, "<dynamic>")
	s = strings.Join(strings.Fields(s), " ")
	return []byte(s)
}

func removeVolatileJSONFields(v any) {
	switch value := v.(type) {
	case map[string]any:
		for key, child := range value {
			compact := strings.ToLower(strings.NewReplacer("-", "", "_", "", " ", "").Replace(key))
			if dynamicVolatileKey[compact] {
				delete(value, key)
				continue
			}
			removeVolatileJSONFields(child)
		}
	case []any:
		for _, child := range value {
			removeVolatileJSONFields(child)
		}
	}
}

func authzVulnClass(role, method, parameter, path string) string {
	if role == "anonymous" {
		return "auth-bypass"
	}
	lowerPath := strings.ToLower(path)
	if strings.Contains(lowerPath, "/admin") ||
		strings.Contains(lowerPath, "/settings") || strings.Contains(lowerPath, "/roles") ||
		strings.Contains(lowerPath, "/permissions") {
		return "bfla"
	}
	if parameter != "" || objectIDPathRe.MatchString(lowerPath) {
		return "bola"
	}
	if strings.Contains(lowerPath, "/users") {
		return "bfla"
	}
	if isMutatingMethod(method) {
		return "bfla"
	}
	return "idor"
}

// mergeHeaders combines common extra headers with an identity's credential
// headers (credentials win on conflict). Returns nil when both are empty.
func mergeHeaders(extra, creds map[string]string) map[string]string {
	if len(extra) == 0 && len(creds) == 0 {
		return nil
	}
	out := make(map[string]string, len(extra)+len(creds))
	for k, v := range extra {
		out[strings.TrimSpace(k)] = v
	}
	for k, v := range creds {
		canonical := strings.TrimSpace(k)
		for existing := range out {
			if strings.EqualFold(existing, canonical) {
				delete(out, existing)
				break
			}
		}
		out[canonical] = v
	}
	return out
}

// truncateForEvidence bounds a response body for ledger evidence. The ledger
// truncates again, but keeping this small avoids copying large bodies around.
func truncateForEvidence(body []byte) string {
	const max = 1024
	if len(body) <= max {
		return string(body)
	}
	return string(body[:max]) + "…(truncated)"
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	if ctx == nil {
		time.Sleep(d)
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func isDeleteStateChanged(method string, pre, post *httpclient.RawResponse) bool {
	if strings.ToUpper(strings.TrimSpace(method)) != "DELETE" || pre == nil || post == nil {
		return false
	}
	return pre.StatusCode >= 200 && pre.StatusCode < 300 && (post.StatusCode == 404 || post.StatusCode == 410)
}

func isBaselineInvalidatedByMutation(baseline, pre, post *httpclient.RawResponse) bool {
	if pre == nil || post == nil {
		return false
	}
	if pre.StatusCode < 200 || pre.StatusCode >= 300 || post.StatusCode < 200 || post.StatusCode >= 300 {
		return false
	}
	if bodiesEquivalent(pre.Body, post.Body) {
		return false
	}
	return baseline == nil || baseline.StatusCode == 404 || baseline.StatusCode == 409 || baseline.StatusCode == 410
}

func sharedJSONFields(a, b []byte) (shared []string, sensitive []string) {
	var da, db any
	if json.Unmarshal(bytes.TrimSpace(a), &da) != nil || json.Unmarshal(bytes.TrimSpace(b), &db) != nil {
		return nil, nil
	}
	fa := map[string]string{}
	fb := map[string]string{}
	flattenJSONLeaves("", da, fa)
	flattenJSONLeaves("", db, fb)
	for k, va := range fa {
		if vb, ok := fb[k]; ok && va == vb {
			shared = append(shared, k)
			if isSensitiveJSONKey(k) {
				sensitive = append(sensitive, k)
			}
		}
	}
	sort.Strings(shared)
	sort.Strings(sensitive)
	return shared, sensitive
}

func flattenJSONLeaves(prefix string, v any, out map[string]string) {
	switch val := v.(type) {
	case map[string]any:
		for k, child := range val {
			compact := compactJSONKey(k)
			if dynamicVolatileKey[compact] || commonBoilerplateJSONKey[compact] {
				continue
			}
			next := k
			if prefix != "" {
				next = prefix + "." + k
			}
			flattenJSONLeaves(next, child, out)
		}
	case []any:
		for i, child := range val {
			flattenJSONLeaves(fmt.Sprintf("%s[%d]", prefix, i), child, out)
		}
	case string:
		if prefix == "" || len(strings.TrimSpace(val)) < 2 {
			return
		}
		out[prefix] = "s:" + strings.TrimSpace(val)
	case float64:
		if prefix == "" {
			return
		}
		out[prefix] = fmt.Sprintf("n:%v", val)
	}
}

func compactJSONKey(key string) string {
	return strings.ToLower(strings.NewReplacer("-", "", "_", "", " ", "").Replace(key))
}

func isSensitiveJSONKey(dotPath string) bool {
	leaf := dotPath
	if idx := strings.LastIndex(dotPath, "."); idx >= 0 {
		leaf = dotPath[idx+1:]
	}
	if idx := strings.Index(leaf, "["); idx >= 0 {
		leaf = leaf[:idx]
	}
	compact := compactJSONKey(leaf)
	if compact == "id" {
		return true
	}
	for _, part := range sensitiveJSONKeyParts {
		if strings.Contains(compact, part) {
			return true
		}
	}
	return false
}

func capStringSlice(in []string, max int) []string {
	if len(in) <= max {
		return in
	}
	return append(append([]string(nil), in[:max]...), fmt.Sprintf("...(+%d more)", len(in)-max))
}

func uniqueSortedStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
