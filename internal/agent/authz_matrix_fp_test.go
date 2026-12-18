package agent

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"strings"
	"testing"

	"github.com/xdendix/xalgorix/v4/internal/tools/httpclient"
)

func gzipBytesForTest(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(s)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestAuthzMatrixFP_DynamicVolatileKeys(t *testing.T) {
	a := []byte(`{"id":1042,"owner":"alice","amount":500000,"request_id":"req-1","epoch":1700000001,"unix_time":1700000001,"timestamp":"2026-12-17T10:00:00Z","duration_ms":12}`)
	b := []byte(`{"id":1042,"owner":"alice","amount":500000,"request_id":"req-2","epoch":1700000099,"unix_time":1700000099,"timestamp":"2026-12-17T10:05:00Z","duration_ms":44}`)
	if !bodiesEquivalent(a, b) {
		t.Fatal("expected identical resource ignoring volatile keys")
	}
	c := []byte(`{"id":1042,"owner":"alice","amount":999999,"epoch":1700000099}`)
	if bodiesEquivalent(a, c) {
		t.Fatal("expected different amount to remain non-equivalent")
	}
}

func TestAuthzMatrixFP_EmptyAndSoftError2xx(t *testing.T) {
	for _, body := range []string{"", "{}", "[]", "null"} {
		resp := &httpclient.RawResponse{StatusCode: 200, Body: []byte(body)}
		verdict, broken, _ := classifyAccess(resp, resp, nil, nil)
		if broken {
			t.Fatalf("empty body %q must not be broken=true (verdict=%s)", body, verdict)
		}
	}

	soft := &httpclient.RawResponse{StatusCode: 200, Body: []byte(`{"status":"error","message":"unauthorized"}`)}
	verdict, broken, _ := classifyAccess(soft, soft, nil, nil)
	if broken || !strings.Contains(verdict, "soft-error") {
		t.Fatalf("expected soft-error non-broken verdict, got broken=%v verdict=%q", broken, verdict)
	}

	softErrField := &httpclient.RawResponse{StatusCode: 200, Body: []byte(`{"error":"unauthorized","path":"/api/me"}`)}
	verdict, broken, _ = classifyAccess(softErrField, softErrField, nil, nil)
	if broken || !strings.Contains(verdict, "soft-error") {
		t.Fatalf("expected error-field soft-error, got broken=%v verdict=%q", broken, verdict)
	}

	warnWithPayload := &httpclient.RawResponse{StatusCode: 200, Body: []byte(`{"error":"rate_warning","orders":[{"id":1,"total":500}]}`)}
	verdict, broken, _ = classifyAccess(warnWithPayload, warnWithPayload, nil, nil)
	if !broken {
		t.Fatalf("expected real payload with warning error field to remain broken=true (verdict=%s)", verdict)
	}
}

func TestAuthzMatrixFP_HTMLLogin200(t *testing.T) {
	dataResp := &httpclient.RawResponse{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       []byte(`{"email":"alice@example.test","secret":"top"}`),
	}
	loginResp := &httpclient.RawResponse{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
		Body:       []byte(`<html><head><title>Sign in</title></head><body><form action="/login"><input type="password"/></form></body></html>`),
	}
	verdict, broken, _ := classifyAccess(dataResp, loginResp, nil, nil)
	if broken || !strings.Contains(verdict, "login page") {
		t.Fatalf("expected restricted login page verdict, got broken=%v verdict=%q", broken, verdict)
	}
	verdict, broken, _ = classifyAccess(loginResp, loginResp, nil, nil)
	if broken || !strings.Contains(verdict, "expired") {
		t.Fatalf("expected expired-session warning when both return login page, got broken=%v verdict=%q", broken, verdict)
	}
}

func TestAuthzMatrixFP_RedirectSplit(t *testing.T) {
	base := &httpclient.RawResponse{StatusCode: 200, Body: []byte(`{"order":1042}`)}
	loginRedir := &httpclient.RawResponse{
		StatusCode: 302,
		Header:     http.Header{"Location": []string{"/login"}},
	}
	apiRedir := &httpclient.RawResponse{
		StatusCode: 302,
		Header:     http.Header{"Location": []string{"/api/v2/orders/1042"}},
	}
	v1, b1, c1 := classifyAccess(base, loginRedir, nil, nil)
	if b1 || c1 != 0 || !strings.Contains(v1, "authentication") {
		t.Fatalf("expected auth redirect restricted, got broken=%v conf=%v verdict=%q", b1, c1, v1)
	}
	v2, b2, c2 := classifyAccess(base, apiRedir, nil, nil)
	if b2 || c2 <= 0 || !strings.Contains(v2, "non-auth") {
		t.Fatalf("expected non-auth redirect verify verdict, got broken=%v conf=%v verdict=%q", b2, c2, v2)
	}
}

func TestAuthzMatrixFP_GzipAndPublicEmailFilter(t *testing.T) {
	gzA := gzipBytesForTest(t, `{"id":1042,"email":"alice@example.test","phone":"081234","epoch":1}`)
	gzB := gzipBytesForTest(t, `{"id":1042,"email":"alice@example.test","phone":"081234","epoch":2}`)
	if !bodiesEquivalent(gzA, gzB) {
		t.Fatal("expected gzipped equivalent JSON to match")
	}
	benignA := []byte(`{"id":1042,"role":"admin","email":"support@example.test"}`)
	benignB := []byte(`{"id":9999,"role":"user","email":"support@example.test"}`)
	shared, sensitive := sharedJSONFields(benignA, benignB)
	if len(shared) != 1 || shared[0] != "email" || len(sensitive) != 0 {
		t.Fatalf("expected support email in shared only, got shared=%v sensitive=%v", shared, sensitive)
	}
	privA := []byte(`{"id":1042,"email":"alice@example.test"}`)
	privB := []byte(`{"id":9999,"email":"alice@example.test"}`)
	_, sensitive = sharedJSONFields(privA, privB)
	if len(sensitive) != 1 || sensitive[0] != "email" {
		t.Fatalf("expected private email in sensitive, got %v", sensitive)
	}
}

func TestAuthzMatrixFP_MutatingEmpty2xxStillCaught(t *testing.T) {
	empty := &httpclient.RawResponse{StatusCode: 200, Body: []byte(`{}`)}
	pre := &httpclient.RawResponse{StatusCode: 200, Body: []byte(`{"id":1,"active":true}`)}
	post := &httpclient.RawResponse{StatusCode: 200, Body: []byte(`{"id":1,"active":false}`)}
	verdict, broken, conf := classifyAccess(empty, empty, pre, post)
	if !broken || conf < 0.9 {
		t.Fatalf("expected mutating empty 2xx with GET state change to be broken=true, got broken=%v conf=%v verdict=%q", broken, conf, verdict)
	}
}
