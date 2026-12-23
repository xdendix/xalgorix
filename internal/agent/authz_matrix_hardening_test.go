package agent

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestAuthzMatrixRefusesMutationsWithoutSuccessfulBaseline(t *testing.T) {
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ag := newAuthzAgent(t, true)
	res, err := ag.authzMatrixTool(map[string]string{"url": srv.URL + "/api/item/1", "method": "DELETE"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(res.Error, "authorized-state baseline returned HTTP 503") {
		t.Fatalf("missing explicit baseline failure: %+v", res)
	}
	if len(methods) != 1 || methods[0] != http.MethodGet {
		t.Fatalf("mutating probes ran without a valid baseline: %v", methods)
	}
}

func TestAuthzMatrixFailedStateRecheckIsInconclusive(t *testing.T) {
	var gets int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			gets++
			if gets > 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"id":1,"state":"open"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()

	ag := newAuthzAgent(t, true)
	res, err := ag.authzMatrixTool(map[string]string{
		"url": srv.URL + "/api/item/1", "method": "PUT", "body": `{"state":"closed"}`,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got, _ := res.Metadata["recorded_hypotheses"].(int); got != 0 {
		t.Fatalf("failed state controls must not confirm access: %v\n%s", got, res.Output)
	}
	if !strings.Contains(res.Output, "state recheck request failed") {
		t.Fatalf("failed state control was not reported: %s", res.Output)
	}
}

func TestAuthzMatrix_NoFalsePositiveWhenRoleAMutatesState(t *testing.T) {
	var mu sync.Mutex
	state := "open"
	var order []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		auth := r.Header.Get("Authorization")
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1042, "status": state})
			return
		}
		order = append(order, auth)
		switch auth {
		case "Bearer AAA":
			state = "closed"
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "Bearer BBB":
			// Soft-denied: returns 200 without modifying server state.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()

	ag := newAuthzAgent(t, true)
	res, err := ag.authzMatrixTool(map[string]string{
		"url":    srv.URL + "/api/orders/1042",
		"method": "PUT",
		"body":   `{"status":"closed"}`,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got, _ := res.Metadata["recorded_hypotheses"].(int); got != 0 {
		t.Fatalf("expected 0 hypotheses (soft-denied role B), got %v\noutput:\n%s", got, res.Output)
	}
	wantOrder := []string{"", "Bearer BBB", "Bearer AAA"}
	if !slices.Equal(order, wantOrder) {
		t.Fatalf("mutating execution order = %v, want %v", order, wantOrder)
	}
}

func TestAuthzMatrix_DetectsDeleteStateChange(t *testing.T) {
	var mu sync.Mutex
	deleted := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		auth := r.Header.Get("Authorization")
		if r.Method == http.MethodGet {
			if deleted {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":1042,"owner":"A"}`))
			return
		}
		switch auth {
		case "Bearer BBB":
			deleted = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"deleted":true}`))
		case "Bearer AAA":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()

	ag := newAuthzAgent(t, true)
	res, err := ag.authzMatrixTool(map[string]string{
		"url":    srv.URL + "/api/orders/1042",
		"method": "DELETE",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got, _ := res.Metadata["recorded_hypotheses"].(int); got != 1 {
		t.Fatalf("expected 1 hypothesis for vulnerable DELETE by role B, got %v\noutput:\n%s", got, res.Output)
	}
	if !strings.Contains(res.Output, "404/410") {
		t.Fatalf("expected 404/410 deletion note in output:\n%s", res.Output)
	}
	hs := ag.scanCtx.Ledger.All()
	if len(hs) != 1 || hs[0].Role != "role-b" || hs[0].VulnClass != "bola" {
		t.Fatalf("unexpected hypothesis: %+v", hs)
	}
}

func TestAuthzMatrix_PartialJSONOverlapSurfacesSensitiveFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Header.Get("Authorization") {
		case "Bearer AAA":
			_, _ = w.Write([]byte(`{"id":1042,"email":"alice@example.test","phone":"08123456789","viewer":"alice"}`))
		case "Bearer BBB":
			_, _ = w.Write([]byte(`{"id":1042,"email":"alice@example.test","phone":"08123456789","viewer":"bob"}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()

	ag := newAuthzAgent(t, true)
	res, err := ag.authzMatrixTool(map[string]string{
		"url": srv.URL + "/api/users/1042",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got, _ := res.Metadata["recorded_hypotheses"].(int); got != 0 {
		t.Fatalf("partial overlap should stay manual-verify (0 recorded), got %v", got)
	}
	for _, want := range []string{"partial JSON overlap", "email", "phone"} {
		if !strings.Contains(res.Output, want) {
			t.Fatalf("expected %q in output:\n%s", want, res.Output)
		}
	}
	sens, _ := res.Metadata["sensitive_shared_fields"].([]string)
	if !slices.Contains(sens, "email") || !slices.Contains(sens, "phone") {
		t.Fatalf("unexpected sensitive_shared_fields metadata: %v", sens)
	}
}

func TestAuthzMatrix_DuplicateIdentitiesKeyFixed(t *testing.T) {
	ag := newAuthzAgent(t, false)
	ag.targetAuth = ""
	ag.targetAuthB = ""
	res, err := ag.authzMatrixTool(map[string]string{"url": "https://example.test/api/me"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := res.Metadata["duplicate_identities"]; !ok {
		t.Fatalf("expected duplicate_identities metadata key, got %v", res.Metadata)
	}
	if _, bad := res.Metadata["duplicate_identitities"]; bad {
		t.Fatalf("typo key duplicate_identitities still present: %v", res.Metadata)
	}
}

func TestAuthzVulnClass_UsersAndUUIDv7(t *testing.T) {
	cases := []struct {
		role, method, parameter, path, want string
	}{
		{"role-b", "GET", "", "/api/users/1042", "bola"},
		{"role-b", "GET", "", "/api/users/0193c4d5-6789-7abc-8def-0123456789ab", "bola"},
		{"role-b", "GET", "", "/api/users", "bfla"},
		{"role-b", "POST", "", "/api/admin/users/1", "bfla"},
	}
	for _, tc := range cases {
		if got := authzVulnClass(tc.role, tc.method, tc.parameter, tc.path); got != tc.want {
			t.Errorf("authzVulnClass(%q,%q,%q,%q) = %q, want %q", tc.role, tc.method, tc.parameter, tc.path, got, tc.want)
		}
	}

	a := []byte("record 0193c4d5-6789-7abc-8def-0123456789ab ok")
	b := []byte("record 0193c4d5-9999-7abc-8def-000000000000 ok")
	if !bodiesEquivalent(a, b) {
		t.Fatal("plain-text bodies differing only in UUID v7 must compare equal")
	}
}
