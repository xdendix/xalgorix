package reporting

import (
	"strings"
	"testing"
)

func TestEnsureCurlPoC_AddsCurlForHTTPGet(t *testing.T) {
	args := map[string]string{"method": "GET"}
	ensureCurlPoC(args, "https://app.example.com", "https://app.example.com/users?id=1")
	if got := args["poc_script_code"]; !strings.Contains(got, "curl -sk 'https://app.example.com/users?id=1'") {
		t.Fatalf("expected a GET curl for the endpoint, got:\n%s", got)
	}
}

func TestEnsureCurlPoC_NonGetGetsMethodAndBody(t *testing.T) {
	args := map[string]string{"method": "POST"}
	ensureCurlPoC(args, "https://api.example.com", "POST https://api.example.com/graphql (mutation login)")
	got := args["poc_script_code"]
	if !strings.Contains(got, "-X POST 'https://api.example.com/graphql'") {
		t.Fatalf("expected a POST curl to the cleaned endpoint, got:\n%s", got)
	}
	if !strings.Contains(got, "--data") {
		t.Fatalf("expected a body placeholder for a non-GET request, got:\n%s", got)
	}
}

func TestEnsureCurlPoC_HeadUsesHeadFlag(t *testing.T) {
	for _, method := range []string{"HEAD", "head"} {
		args := map[string]string{"method": method}
		ensureCurlPoC(args, "https://app.example.com", "https://app.example.com/x")
		lines := strings.Split(args["poc_script_code"], "\n")
		const want = "curl -sk -I 'https://app.example.com/x'"
		if len(lines) < 2 || lines[1] != want {
			t.Errorf("method %q: want curl line\n%s\ngot:\n%s", method, want, args["poc_script_code"])
		}
	}
}

func TestEnsureCurlPoC_KeepsAgentCurlUnchanged(t *testing.T) {
	const existing = "curl -sk 'https://x.example.com/y' -H 'X: 1'"
	args := map[string]string{"method": "GET", "poc_script_code": existing}
	ensureCurlPoC(args, "https://x.example.com", "https://x.example.com/y")
	if args["poc_script_code"] != existing {
		t.Fatalf("an existing curl PoC must be left untouched, got:\n%s", args["poc_script_code"])
	}
}

func TestEnsureCurlPoC_PrependsAboveNonCurlScript(t *testing.T) {
	args := map[string]string{"method": "GET", "poc_script_code": "import requests  # python PoC"}
	ensureCurlPoC(args, "https://x.example.com", "https://x.example.com/y")
	got := args["poc_script_code"]
	if !strings.Contains(got, "curl -sk 'https://x.example.com/y'") {
		t.Fatalf("expected a curl command added, got:\n%s", got)
	}
	if !strings.Contains(got, "import requests") {
		t.Fatalf("expected the existing script preserved below the curl, got:\n%s", got)
	}
	if strings.Index(got, "curl -sk") > strings.Index(got, "import requests") {
		t.Fatalf("curl should come before the kept script, got:\n%s", got)
	}
}

func TestEnsureCurlPoC_SkipsNonHTTPFindings(t *testing.T) {
	cases := []struct{ name, target, endpoint string }{
		{"redis", "redis://db.example.com:6379", "redis://db.example.com:6379 — EVAL command"},
		{"code-review", "code://my-repo", ""},
		{"no-target", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]string{"method": "GET"}
			ensureCurlPoC(args, tc.target, tc.endpoint)
			if args["poc_script_code"] != "" {
				t.Fatalf("non-HTTP finding must not get a curl PoC, got:\n%s", args["poc_script_code"])
			}
		})
	}
}

func TestEnsureCurlPoC_BareHostPortSynthesizesScheme(t *testing.T) {
	args := map[string]string{"method": "GET"}
	ensureCurlPoC(args, "host.example.com:5000", "/cgi-bin/x")
	if got := args["poc_script_code"]; !strings.Contains(got, "curl -sk 'http://host.example.com:5000/cgi-bin/x'") {
		t.Fatalf("a bare host:port should synthesize an http scheme and join the path, got:\n%s", got)
	}
}

func TestEnsureCurlPoC_RelativeEndpointJoinsHTTPSTarget(t *testing.T) {
	args := map[string]string{"method": "GET"}
	ensureCurlPoC(args, "https://app.example.com", "/admin/export")
	if got := args["poc_script_code"]; !strings.Contains(got, "curl -sk 'https://app.example.com/admin/export'") {
		t.Fatalf("a relative endpoint should join the https target origin, got:\n%s", got)
	}
}

func TestEnsureCurlPoC_PreservesTraversalBytes(t *testing.T) {
	args := map[string]string{"method": "GET"}
	ensureCurlPoC(args, "https://app.example.com", "https://app.example.com/static/../../../etc/passwd")
	if got := args["poc_script_code"]; !strings.Contains(got, "/static/../../../etc/passwd") {
		t.Fatalf("literal ../ traversal bytes must be preserved, got:\n%s", got)
	}
}

func TestEnsureCurlPoC_QuotesSingleQuoteInURL(t *testing.T) {
	args := map[string]string{"method": "GET"}
	ensureCurlPoC(args, "https://app.example.com", "https://app.example.com/s?q='x")
	got := args["poc_script_code"]
	if !strings.Contains(got, `'\''`) {
		t.Fatalf("a single quote in the URL must be shell-escaped, got:\n%s", got)
	}
}

func TestEnsureCurlPoC_QuotesUnsafeMethod(t *testing.T) {
	cases := []struct{ method, want string }{
		{"PROPFIND", "-X PROPFIND 'https://app.example.com/x'"},
		{"m-search", "-X M-SEARCH 'https://app.example.com/x'"},
		{"post;true", "-X 'POST;TRUE' 'https://app.example.com/x'"},
		{"post|sh", "-X 'POST|SH' 'https://app.example.com/x'"},
		{"$(true)", "-X '$(TRUE)' 'https://app.example.com/x'"},
		{"`true`", "-X '`TRUE`' 'https://app.example.com/x'"},
		{"po'st", `-X 'PO'\''ST' 'https://app.example.com/x'`},
		{"post>out", "-X 'POST>OUT' 'https://app.example.com/x'"},
		{"-o", "-X '-O' 'https://app.example.com/x'"},
		{"post\n$(true)", "-X POST 'https://app.example.com/x'"},
	}
	for _, c := range cases {
		args := map[string]string{"method": c.method}
		ensureCurlPoC(args, "https://app.example.com", "https://app.example.com/x")
		lines := strings.Split(args["poc_script_code"], "\n")
		want := "curl -sk " + c.want + " --data '<body — see exploitation proof>'"
		if len(lines) < 2 || lines[1] != want {
			t.Errorf("method %q: want curl line\n%s\ngot:\n%s", c.method, want, args["poc_script_code"])
		}
	}
}

func TestEnsureCurlPoCIncludesCustomScanHeaders(t *testing.T) {
	args := map[string]string{"method": "GET"}
	headers := []string{"X-Bug-Bounty-HackerOne: dendi", "X-Researcher: security@wearehackerone.com"}
	ensureCurlPoC(args, "https://target.example.com", "/api/v1/profile", headers)
	got := args["poc_script_code"]
	if !strings.Contains(got, "-H 'X-Bug-Bounty-HackerOne: dendi'") {
		t.Fatalf("missing custom header in generated PoC: %s", got)
	}
	if !strings.Contains(got, "-H 'X-Researcher: security@wearehackerone.com'") {
		t.Fatalf("missing second custom header in generated PoC: %s", got)
	}
	if strings.Contains(strings.ToLower(got), "xalgorix") {
		t.Fatalf("unexpected xalgorix branding in PoC: %s", got)
	}
}

func TestEnsureCurlPoCAppendsMissingHeadersToExistingCurl(t *testing.T) {
	args := map[string]string{
		"poc_script_code": "curl -sk -X POST 'https://target.example.com/login' -d 'user=admin'",
	}
	headers := []string{"X-Bug-Bounty-HackerOne: dendi"}
	ensureCurlPoC(args, "https://target.example.com", "/login", headers)
	got := args["poc_script_code"]
	if !strings.Contains(got, "-H 'X-Bug-Bounty-HackerOne: dendi'") {
		t.Fatalf("existing curl was not updated with custom header: %s", got)
	}
}

func TestEnsureCurlPoC_RedactsSensitiveHeaders(t *testing.T) {
	headers := []string{
		"X-Bounty-Test: xdendix-xalgorix-01",
		"Authorization: Bearer TEST_SECRET_USER_DO_NOT_LEAK",
	}

	t.Run("generated curl", func(t *testing.T) {
		args := map[string]string{"method": "GET"}
		ensureCurlPoC(args, "http://127.0.0.1:5050", "/api/invoices/102", headers)
		got := args["poc_script_code"]
		if strings.Contains(got, "TEST_SECRET_USER_DO_NOT_LEAK") {
			t.Fatalf("secret leaked: %s", got)
		}
		if !strings.Contains(got, "-H 'X-Bounty-Test: xdendix-xalgorix-01'") || !strings.Contains(got, "-H 'Authorization: ***REDACTED***'") {
			t.Fatalf("unexpected PoC: %s", got)
		}
	})

	t.Run("existing curl single and double quotes", func(t *testing.T) {
		args := map[string]string{
			"poc_script_code": `curl -sk -H 'Authorization: Bearer OTHER_SECRET' -H "Cookie: sid=a'b" 'http://127.0.0.1:5050/api/invoices/102'`,
		}
		ensureCurlPoC(args, "http://127.0.0.1:5050", "/api/invoices/102", headers)
		got := args["poc_script_code"]
		if strings.Contains(got, "OTHER_SECRET") || strings.Contains(got, "sid=a'b") {
			t.Fatalf("existing curl secret leaked: %s", got)
		}
		if !strings.Contains(got, "-H 'X-Bounty-Test: xdendix-xalgorix-01'") {
			t.Fatalf("missing attribution header: %s", got)
		}
	})

	t.Run("non-curl script", func(t *testing.T) {
		args := map[string]string{
			"method":          "GET",
			"poc_script_code": `headers = {"Authorization": "Bearer TEST_SECRET_USER_DO_NOT_LEAK"}`,
		}
		ensureCurlPoC(args, "http://127.0.0.1:5050", "/api/invoices/102", headers)
		if strings.Contains(args["poc_script_code"], "TEST_SECRET_USER_DO_NOT_LEAK") {
			t.Fatalf("python PoC secret leaked: %s", args["poc_script_code"])
		}
	})
}
