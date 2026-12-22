package reporting

import (
	"net/url"
	"regexp"
	"strings"
)

// curlPresentRE matches a curl invocation at the start of the PoC or after a
// shell separator / quote, so an existing command is never duplicated.
var curlPresentRE = regexp.MustCompile(`(?:^|[\s;&|("` + "`" + `])curl\s`)

// curlLeadingVerbRE strips a leading HTTP verb from an endpoint written as
// "POST https://host/graphql".
var curlLeadingVerbRE = regexp.MustCompile(`^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+`)

// curlBareMethodRE matches an HTTP method that is safe to place on a shell
// command line unquoted. The method is model-supplied text, so anything else
// is shell-quoted like the URL.
var curlBareMethodRE = regexp.MustCompile(`^[A-Z][A-Z0-9_-]*$`)

const sensitiveHeaderNames = `authorization|proxy-authorization|cookie|x-api-key|x-auth-token|x-access-token|x-session-token|x-csrf-token`

var (
	sensitiveHeaderSingleRE = regexp.MustCompile(`(?i)((?:-H|--header)(?:\s+|=)'\s*(?:` + sensitiveHeaderNames + `)\s*:\s*)([^'\r\n]+)`)
	sensitiveHeaderDoubleRE = regexp.MustCompile(`(?i)((?:-H|--header)(?:\s+|=)"\s*(?:` + sensitiveHeaderNames + `)\s*:\s*)([^"\r\n]+)`)
)

func isSensitiveHeaderName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization", "cookie",
		"x-api-key", "x-auth-token", "x-access-token", "x-session-token", "x-csrf-token":
		return true
	}
	return false
}

func redactHeader(h string) string {
	name, _, ok := strings.Cut(h, ":")
	if !ok || !isSensitiveHeaderName(name) {
		return h
	}
	return strings.TrimSpace(name) + ": ***REDACTED***"
}

func redactPoCHeaders(poc string, headers []string) string {
	poc = sensitiveHeaderSingleRE.ReplaceAllString(poc, "${1}***REDACTED***")
	poc = sensitiveHeaderDoubleRE.ReplaceAllString(poc, "${1}***REDACTED***")
	for _, h := range headers {
		name, val, ok := strings.Cut(h, ":")
		if !ok || !isSensitiveHeaderName(name) {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) >= 4 {
			poc = strings.ReplaceAll(poc, val, "***REDACTED***")
		}
		if _, tok, ok := strings.Cut(val, " "); ok {
			if tok = strings.TrimSpace(tok); len(tok) >= 4 {
				poc = strings.ReplaceAll(poc, tok, "***REDACTED***")
			}
		}
	}
	return poc
}

// ensureCurlPoC fills args["poc_script_code"] with a replayable curl command
// for an HTTP(S) finding's affected endpoint when it does not already contain
// one, attaches configured attribution headers, and redacts sensitive headers.
func ensureCurlPoC(args map[string]string, target, endpoint string, scanHeaders ...[]string) {
	var headers []string
	for _, group := range scanHeaders {
		for _, h := range group {
			if h = strings.TrimSpace(h); h != "" {
				headers = append(headers, h)
			}
		}
	}

	if curlPresentRE.MatchString(args["poc_script_code"]) {
		if len(headers) > 0 {
			args["poc_script_code"] = appendHeadersToExistingCurl(args["poc_script_code"], headers)
		}
		args["poc_script_code"] = redactPoCHeaders(args["poc_script_code"], headers)
		return
	}
	reqURL, ok := affectedRequestURL(endpoint, target)
	if !ok {
		return
	}

	method := strings.ToUpper(curlFirstToken(args["method"]))
	curl := "curl -sk"
	switch {
	case method == "HEAD":
		curl += " -I"
	case method != "" && method != "GET":
		if curlBareMethodRE.MatchString(method) {
			curl += " -X " + method
		} else {
			curl += " -X " + curlShellQuote(method)
		}
	}
	for _, h := range headers {
		curl += " -H " + curlShellQuote(redactHeader(h))
	}
	curl += " " + curlShellQuote(reqURL)
	header := "# Replayable request for the affected endpoint; the exact payload is in the exploitation proof.\n"
	if method != "" && method != "GET" && method != "HEAD" {
		curl += " --data '<body — see exploitation proof>'"
		header = "# Template request (body not captured — fill from exploitation proof before replaying).\n"
	}

	block := header + curl
	if existing := strings.TrimSpace(args["poc_script_code"]); existing != "" {
		block += "\n\n" + redactPoCHeaders(existing, headers)
	}
	args["poc_script_code"] = block
}

// appendHeadersToExistingCurl ensures an agent-written curl PoC includes any
// missing custom scan headers on its first curl line without duplicating headers
// that are already present.
func appendHeadersToExistingCurl(poc string, headers []string) string {
	lower := strings.ToLower(poc)
	var flags []string
	for _, h := range headers {
		idx := strings.IndexByte(h, ':')
		if idx <= 0 {
			continue
		}
		namePrefix := strings.ToLower(strings.TrimSpace(h[:idx])) + ":"
		if strings.Contains(lower, namePrefix) {
			continue
		}
		flags = append(flags, "-H "+curlShellQuote(redactHeader(h)))
	}
	if len(flags) == 0 {
		return poc
	}
	lines := strings.Split(poc, "\n")
	for i, line := range lines {
		if curlPresentRE.MatchString(line) {
			lines[i] = strings.TrimRight(line, " \t") + " " + strings.Join(flags, " ")
			break
		}
	}
	return strings.Join(lines, "\n")
}

// affectedRequestURL resolves the finding's affected request URL from the
// reported endpoint (preferred) or target. It returns ok=false for a finding
// that is not addressable over HTTP(S), so those keep no curl PoC.
func affectedRequestURL(endpoint, target string) (string, bool) {
	ep := strings.TrimRight(curlFirstToken(curlLeadingVerbRE.ReplaceAllString(strings.TrimSpace(endpoint), "")), ",;)")

	// 1. Endpoint is already an absolute http(s) URL — keep its exact bytes
	// (literal ../ segments and encoding matter for replay).
	if parseHTTPURL(ep) != nil {
		return ep, true
	}

	// 2. Target is an absolute http(s) URL; join an endpoint path when present.
	if base := parseHTTPURL(curlFirstToken(target)); base != nil {
		origin := base.Scheme + "://" + base.Host
		if strings.HasPrefix(ep, "/") {
			return origin + ep, true
		}
		if base.Path != "" && base.Path != "/" {
			return origin + base.Path, true
		}
		return origin, true
	}

	// 3. Target is a bare host[:port] with no scheme — synthesize one.
	if t := curlFirstToken(target); t != "" && !strings.Contains(t, "://") {
		if u, err := url.Parse("//" + t); err == nil && u.Hostname() != "" {
			scheme := "https"
			if p := u.Port(); p != "" && p != "443" {
				scheme = "http"
			}
			origin := scheme + "://" + u.Host
			if strings.HasPrefix(ep, "/") {
				return origin + ep, true
			}
			return origin, true
		}
	}

	return "", false
}

// parseHTTPURL parses raw as an absolute http(s) URL, or returns nil. A bare
// host or a non-HTTP scheme (code://, redis://, ftp://) yields nil.
func parseHTTPURL(raw string) *url.URL {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.Contains(raw, "://") {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil
	}
	return u
}

func curlFirstToken(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func curlShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
