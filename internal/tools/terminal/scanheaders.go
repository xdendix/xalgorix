package terminal

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/xdendix/xalgorix/v4/internal/config"
	"github.com/xdendix/xalgorix/v4/internal/scanctx"
	"github.com/xdendix/xalgorix/v4/internal/scanheaders"
)

// scanHeaderTool describes how one HTTP command-line tool takes a custom
// request header, so an operator-configured scan/attribution header can be
// passed straight through to it.
type scanHeaderTool struct {
	name string
	// flag is a fmt template for one header; %s receives the shell-quoted
	// "Name: value".
	flag string
	// allowedSubcommands restricts injection to specific subcommands (lower-cased).
	// Empty means every invocation of the tool accepts flag.
	allowedSubcommands []string
	// dedicated maps a lower-cased header name to the tool's own options for
	// setting that header (curl -A for User-Agent, for example). A header the
	// agent set through one of them counts as already present, so an operator
	// default never overrides a value the agent chose on purpose, such as a
	// User-Agent payload.
	dedicated map[string][]string
	// disallowedSubcommands skips header injection for non-HTTP or info subcommands.
	disallowedSubcommands []string
	// variadicHeaders marks a tool (like x8) whose -H accepts multiple values
	// after a SINGLE -H flag and errors if -H is passed more than once.
	variadicHeaders bool
	// skipInfoOnly skips injection for -h, --help, -V, --version invocations.
	skipInfoOnly bool
}

// scanHeaderTools are the HTTP tools that can accept scan headers when their
// explicit target origin is within the current scan's declared origins.
// httpx, nuclei, curl, ffuf, gobuster (HTTP modes), katana, dalfox and sqlmap
// accept repeatable -H "Name: value". wget must use --header=: its -H is
// --span-hosts, so a -H would switch on recursive cross-host fetching and turn
// the header text into an extra URL.
// Verified against katana 1.8.0 (-H), dalfox 3.3.0 (-H; note dalfox may replace
// a custom header value with a reflection canary on one probe), and x8 4.3.0
// (single variadic -H flag; repeated -H errors out).
var scanHeaderTools = []scanHeaderTool{
	{name: "httpx", flag: "-H %s"},
	{name: "nuclei", flag: "-H %s"},
	{name: "curl", flag: "-H %s", dedicated: map[string][]string{
		"user-agent": {"-A", "--user-agent"},
		"referer":    {"-e", "--referer"},
	}},
	{name: "wget", flag: "--header=%s", dedicated: map[string][]string{
		"user-agent": {"-U", "--user-agent"},
		"referer":    {"--referer"},
	}},
	{name: "ffuf", flag: "-H %s"},
	{
		name:               "gobuster",
		flag:               "-H %s",
		allowedSubcommands: []string{"dir", "vhost", "fuzz"},
		dedicated: map[string][]string{
			"user-agent": {"-a", "--useragent", "--random-agent", "--rua"},
		},
	},
	{name: "katana", flag: "-H %s"},
	{
		name: "dalfox",
		flag: "-H %s",
		disallowedSubcommands: []string{
			"server", "payload", "mcp", "completion", "help", "version",
		},
		dedicated: map[string][]string{
			"user-agent": {"--user-agent"},
			"cookie":     {"--cookies", "--cookie-from-raw", "--cookie"},
		},
		skipInfoOnly: true,
	},
	{
		name:            "x8",
		flag:            "-H %s",
		variadicHeaders: true,
		skipInfoOnly:    true,
	},
	{name: "sqlmap", flag: "-H %s", dedicated: map[string][]string{
		"user-agent": {"-A", "--user-agent", "--random-agent", "--mobile"},
		"referer":    {"--referer"},
		"cookie":     {"--cookie"},
		"host":       {"--host"},
	}},
}

// InjectScanHeadersIntoCommand appends operator-configured scan headers to
// supported HTTP commands only when their explicit URL origin is declared by
// the active scan. Unknown, file-fed, and out-of-origin targets are left alone.
func InjectScanHeadersIntoCommand(command string) string {
	return InjectScanHeadersIntoCommandForContext("", command)
}

// InjectScanHeadersIntoCommandForContext merges per-scan custom headers from
// ScanContext (higher priority) with global config ScanHeaders and appends
// them only to supported HTTP invocations targeting a declared scan origin.
func InjectScanHeadersIntoCommandForContext(contextID, command string) string {
	var perScan []string
	if contextID != "" {
		if sc := scanctx.Get(contextID); sc != nil {
			perScan = sc.ScanHeaders()
		}
	}
	return injectScanHeadersForOrigins(command, scanheaders.Merge(perScan, config.Get().ScanHeaders), scanOriginsForContext(contextID))
}

func scanOriginsForContext(contextID string) []string {
	if contextID == "" {
		return nil
	}
	sc := scanctx.Get(contextID)
	if sc == nil {
		return nil
	}
	origins := make(map[string]struct{})
	for _, target := range sc.Targets() {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		if strings.Contains(target, "://") {
			if origin, ok := canonicalHTTPOrigin(target); ok {
				origins[origin] = struct{}{}
			}
			continue
		}
		u, err := url.Parse("https://" + target)
		if err != nil || u.Hostname() == "" || u.User != nil {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		port := u.Port()
		if port == "" {
			origins["http://"+net.JoinHostPort(host, "80")] = struct{}{}
			origins["https://"+net.JoinHostPort(host, "443")] = struct{}{}
		} else {
			origins["http://"+net.JoinHostPort(host, port)] = struct{}{}
			origins["https://"+net.JoinHostPort(host, port)] = struct{}{}
		}
	}
	out := make([]string, 0, len(origins))
	for origin := range origins {
		out = append(out, origin)
	}
	sort.Strings(out)
	return out
}

func canonicalHTTPOrigin(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Hostname() == "" {
		return "", false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return scheme + "://" + net.JoinHostPort(host, port), true
}

func commandOriginAllowed(args string, allowedOrigins []string) bool {
	if len(allowedOrigins) == 0 || strings.ContainsAny(args, "$`") {
		return false
	}
	allowed := make(map[string]bool, len(allowedOrigins))
	for _, origin := range allowedOrigins {
		allowed[origin] = true
	}
	var found bool
	for _, token := range splitShellWords(args) {
		lowerToken := strings.ToLower(token)
		for _, flag := range []string{
			"-l", "--list", "-list", "--target-list", "-target-list",
			"--targets", "-targets", "--input-list", "-input-list",
			"-i", "--input", "-input", "--input-file", "-request", "--request", "--request-file",
			"--location", "--location-trusted", "--follow-redirects", "-follow-redirects", "-r",
		} {
			if lowerToken == flag || strings.HasPrefix(lowerToken, flag+"=") {
				return false
			}
		}
		if token == "-K" || strings.HasPrefix(token, "-K=") {
			return false
		}
		raw := token
		switch {
		case strings.HasPrefix(lowerToken, "--url="):
			raw = raw[len("--url="):]
		case strings.HasPrefix(lowerToken, "--target="):
			raw = raw[len("--target="):]
		case strings.HasPrefix(lowerToken, "-u="):
			raw = raw[len("-u="):]
		}
		if !strings.HasPrefix(strings.ToLower(raw), "http://") && !strings.HasPrefix(strings.ToLower(raw), "https://") {
			continue
		}
		origin, ok := canonicalHTTPOrigin(raw)
		if !ok || !allowed[origin] {
			return false
		}
		found = true
	}
	return found
}

func injectScanHeadersForOrigins(command string, headers, allowedOrigins []string) string {
	if len(headers) == 0 || len(allowedOrigins) == 0 {
		return command
	}
	return rewriteShellSegments(command, func(segment string) string {
		return injectScanHeadersIntoSegmentForOrigins(segment, headers, allowedOrigins)
	})
}

// injectScanHeaders is the syntax-only core for tests without a scan context.
func injectScanHeaders(command string, headers []string) string {
	if len(headers) == 0 {
		return command
	}
	return rewriteShellSegments(command, func(segment string) string {
		return injectScanHeadersIntoSegment(segment, headers)
	})
}

func injectScanHeadersIntoSegmentForOrigins(segment string, headers, allowedOrigins []string) string {
	for i := range scanHeaderTools {
		tool := &scanHeaderTools[i]
		if !hasToolCommand(segment, tool.name) {
			continue
		}
		args := argsAfterTool(segment, tool.name)
		if !toolAllowsArgs(tool, args) ||
			(tool.skipInfoOnly && isToolInfoOnly(tool.name, args)) ||
			!commandOriginAllowed(args, allowedOrigins) {
			return segment
		}
		return injectScanHeadersIntoSegment(segment, headers)
	}
	return segment
}

// injectScanHeadersIntoSegment appends header flags for a single piped stage
// when that stage invokes one of scanHeaderTools. A stage that invokes no such
// tool (or invokes a disallowed subcommand such as gobuster dns) is returned
// unchanged.
func injectScanHeadersIntoSegment(segment string, headers []string) string {
	var tool *scanHeaderTool
	for i := range scanHeaderTools {
		if hasToolCommand(segment, scanHeaderTools[i].name) {
			tool = &scanHeaderTools[i]
			break
		}
	}
	if tool == nil {
		return segment
	}
	args := argsAfterTool(segment, tool.name)
	if !toolAllowsArgs(tool, args) {
		return segment
	}
	if tool.skipInfoOnly && isToolInfoOnly(tool.name, args) {
		return segment
	}
	if tool.variadicHeaders {
		return injectVariadicHeadersIntoSegment(segment, args, headers)
	}
	existing := extractHeaderNamesFromArgs(args)
	for _, h := range headers {
		name := strings.ToLower(scanHeaderName(h))
		if (name != "" && existing[name]) || segmentSetsHeaderViaOption(args, h, tool.dedicated) {
			continue
		}
		segment = appendCommandArg(segment, fmt.Sprintf(tool.flag, shellQuote(h)))
		if name != "" {
			existing[name] = true
		}
	}
	return segment
}

func toolAllowsArgs(tool *scanHeaderTool, args string) bool {
	words := splitShellWords(args)
	if len(tool.disallowedSubcommands) > 0 {
		if len(words) == 0 {
			return false
		}
		sub := strings.ToLower(words[0])
		for _, blocked := range tool.disallowedSubcommands {
			if sub == blocked {
				return false
			}
		}
	}
	if len(tool.allowedSubcommands) == 0 {
		return true
	}
	if len(words) == 0 {
		return false
	}
	sub := strings.ToLower(words[0])
	for _, allowed := range tool.allowedSubcommands {
		if sub == allowed {
			return true
		}
	}
	return false
}

func isToolInfoOnly(toolName, args string) bool {
	if isInfoOnlyInvocation(args) {
		return true
	}
	if toolName == "x8" {
		return isX8InfoOnly(args)
	}
	return false
}

type shellTokenSpan struct {
	value string
	start int
	end   int
}

func scanShellSpans(s string) []shellTokenSpan {
	var spans []shellTokenSpan
	var cur strings.Builder
	inWord := false
	wordStart := 0
	var quote rune
	ansiC := false

	flush := func(end int) {
		if inWord {
			spans = append(spans, shellTokenSpan{
				value: cur.String(),
				start: wordStart,
				end:   end,
			})
			cur.Reset()
			inWord = false
		}
	}

	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote == '\'' {
			if ansiC && c == '\\' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '\\') {
				cur.WriteByte(s[i+1])
				i++
				continue
			}
			if c == '\'' {
				quote = 0
				ansiC = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if quote == '"' {
			if c == '\\' && i+1 < len(s) {
				next := s[i+1]
				if next == '"' || next == '\\' || next == '$' || next == '`' || next == '\n' {
					if next != '\n' {
						cur.WriteByte(next)
					}
					i++
					continue
				}
			}
			if c == '"' {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			flush(i)
			continue
		}
		if !inWord && c == '#' {
			break
		}
		if c == ')' || c == ';' || c == '|' {
			flush(i)
			break
		}
		if !inWord {
			inWord = true
			wordStart = i
		}
		if c == '$' && i+1 < len(s) && s[i+1] == '\'' {
			quote = '\''
			ansiC = true
			i++
			continue
		}
		if c == '\'' {
			quote = '\''
			continue
		}
		if c == '"' {
			quote = '"'
			continue
		}
		if c == '\\' && i+1 < len(s) {
			cur.WriteByte(s[i+1])
			i++
			continue
		}
		cur.WriteByte(c)
	}
	flush(len(s))
	return spans
}

// injectVariadicHeadersIntoSegment injects missing headers into a tool (x8)
// whose -H flag accepts multiple space-separated header values and rejects
// repeated -H flags. Existing --headers boolean switches are ignored.
func injectVariadicHeadersIntoSegment(segment, args string, headers []string) string {
	spans := scanShellSpans(args)
	existing := make(map[string]bool)
	flagMode := ""
	flagStart := -1
	insertEnd := -1
	foundAnyFlag := false

	recordHeader := func(raw string) {
		if n := scanHeaderName(strings.TrimSpace(raw)); n != "" {
			existing[strings.ToLower(n)] = true
		}
	}

	for i := 0; i < len(spans); i++ {
		sp := spans[i]
		if sp.value == "--" {
			break
		}
		switch {
		case sp.value == "-H":
			foundAnyFlag = true
			valEnd := -1
			j := i + 1
			for j < len(spans) && !strings.HasPrefix(spans[j].value, "-") {
				recordHeader(spans[j].value)
				valEnd = spans[j].end
				j++
			}
			if flagMode == "" && valEnd > 0 {
				flagMode = "space"
				flagStart = sp.start
				insertEnd = valEnd
			}
			i = j - 1
		case strings.HasPrefix(sp.value, "-H="):
			foundAnyFlag = true
			recordHeader(sp.value[len("-H="):])
			if flagMode == "" {
				flagMode = "eq"
				flagStart = sp.start
				insertEnd = sp.end
			}
		case strings.HasPrefix(sp.value, "-H") && len(sp.value) > 2 && strings.ContainsRune(sp.value[2:], ':'):
			foundAnyFlag = true
			recordHeader(sp.value[2:])
			if flagMode == "" {
				flagMode = "sticky"
				flagStart = sp.start
				insertEnd = sp.end
			}
		}
	}

	var toAdd []string
	for _, h := range headers {
		name := strings.ToLower(scanHeaderName(h))
		if name != "" && existing[name] {
			continue
		}
		toAdd = append(toAdd, shellQuote(h))
		if name != "" {
			existing[name] = true
		}
	}
	if len(toAdd) == 0 {
		return segment
	}
	joined := strings.Join(toAdd, " ")
	if !foundAnyFlag {
		return appendCommandArg(segment, "-H "+joined)
	}
	if flagMode == "" {
		// Bare trailing -H with no value: leave untouched to avoid guessing.
		return segment
	}

	idx := strings.LastIndex(segment, args)
	if idx < 0 {
		return segment
	}
	var updatedArgs string
	switch flagMode {
	case "space":
		updatedArgs = args[:insertEnd] + " " + joined + args[insertEnd:]
	case "eq":
		updatedArgs = args[:flagStart] + "-H " + args[flagStart+3:insertEnd] + " " + joined + args[insertEnd:]
	case "sticky":
		updatedArgs = args[:flagStart] + "-H " + args[flagStart+2:insertEnd] + " " + joined + args[insertEnd:]
	default:
		return segment
	}
	return segment[:idx] + updatedArgs + segment[idx+len(args):]
}

// extractHeaderNamesFromArgs scans shell words from tool arguments and returns
// the lower-cased header names already passed via -H, -header, --header,
// -headers, or --headers (splitting multi-line values on literal \n / \r\n or
// actual newlines for plural --headers/-headers flags).
func extractHeaderNamesFromArgs(args string) map[string]bool {
	names := make(map[string]bool)
	words := splitShellWords(args)
	add := func(raw string, multiLine bool) {
		if multiLine {
			raw = strings.ReplaceAll(raw, `\r\n`, "\n")
			raw = strings.ReplaceAll(raw, `\n`, "\n")
			raw = strings.ReplaceAll(raw, "\r\n", "\n")
			for _, line := range strings.Split(raw, "\n") {
				if n := scanHeaderName(strings.TrimSpace(line)); n != "" {
					names[strings.ToLower(n)] = true
				}
			}
			return
		}
		if n := scanHeaderName(strings.TrimSpace(raw)); n != "" {
			names[strings.ToLower(n)] = true
		}
	}
	for i := 0; i < len(words); i++ {
		w := words[i]
		if w == "--" {
			break
		}
		wl := strings.ToLower(w)
		switch {
		case w == "-H" || wl == "-header" || wl == "--header":
			if i+1 < len(words) {
				add(words[i+1], false)
				i++
			}
		case wl == "-headers" || wl == "--headers":
			if i+1 < len(words) {
				add(words[i+1], true)
				i++
			}
		case strings.HasPrefix(w, "-H="):
			add(w[len("-H="):], false)
		case strings.HasPrefix(w, "-H") && len(w) > 2 && strings.ContainsRune(w[2:], ':'):
			add(w[2:], false)
		case strings.HasPrefix(wl, "--header="):
			add(w[len("--header="):], false)
		case strings.HasPrefix(wl, "-header="):
			add(w[len("-header="):], false)
		case strings.HasPrefix(wl, "--headers="):
			add(w[len("--headers="):], true)
		case strings.HasPrefix(wl, "-headers="):
			add(w[len("-headers="):], true)
		}
	}
	return names
}

// splitShellWords splits args into unquoted shell words, preserving literal
// backslash sequences inside double quotes (such as sqlmap's "\n" delimiter)
// and supporting ANSI-C $'...' literals.
func splitShellWords(s string) []string {
	var words []string
	var cur strings.Builder
	inWord := false
	var quote rune
	ansiC := false

	flush := func() {
		if inWord {
			words = append(words, cur.String())
			cur.Reset()
			inWord = false
		}
	}

	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote == '\'' {
			if ansiC && c == '\\' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '\\') {
				cur.WriteByte(s[i+1])
				i++
				inWord = true
				continue
			}
			if c == '\'' {
				quote = 0
				ansiC = false
			} else {
				cur.WriteByte(c)
			}
			inWord = true
			continue
		}
		if quote == '"' {
			if c == '\\' && i+1 < len(s) {
				next := s[i+1]
				if next == '"' || next == '\\' || next == '$' || next == '`' || next == '\n' {
					if next != '\n' {
						cur.WriteByte(next)
					}
					i++
					inWord = true
					continue
				}
			}
			if c == '"' {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			inWord = true
			continue
		}
		if c == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '\n' {
				i++
				continue
			}
			cur.WriteByte(next)
			i++
			inWord = true
			continue
		}
		if c == '$' && i+1 < len(s) && s[i+1] == '\'' {
			quote = '\''
			ansiC = true
			inWord = true
			i++
			continue
		}
		if c == '\'' || c == '"' {
			quote = rune(c)
			inWord = true
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			flush()
			continue
		}
		cur.WriteByte(c)
		inWord = true
	}
	flush()
	return words
}

// argsAfterTool returns the part of segment after the first word naming tool
// (bare or as a path), so options of a wrapper in front of it, like the -e of
// "stdbuf -eL curl ...", are not read as the tool's own. It returns segment
// unchanged when the tool word is not found.
func argsAfterTool(segment, tool string) string {
	re := regexp.MustCompile(`(?i)(?:^|[\s/(])` + regexp.QuoteMeta(tool) + `(?:\s|$)`)
	if loc := re.FindStringIndex(segment); loc != nil {
		return segment[loc[1]:]
	}
	return segment
}

// segmentSetsHeaderViaOption reports whether args set header through one of
// the tool's dedicated options (curl -A "x", wget --user-agent=x, ...). Short
// options may carry their value attached (-Ax), long ones take it after a
// space or "=".
func segmentSetsHeaderViaOption(args, header string, dedicated map[string][]string) bool {
	opts := dedicated[strings.ToLower(scanHeaderName(header))]
	for _, opt := range opts {
		pattern := `(?:^|\s)` + regexp.QuoteMeta(opt)
		if strings.HasPrefix(opt, "--") {
			pattern += `(?:[=\s]|$)`
		}
		if regexp.MustCompile(pattern).MatchString(args) {
			return true
		}
	}
	return false
}

// scanHeaderName returns the trimmed name part of a "Name: value" header, or
// "" when header has no name.
func scanHeaderName(header string) string {
	idx := strings.IndexByte(header, ':')
	if idx <= 0 {
		return ""
	}
	return strings.TrimSpace(header[:idx])
}
