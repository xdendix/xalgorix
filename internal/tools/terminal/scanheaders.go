package terminal

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scanheaders"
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
}

// scanHeaderTools are the HTTP tools whose invocations get the scan headers.
// httpx, nuclei, curl, ffuf, gobuster (HTTP modes), katana, dalfox and sqlmap
// accept repeatable -H "Name: value". wget must use --header=: its -H is
// --span-hosts, so a -H would switch on recursive cross-host fetching and turn
// the header text into an extra URL.
// Note: katana and dalfox are wired for their standard -H syntax and should be
// smoke-tested once installed in the environment.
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
	{name: "dalfox", flag: "-H %s", dedicated: map[string][]string{
		"user-agent": {"--user-agent"},
	}},
	{name: "sqlmap", flag: "-H %s", dedicated: map[string][]string{
		"user-agent": {"-A", "--user-agent", "--random-agent", "--mobile"},
		"referer":    {"--referer"},
		"cookie":     {"--cookie"},
		"host":       {"--host"},
	}},
}

// InjectScanHeadersIntoCommand appends the operator-configured scan headers
// (XALGORIX_SCAN_HEADERS / -H) to every supported HTTP tool invocation in
// command, each in that tool's own header syntax, so terminal traffic carries
// the same identifying header as the agent's own requests. It is pipe-aware
// (each piped stage is handled independently) and idempotent: a header already
// present on a stage is never duplicated. Returns command unchanged when no
// scan headers are configured or no matching tool is invoked.
func InjectScanHeadersIntoCommand(command string) string {
	return InjectScanHeadersIntoCommandForContext("", command)
}

// InjectScanHeadersIntoCommandForContext merges per-scan custom headers from
// ScanContext (higher priority) with global config ScanHeaders and appends
// them to every supported HTTP tool invocation in command.
func InjectScanHeadersIntoCommandForContext(contextID, command string) string {
	var perScan []string
	if contextID != "" {
		if sc := scanctx.Get(contextID); sc != nil {
			perScan = sc.ScanHeaders()
		}
	}
	return injectScanHeaders(command, scanheaders.Merge(perScan, config.Get().ScanHeaders))
}

// injectScanHeaders is the pure core of InjectScanHeadersIntoCommand, taking
// the header list explicitly so it can be tested without global config.
func injectScanHeaders(command string, headers []string) string {
	if len(headers) == 0 {
		return command
	}
	return rewriteShellSegments(command, func(segment string) string {
		return injectScanHeadersIntoSegment(segment, headers)
	})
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
	if len(tool.allowedSubcommands) == 0 {
		return true
	}
	words := splitShellWords(args)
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
