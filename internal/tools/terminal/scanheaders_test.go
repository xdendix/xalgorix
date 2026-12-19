package terminal

import (
	"strings"
	"testing"

	"github.com/xdendix/xalgorix/v4/internal/scanctx"
)

func TestInjectScanHeaders(t *testing.T) {
	one := []string{"X-Bug-Bounty: ulises2k"}
	two := []string{"X-Bug-Bounty: ulises2k", "X-Scan-ID: e-42"}
	withUA := []string{"X-Bug-Bounty: ulises2k", "User-Agent: Xalgorix-run"}
	sqlmapDefaults := []string{
		"X-Bug-Bounty: ulises2k",
		"User-Agent: Xalgorix-run",
		"Referer: https://scan.example",
		"Cookie: sid=default",
		"Host: default.example",
	}
	tests := []struct {
		name    string
		cmd     string
		headers []string
		want    string
	}{
		{
			name:    "no headers configured is a no-op",
			cmd:     "httpx -silent -u https://t.com",
			headers: nil,
			want:    "httpx -silent -u https://t.com",
		},
		{
			name:    "httpx gets the header",
			cmd:     "httpx -silent -u https://t.com",
			headers: one,
			want:    "httpx -silent -u https://t.com -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "nuclei gets the header",
			cmd:     "nuclei -u https://t.com -severity high",
			headers: one,
			want:    "nuclei -u https://t.com -severity high -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "non-HTTP tool is untouched",
			cmd:     "nmap -sV t.com",
			headers: one,
			want:    "nmap -sV t.com",
		},
		{
			name:    "a tool only mentioned as an argument is untouched",
			cmd:     "grep -c curl notes.txt",
			headers: one,
			want:    "grep -c curl notes.txt",
		},
		{
			name:    "curl gets the header",
			cmd:     "curl -s https://t.com",
			headers: one,
			want:    "curl -s https://t.com -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "wget gets the header through --header, never -H",
			cmd:     "wget -q https://t.com",
			headers: one,
			want:    "wget -q https://t.com --header='X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "curl in a pipe is rewritten",
			cmd:     "cat hosts.txt | curl -s -K -",
			headers: one,
			want:    "cat hosts.txt | curl -s -K - -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "curl behind xargs is rewritten",
			cmd:     "cat urls.txt | xargs -I{} curl -s {}",
			headers: one,
			want:    "cat urls.txt | xargs -I{} curl -s {} -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "curl in a loop body is rewritten",
			cmd:     "for u in $(cat urls.txt); do curl -s \"$u\"; done",
			headers: one,
			want:    "for u in $(cat urls.txt); do curl -s \"$u\" -H 'X-Bug-Bounty: ulises2k'; done",
		},
		{
			name:    "an existing curl header is not duplicated",
			cmd:     `curl -s https://t.com -H 'x-bug-bounty: someoneelse'`,
			headers: one,
			want:    `curl -s https://t.com -H 'x-bug-bounty: someoneelse'`,
		},
		{
			name:    "an attached curl -H header is not duplicated",
			cmd:     `curl -s https://t.com -H"X-Bug-Bounty: someoneelse"`,
			headers: one,
			want:    `curl -s https://t.com -H"X-Bug-Bounty: someoneelse"`,
		},
		{
			name:    "an existing wget --header is not duplicated",
			cmd:     `wget -q https://t.com --header="X-Bug-Bounty: someoneelse"`,
			headers: one,
			want:    `wget -q https://t.com --header="X-Bug-Bounty: someoneelse"`,
		},
		{
			name:    "curl -A keeps the agent's User-Agent",
			cmd:     `curl -s -A "() { :; }; echo vulnerable" https://t.com`,
			headers: withUA,
			want:    `curl -s -A "() { :; }; echo vulnerable" https://t.com -H 'X-Bug-Bounty: ulises2k'`,
		},
		{
			name:    "curl --user-agent keeps the agent's User-Agent",
			cmd:     "curl --user-agent=probe https://t.com",
			headers: withUA,
			want:    "curl --user-agent=probe https://t.com -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "wget -U keeps the agent's User-Agent",
			cmd:     "wget -q -U probe https://t.com",
			headers: withUA,
			want:    "wget -q -U probe https://t.com --header='X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "curl without a User-Agent option gets the operator one",
			cmd:     "curl -s https://t.com",
			headers: withUA,
			want:    "curl -s https://t.com -H 'X-Bug-Bounty: ulises2k' -H 'User-Agent: Xalgorix-run'",
		},
		{
			name:    "a wrapper option before curl is not read as curl's",
			cmd:     "stdbuf -eL curl -s https://t.com",
			headers: []string{"Referer: https://scan.example"},
			want:    "stdbuf -eL curl -s https://t.com -H 'Referer: https://scan.example'",
		},
		{
			name:    "unknown wrapper before curl is left untouched",
			cmd:     "wrap -H 'X-Bug-Bounty: outer' curl -s https://t.com",
			headers: one,
			want:    "wrap -H 'X-Bug-Bounty: outer' curl -s https://t.com",
		},
		{
			name:    "curl and wget stages each use their own syntax",
			cmd:     "curl -s https://t.com/a | wget -q -i -",
			headers: one,
			want:    "curl -s https://t.com/a -H 'X-Bug-Bounty: ulises2k' | wget -q -i - --header='X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "only the httpx stage of a pipe is rewritten",
			cmd:     "cat subs.txt | httpx -silent -status-code",
			headers: one,
			want:    "cat subs.txt | httpx -silent -status-code -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "multiple headers each get a -H",
			cmd:     "httpx -u https://t.com",
			headers: two,
			want:    "httpx -u https://t.com -H 'X-Bug-Bounty: ulises2k' -H 'X-Scan-ID: e-42'",
		},
		{
			name:    "an already-present header is not duplicated",
			cmd:     `httpx -u https://t.com -H "X-Bug-Bounty: someoneelse"`,
			headers: one,
			want:    `httpx -u https://t.com -H "X-Bug-Bounty: someoneelse"`,
		},
		{
			name:    "both httpx and nuclei stages are rewritten",
			cmd:     "httpx -silent | nuclei -silent",
			headers: one,
			want:    "httpx -silent -H 'X-Bug-Bounty: ulises2k' | nuclei -silent -H 'X-Bug-Bounty: ulises2k'",
		},
		// --- ffuf ---
		{
			name:    "ffuf gets multiple headers",
			cmd:     "ffuf -u https://t.com/FUZZ -w words.txt",
			headers: two,
			want:    "ffuf -u https://t.com/FUZZ -w words.txt -H 'X-Bug-Bounty: ulises2k' -H 'X-Scan-ID: e-42'",
		},
		{
			name:    "ffuf existing header is not duplicated",
			cmd:     `ffuf -u https://t.com/FUZZ -w words.txt -H "x-bug-bounty: custom"`,
			headers: two,
			want:    `ffuf -u https://t.com/FUZZ -w words.txt -H "x-bug-bounty: custom" -H 'X-Scan-ID: e-42'`,
		},
		// --- gobuster ---
		{
			name:    "gobuster dir gets header",
			cmd:     "gobuster dir -u https://t.com -w words.txt",
			headers: one,
			want:    "gobuster dir -u https://t.com -w words.txt -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "gobuster vhost via path gets header",
			cmd:     "/usr/bin/gobuster vhost -u https://t.com -w subs.txt",
			headers: one,
			want:    "/usr/bin/gobuster vhost -u https://t.com -w subs.txt -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "gobuster fuzz gets header",
			cmd:     "gobuster fuzz -u https://t.com/FUZZ -w words.txt",
			headers: one,
			want:    "gobuster fuzz -u https://t.com/FUZZ -w words.txt -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "gobuster dns is untouched",
			cmd:     "gobuster dns -d example.com -w subs.txt",
			headers: one,
			want:    "gobuster dns -d example.com -w subs.txt",
		},
		{
			name:    "gobuster s3 is untouched",
			cmd:     "gobuster s3 -w buckets.txt",
			headers: one,
			want:    "gobuster s3 -w buckets.txt",
		},
		{
			name:    "gobuster gcs is untouched",
			cmd:     "gobuster gcs -w buckets.txt",
			headers: one,
			want:    "gobuster gcs -w buckets.txt",
		},
		{
			name:    "gobuster tftp is untouched",
			cmd:     "gobuster tftp -s 10.0.0.1 -w words.txt",
			headers: one,
			want:    "gobuster tftp -s 10.0.0.1 -w words.txt",
		},
		{
			name:    "gobuster help is untouched",
			cmd:     "gobuster --help",
			headers: one,
			want:    "gobuster --help",
		},
		{
			name:    "gobuster help dir is untouched",
			cmd:     "gobuster help dir",
			headers: one,
			want:    "gobuster help dir",
		},
		{
			name:    "gobuster bare command is untouched",
			cmd:     "gobuster",
			headers: one,
			want:    "gobuster",
		},
		{
			name:    "gobuster dir existing --headers is not duplicated",
			cmd:     `gobuster dir -u https://t.com -w words.txt --headers "X-Bug-Bounty: custom"`,
			headers: two,
			want:    `gobuster dir -u https://t.com -w words.txt --headers "X-Bug-Bounty: custom" -H 'X-Scan-ID: e-42'`,
		},
		{
			name:    "gobuster dir -a keeps custom User-Agent",
			cmd:     "gobuster dir -u https://t.com -w words.txt -a probe",
			headers: withUA,
			want:    "gobuster dir -u https://t.com -w words.txt -a probe -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "gobuster dir --useragent keeps custom User-Agent",
			cmd:     "gobuster dir -u https://t.com -w words.txt --useragent=probe",
			headers: withUA,
			want:    "gobuster dir -u https://t.com -w words.txt --useragent=probe -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "gobuster dir --random-agent suppresses default User-Agent",
			cmd:     "gobuster dir -u https://t.com -w words.txt --random-agent",
			headers: withUA,
			want:    "gobuster dir -u https://t.com -w words.txt --random-agent -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "gobuster dir --rua suppresses default User-Agent",
			cmd:     "gobuster dir -u https://t.com -w words.txt --rua",
			headers: withUA,
			want:    "gobuster dir -u https://t.com -w words.txt --rua -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "gobuster dns piped into curl only rewrites curl",
			cmd:     "gobuster dns -d example.com -w subs.txt | curl -s https://t.com",
			headers: one,
			want:    "gobuster dns -d example.com -w subs.txt | curl -s https://t.com -H 'X-Bug-Bounty: ulises2k'",
		},
		// --- katana & dalfox ---
		{
			name:    "katana gets header",
			cmd:     "katana -u https://t.com -d 2 -silent",
			headers: one,
			want:    "katana -u https://t.com -d 2 -silent -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "dalfox url gets header",
			cmd:     "dalfox url https://t.com/search?q=test --silence",
			headers: one,
			want:    "dalfox url https://t.com/search?q=test --silence -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "dalfox pipe keeps --user-agent",
			cmd:     "echo https://t.com/?q=1 | dalfox pipe --silence --user-agent probe",
			headers: withUA,
			want:    "echo https://t.com/?q=1 | dalfox pipe --silence --user-agent probe -H 'X-Bug-Bounty: ulises2k'",
		},
		// --- sqlmap ---
		{
			name:    "sqlmap gets headers",
			cmd:     "sqlmap -u 'https://t.com/?id=1' --batch",
			headers: two,
			want:    "sqlmap -u 'https://t.com/?id=1' --batch -H 'X-Bug-Bounty: ulises2k' -H 'X-Scan-ID: e-42'",
		},
		{
			name:    "sqlmap detects second header in literal backslash-n --headers",
			cmd:     `sqlmap -u 'https://t.com/?id=1' --headers="Accept-Language: fr\nX-Bug-Bounty: other"`,
			headers: two,
			want:    `sqlmap -u 'https://t.com/?id=1' --headers="Accept-Language: fr\nX-Bug-Bounty: other" -H 'X-Scan-ID: e-42'`,
		},
		{
			name:    "sqlmap detects header in CRLF --headers with colon value",
			cmd:     `sqlmap -u 'https://t.com/?id=1' --headers='Authorization: Bearer a:b:c\r\nX-Bug-Bounty: other'`,
			headers: []string{"Authorization: Bearer default", "X-Bug-Bounty: ulises2k", "X-Scan-ID: e-42"},
			want:    `sqlmap -u 'https://t.com/?id=1' --headers='Authorization: Bearer a:b:c\r\nX-Bug-Bounty: other' -H 'X-Scan-ID: e-42'`,
		},
		{
			name:    "sqlmap detects header in ANSI-C quoted --headers",
			cmd:     `sqlmap -u 'https://t.com/?id=1' --headers=$'Accept-Language: fr\nX-Bug-Bounty: other'`,
			headers: two,
			want:    `sqlmap -u 'https://t.com/?id=1' --headers=$'Accept-Language: fr\nX-Bug-Bounty: other' -H 'X-Scan-ID: e-42'`,
		},
		{
			name:    "sqlmap detects header in real multiline --headers",
			cmd:     "sqlmap -u 'https://t.com/?id=1' --headers=\"Accept-Language: fr\nX-Bug-Bounty: other\"",
			headers: two,
			want:    "sqlmap -u 'https://t.com/?id=1' --headers=\"Accept-Language: fr\nX-Bug-Bounty: other\" -H 'X-Scan-ID: e-42'",
		},
		{
			name:    "sqlmap dedicated flags suppress defaults",
			cmd:     "sqlmap -u 'https://t.com/?id=1' -A custom --referer=https://r.example --cookie='s=1' --host=override.example",
			headers: sqlmapDefaults,
			want:    "sqlmap -u 'https://t.com/?id=1' -A custom --referer=https://r.example --cookie='s=1' --host=override.example -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "sqlmap --random-agent suppresses default User-Agent",
			cmd:     "sqlmap -u 'https://t.com/?id=1' --random-agent",
			headers: withUA,
			want:    "sqlmap -u 'https://t.com/?id=1' --random-agent -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "sqlmap --mobile suppresses default User-Agent",
			cmd:     "sqlmap -u 'https://t.com/?id=1' --mobile",
			headers: withUA,
			want:    "sqlmap -u 'https://t.com/?id=1' --mobile -H 'X-Bug-Bounty: ulises2k'",
		},
		{
			name:    "sqlmap --header singular prevents duplication",
			cmd:     `sqlmap -u 'https://t.com/?id=1' --header="X-Bug-Bounty: other"`,
			headers: two,
			want:    `sqlmap -u 'https://t.com/?id=1' --header="X-Bug-Bounty: other" -H 'X-Scan-ID: e-42'`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := injectScanHeaders(tc.cmd, tc.headers)
			if got != tc.want {
				t.Fatalf("injectScanHeaders(%q) =\n  %q\nwant\n  %q", tc.cmd, got, tc.want)
			}
		})
	}
}

func TestExtractHeaderNamesAfterToolSkipsWrapperFlags(t *testing.T) {
	args := argsAfterTool("wrap -H 'X-Bug-Bounty: outer' curl -s https://t.com", "curl")
	if got := extractHeaderNamesFromArgs(args); len(got) != 0 {
		t.Fatalf("expected no headers after curl, got %#v (args=%q)", got, args)
	}
}

func TestInjectScanHeadersIdempotentTwice(t *testing.T) {
	headers := []string{"X-Bug-Bounty: dendi", "X-Scan-Token: a:b:c"}
	cmds := []string{
		"ffuf -u https://t.com/FUZZ -w words.txt",
		"gobuster dir -u https://t.com -w words.txt",
		"gobuster dns -d example.com -w subs.txt",
		"katana -u https://t.com -silent",
		"echo https://t.com/?q=1 | dalfox pipe --silence",
		`sqlmap -u 'https://t.com/?id=1' --headers="Accept-Language: fr\nX-Bug-Bounty: other"`,
		"for u in $(cat urls.txt); do curl -s \"$u\" | httpx -silent; done",
		"wget -q https://t.com",
		"nuclei -u https://t.com -silent",
	}
	for _, cmd := range cmds {
		pass1 := injectScanHeaders(cmd, headers)
		pass2 := injectScanHeaders(pass1, headers)
		if pass2 != pass1 {
			t.Fatalf("not idempotent for %q:\n  pass1: %q\n  pass2: %q", cmd, pass1, pass2)
		}
	}
}

func TestInjectScanHeadersIntoCommandForContext(t *testing.T) {
	sc := scanctx.New("ctx-bounty-headers", "")
	sc.SetTargets([]string{"https://target.example.com"})
	sc.SetScanHeaders([]string{"X-Bug-Bounty-HackerOne: dendi"})
	scanctx.Activate(sc)
	t.Cleanup(func() { scanctx.Deactivate(sc.ID) })

	got := InjectScanHeadersIntoCommandForContext(sc.ID, "curl -sk https://target.example.com/api")
	if !strings.Contains(got, "-H 'X-Bug-Bounty-HackerOne: dendi'") {
		t.Fatalf("expected per-scan header in command, got: %s", got)
	}
	if strings.Contains(strings.ToLower(got), "xalgorix") {
		t.Fatalf("unexpected xalgorix branding in command: %s", got)
	}
}

func TestInjectScanHeadersRequiresAllowedExplicitOrigin(t *testing.T) {
	sc := scanctx.New("ctx-origin-locked-headers", "")
	sc.SetTargets([]string{"https://target.example.com"})
	sc.SetScanHeaders([]string{"Authorization: Bearer scan-token"})
	scanctx.Activate(sc)
	t.Cleanup(func() { scanctx.Deactivate(sc.ID) })

	tests := []struct {
		name string
		cmd  string
		want bool
	}{
		{name: "target origin", cmd: "curl https://target.example.com/api", want: true},
		{name: "other host", cmd: "curl https://oast.example.net/callback", want: false},
		{name: "other scheme", cmd: "curl http://target.example.com/api", want: false},
		{name: "list target is unknown", cmd: "httpx -l urls.txt", want: false},
		{name: "shell target is unknown", cmd: "curl \"$TARGET_URL\"", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := InjectScanHeadersIntoCommandForContext(sc.ID, tt.cmd)
			hasAuth := strings.Contains(got, "Authorization: Bearer scan-token")
			if hasAuth != tt.want {
				t.Fatalf("command %q headerInjected=%v, want %v; got %q", tt.cmd, hasAuth, tt.want, got)
			}
		})
	}
}

func TestScanOriginsForContextNormalizesBareTarget(t *testing.T) {
	sc := scanctx.New("ctx-origin-normalize", "")
	sc.SetTargets([]string{"example.com"})
	scanctx.Activate(sc)
	t.Cleanup(func() { scanctx.Deactivate(sc.ID) })

	got := strings.Join(scanOriginsForContext(sc.ID), ",")
	if !strings.Contains(got, "http://example.com:80") || !strings.Contains(got, "https://example.com:443") {
		t.Fatalf("bare target did not map to both default HTTP origins: %q", got)
	}
}
