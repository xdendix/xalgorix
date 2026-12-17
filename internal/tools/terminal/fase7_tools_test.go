package terminal

import (
	"strings"
	"testing"
)

func TestFase7_ScanHeadersX8Variadic(t *testing.T) {
	two := []string{"X-Bug-Bounty: xdendix", "X-Scan-ID: e-42"}
	tests := []struct {
		name string
		cmd  string
		want string
	}{
		{
			name: "x8 without -H appends single variadic -H",
			cmd:  "x8 -u https://t.test/search -w words.txt",
			want: "x8 -u https://t.test/search -w words.txt -H 'X-Bug-Bounty: xdendix' 'X-Scan-ID: e-42'",
		},
		{
			name: "x8 splices into existing -H without repeating flag",
			cmd:  "x8 -u https://t.test/search -H 'X-First: one' -w words.txt",
			want: "x8 -u https://t.test/search -H 'X-First: one' 'X-Bug-Bounty: xdendix' 'X-Scan-ID: e-42' -w words.txt",
		},
		{
			name: "x8 preserves existing header name and skips duplicate",
			cmd:  "x8 -u https://t.test/search -H 'X-Bug-Bounty: other' -w words.txt",
			want: "x8 -u https://t.test/search -H 'X-Bug-Bounty: other' 'X-Scan-ID: e-42' -w words.txt",
		},
		{
			name: "x8 converts -H= to single variadic -H",
			cmd:  "x8 -u https://t.test/search -H='X-First: one' -w words.txt",
			want: "x8 -u https://t.test/search -H 'X-First: one' 'X-Bug-Bounty: xdendix' 'X-Scan-ID: e-42' -w words.txt",
		},
		{
			name: "x8 splices before trailing comment",
			cmd:  "x8 -u https://t.test/search -H 'X-First: one' # comment",
			want: "x8 -u https://t.test/search -H 'X-First: one' 'X-Bug-Bounty: xdendix' 'X-Scan-ID: e-42' # comment",
		},
		{
			name: "x8 boolean --headers mode still gets single -H",
			cmd:  "x8 -u https://t.test/search --headers -w words.txt",
			want: "x8 -u https://t.test/search --headers -w words.txt -H 'X-Bug-Bounty: xdendix' 'X-Scan-ID: e-42'",
		},
		{
			name: "x8 info invocations untouched",
			cmd:  "x8 -V",
			want: "x8 -V",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := injectScanHeaders(tc.cmd, two)
			if got != tc.want {
				t.Fatalf("got:\n  %q\nwant:\n  %q", got, tc.want)
			}
			if strings.Count(got, " -H ") > 1 {
				t.Fatalf("x8 must never receive repeated -H: %q", got)
			}
			if pass2 := injectScanHeaders(got, two); pass2 != got {
				t.Fatalf("not idempotent:\n  pass1: %q\n  pass2: %q", got, pass2)
			}
		})
	}
}

func TestFase7_ScanHeadersDalfox(t *testing.T) {
	headers := []string{"X-Bug-Bounty: xdendix", "Cookie: sid=default"}
	tests := []struct {
		name string
		cmd  string
		want string
	}{
		{
			name: "dalfox pipe gets headers",
			cmd:  "echo https://t.test/?q=1 | dalfox pipe -S",
			want: "echo https://t.test/?q=1 | dalfox pipe -S -H 'X-Bug-Bounty: xdendix' -H 'Cookie: sid=default'",
		},
		{
			name: "dalfox --cookies skips duplicate Cookie header",
			cmd:  "dalfox pipe -S --cookies 'sid=custom'",
			want: "dalfox pipe -S --cookies 'sid=custom' -H 'X-Bug-Bounty: xdendix'",
		},
		{
			name: "dalfox --cookie-from-raw skips duplicate Cookie header",
			cmd:  "dalfox scan https://t.test/?q=1 --cookie-from-raw req.txt",
			want: "dalfox scan https://t.test/?q=1 --cookie-from-raw req.txt -H 'X-Bug-Bounty: xdendix'",
		},
		{
			name: "dalfox version untouched",
			cmd:  "dalfox version",
			want: "dalfox version",
		},
		{
			name: "dalfox payload subcommand untouched",
			cmd:  "dalfox payload list",
			want: "dalfox payload list",
		},
		{
			name: "dalfox mcp untouched",
			cmd:  "dalfox mcp",
			want: "dalfox mcp",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := injectScanHeaders(tc.cmd, headers)
			if got != tc.want {
				t.Fatalf("got:\n  %q\nwant:\n  %q", got, tc.want)
			}
			if pass2 := injectScanHeaders(got, headers); pass2 != got {
				t.Fatalf("not idempotent:\n  pass1: %q\n  pass2: %q", got, pass2)
			}
		})
	}
}

func TestFase7_RatePolicyDalfoxX8Urlfinder(t *testing.T) {
	id := withRatePolicy(t, 3)
	cases := []struct {
		name string
		cmd  string
		want []string
		bad  []string
	}{
		{
			name: "dalfox pipe gets global rate-limit and capped workers",
			cmd:  "echo https://t.test/?q=1 | dalfox pipe -S",
			want: []string{"--rate-limit 3", "--workers 3"},
		},
		{
			name: "dalfox unlimited rate-limit 0 and high workers capped",
			cmd:  "dalfox pipe -S --rate-limit 0 --workers 10",
			want: []string{"--rate-limit 3", "--workers 3"},
			bad:  []string{"--rate-limit 0", "--workers 10"},
		},
		{
			name: "dalfox scan caps short -r and preserves worker 1",
			cmd:  "dalfox scan https://t.test/?q=1 -r 20 --workers 1",
			want: []string{"-r 3", "--workers 1"},
			bad:  []string{"-r 20", "--rate-limit"},
		},
		{
			name: "dalfox preserves slower rate-limit",
			cmd:  "dalfox scan https://t.test/?q=1 --rate-limit 1 --workers 2",
			want: []string{"--rate-limit 1", "--workers 2"},
			bad:  []string{"--rate-limit 3", "--workers 3"},
		},
		{
			name: "dalfox non-http subcommands untouched",
			cmd:  "dalfox version",
			want: []string{"dalfox version"},
			bad:  []string{"--rate-limit", "--workers"},
		},
		{
			name: "dalfox payload untouched",
			cmd:  "dalfox payload list",
			want: []string{"dalfox payload list"},
			bad:  []string{"--rate-limit", "--workers"},
		},
		{
			name: "x8 gets default ms delay and single concurrency/worker",
			cmd:  "x8 -u https://t.test/search -w words.txt",
			want: []string{"-d 334", "-c 1", "-W 1"},
		},
		{
			name: "x8 raises too-fast delay, caps -c/-W, strips --one-worker-per-host",
			cmd:  "x8 -u https://t.test/search -w words.txt -d 50 -c 5 -W 4 --one-worker-per-host",
			want: []string{"-d 334", "-c 1", "-W 1"},
			bad:  []string{"-d 50", "-c 5", "-W 4", "--one-worker-per-host"},
		},
		{
			name: "x8 preserves slower --delay and keeps --one-worker-per-host with --force",
			cmd:  "x8 -u https://t.test/search -w words.txt --delay=1000 --workers=4 --one-worker-per-host --force",
			want: []string{"--delay=1000", "--workers 1", "--one-worker-per-host", "--force"},
			bad:  []string{"-d 334", "--workers=4", "-W 1"},
		},
		{
			name: "x8 -V untouched",
			cmd:  "x8 -V",
			want: []string{"x8 -V"},
			bad:  []string{"-d ", "-c ", "-W "},
		},
		{
			name: "urlfinder exempt from per-target throttle",
			cmd:  "urlfinder -d example.com -silent",
			want: []string{"urlfinder -d example.com -silent"},
			bad:  []string{"-rl ", "--rate-limit"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := NormalizeCommandForRequestRatePolicy(id, tc.cmd)
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Fatalf("got %q, missing %q", got, w)
				}
			}
			for _, b := range tc.bad {
				if strings.Contains(got, b) {
					t.Fatalf("got %q, must not contain %q", got, b)
				}
			}
			pass2, _ := NormalizeCommandForRequestRatePolicy(id, got)
			if pass2 != got {
				t.Fatalf("not idempotent:\n  pass1: %q\n  pass2: %q", got, pass2)
			}
		})
	}
}
