package terminal

import (
	"strings"
	"testing"

	"github.com/xdendix/xalgorix/v4/internal/scanctx"
)

func TestRequestRatePolicy_BountyProfileDefaultFallback(t *testing.T) {
	sc := scanctx.New("term-bounty-default", t.TempDir())
	sc.SetProfile("bounty")
	scanctx.Activate(sc)
	t.Cleanup(func() {
		CleanupContext(sc.ID)
		scanctx.Deactivate(sc.ID)
	})

	gotFFUF, _ := NormalizeCommandForRequestRatePolicy(sc.ID, "ffuf -u https://example.test/FUZZ -w w.txt -t 40 -rate 0")
	for _, want := range []string{"-rate 3", "-t 3"} {
		if !strings.Contains(gotFFUF, want) {
			t.Fatalf("ffuf got %q, missing %q", gotFFUF, want)
		}
	}

	gotSQL, _ := NormalizeCommandForRequestRatePolicy(sc.ID, "sqlmap -u 'https://example.test/?id=1' --batch")
	for _, want := range []string{"--delay 0.334", "--threads 1"} {
		if !strings.Contains(gotSQL, want) {
			t.Fatalf("sqlmap got %q, missing %q", gotSQL, want)
		}
	}
}

func TestNormalizeCommandForRequestRatePolicy_SqlmapAndGobusterEdgeCases(t *testing.T) {
	id := withRatePolicy(t, 3)
	cases := []struct {
		name string
		cmd  string
		want []string
		bad  []string
	}{
		{
			name: "sqlmap gets default delay and single thread",
			cmd:  "sqlmap -u 'https://t.test/?id=1' --batch",
			want: []string{"--delay 0.334", "--threads 1"},
		},
		{
			name: "sqlmap raises too-fast delay and caps threads",
			cmd:  "sqlmap -u 'https://t.test/?id=1' --batch --delay=0.1 --threads=10",
			want: []string{"--delay 0.334", "--threads 1"},
			bad:  []string{"--delay=0.1", "--threads=10"},
		},
		{
			name: "sqlmap preserves slower delay and caps bang threads",
			cmd:  "sqlmap -u 'https://t.test/?id=1' --batch --delay=2 --threads=10!",
			want: []string{"--delay=2", "--threads 1"},
			bad:  []string{"--delay 0.334", "10!"},
		},
		{
			name: "sqlmap info commands untouched",
			cmd:  "sqlmap --version",
			want: []string{"sqlmap --version"},
			bad:  []string{"--delay", "--threads"},
		},
		{
			name: "sqlmap -hh untouched",
			cmd:  "sqlmap -hh",
			want: []string{"sqlmap -hh"},
			bad:  []string{"--delay", "--threads"},
		},
		{
			name: "gobuster dir rewrites --threads without duplicate -t",
			cmd:  "gobuster dir -u https://t.test -w w.txt --threads 50",
			want: []string{"--delay 334ms", "--threads 1"},
			bad:  []string{"--threads 50", " -t 1"},
		},
		{
			name: "gobuster dir rewrites -d and -t",
			cmd:  "gobuster dir -u https://t.test -w w.txt -d 50ms -t 20",
			want: []string{"-d 334ms", "-t 1"},
			bad:  []string{"-d 50ms", "--delay", "-t 20"},
		},
		{
			name: "gobuster dns keeps -d domain intact",
			cmd:  "gobuster dns -d example.com -w subs.txt",
			want: []string{"-d example.com", "--delay 334ms", "-t 1"},
			bad:  []string{"-d 334ms"},
		},
		{
			name: "gobuster help untouched",
			cmd:  "gobuster help dir",
			want: []string{"gobuster help dir"},
			bad:  []string{"--delay", "-t 1"},
		},
		{
			name: "gobuster bare untouched",
			cmd:  "gobuster",
			want: []string{"gobuster"},
			bad:  []string{"--delay", "-t 1"},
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
