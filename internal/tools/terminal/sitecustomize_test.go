package terminal

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func TestSitecustomizeResolvesClientRelativeURLsAndLocksOrigin(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	if err := exec.Command(python, "-c", "import httpx, aiohttp").Run(); err != nil {
		t.Skip("httpx and aiohttp are required for this integration test")
	}

	var mu sync.Mutex
	received := make(map[string]string)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		received[r.URL.Path] = r.Header.Get("X-Xalgorix-Test")
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	allowed := httptest.NewServer(handler)
	defer allowed.Close()
	other := httptest.NewServer(handler)
	defer other.Close()

	pythonPath := t.TempDir()
	if err := writePythonRateLimiter(pythonPath); err != nil {
		t.Fatalf("writePythonRateLimiter: %v", err)
	}
	headersPath := filepath.Join(pythonPath, "headers.json")
	if err := os.WriteFile(headersPath, []byte(`{"X-Xalgorix-Test":"scan-header"}`), 0o600); err != nil {
		t.Fatalf("write headers file: %v", err)
	}
	script := fmt.Sprintf(`
import asyncio
import aiohttp
import httpx

allowed = %q
other = %q

with httpx.Client(base_url=allowed) as client:
    client.get("/httpx-relative")
    client.get(other + "/httpx-absolute")
with httpx.Client(base_url=other) as client:
    client.get("/httpx-other-base")

async def main():
    async with aiohttp.ClientSession(base_url=allowed + "/") as session:
        await session.get("/aiohttp-relative")
        await session.get(other + "/aiohttp-absolute")
    async with aiohttp.ClientSession(base_url=other + "/") as session:
        await session.get("/aiohttp-other-base")

asyncio.run(main())
`, allowed.URL, other.URL)
	cmd := exec.Command(python, "-c", script)
	cmd.Env = append(os.Environ(),
		"PYTHONPATH="+pythonPath,
		"XALGORIX_SCAN_HEADERS_FILE="+headersPath,
		"XALGORIX_SCAN_ORIGINS="+allowed.URL,
	)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Python HTTP client test failed: %v\n%s", err, output)
	}

	for path, want := range map[string]string{
		"/httpx-relative":     "scan-header",
		"/aiohttp-relative":   "scan-header",
		"/httpx-absolute":     "",
		"/aiohttp-absolute":   "",
		"/httpx-other-base":   "",
		"/aiohttp-other-base": "",
	} {
		mu.Lock()
		got, seen := received[path]
		mu.Unlock()
		if !seen {
			t.Errorf("mock server did not receive request %s", path)
			continue
		}
		if got != want {
			t.Errorf("%s header = %q, want %q", path, got, want)
		}
	}
}
