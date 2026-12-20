package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xdendix/xalgorix/v4/internal/config"
)

func TestSharedLLMSchedulerLimitsConcurrencyAcrossGoroutines(t *testing.T) {
	const workers = 8
	var active, peak atomic.Int32
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := acquireLLMSlot(context.Background(), 0, 1)
			if err != nil {
				t.Errorf("acquireLLMSlot: %v", err)
				return
			}
			current := active.Add(1)
			for previous := peak.Load(); current > previous && !peak.CompareAndSwap(previous, current); previous = peak.Load() {
			}
			time.Sleep(20 * time.Millisecond)
			active.Add(-1)
			release()
		}()
	}
	wg.Wait()
	if got := peak.Load(); got != 1 {
		t.Fatalf("peak concurrent requests = %d, want 1", got)
	}
}

func TestSharedLLMSchedulerPacesRequestsAcrossGoroutines(t *testing.T) {
	started := make(chan time.Time, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := acquireLLMSlot(context.Background(), 60, 2)
			if err != nil {
				t.Errorf("acquireLLMSlot: %v", err)
				return
			}
			started <- time.Now()
			release()
		}()
	}
	first, second := <-started, <-started
	wg.Wait()
	if gap := second.Sub(first); gap < 900*time.Millisecond {
		t.Fatalf("request start gap = %s, want at least 900ms for 60 RPM", gap)
	}
}

func TestLLMSchedulerLimitsMockServerAcrossClients(t *testing.T) {
	var active, peak atomic.Int32
	started := make(chan time.Time, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		current := active.Add(1)
		for previous := peak.Load(); current > previous && !peak.CompareAndSwap(previous, current); previous = peak.Load() {
		}
		started <- time.Now()
		time.Sleep(25 * time.Millisecond)
		active.Add(-1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": "ok"}}}})
	}))
	defer server.Close()

	cfg := &config.Config{
		LLMProvider:      "custom",
		LLM:              "vendor/model",
		APIBase:          server.URL,
		APIKey:           "local-test-key",
		LLMMaxRPM:        60,
		LLMMaxConcurrent: 1,
	}
	clients := []*Client{NewClient(cfg), NewClient(cfg)}
	errs := make(chan error, len(clients))
	var wg sync.WaitGroup
	for _, client := range clients {
		wg.Add(1)
		go func(client *Client) {
			defer wg.Done()
			_, err := client.doChat([]Message{{Role: "user", Content: "test"}})
			errs <- err
		}(client)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("mock LLM call: %v", err)
		}
	}
	first, second := <-started, <-started
	if gap := second.Sub(first); gap < 900*time.Millisecond {
		t.Fatalf("mock request spacing = %s, want at least 900ms for 60 RPM", gap)
	}
	if got := peak.Load(); got != 1 {
		t.Fatalf("mock server peak concurrency = %d, want 1", got)
	}
}

func TestRetryAfterIsPreservedThroughWrappedHTTP429(t *testing.T) {
	err := fmt.Errorf("rate limited: %w", newHTTPStatusError(http.StatusTooManyRequests, "slow down", "7"))
	if got := RetryAfter(err); got != 7*time.Second {
		t.Fatalf("RetryAfter = %s, want 7s", got)
	}
	if RetryAfter(errors.New("unrelated")) != 0 {
		t.Fatal("RetryAfter for a non-HTTP error should be zero")
	}
}
