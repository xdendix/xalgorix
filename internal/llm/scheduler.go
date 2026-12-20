package llm

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

type llmLimits struct {
	rpm        int
	concurrent int
}

type llmScheduler struct {
	limiter *rate.Limiter
	slots   chan struct{}
}

var sharedLLMSchedulers = struct {
	sync.Mutex
	byLimit map[llmLimits]*llmScheduler
}{byLimit: make(map[llmLimits]*llmScheduler)}

func schedulerFor(rpm, concurrent int) *llmScheduler {
	if rpm <= 0 && concurrent <= 0 {
		return nil
	}
	limits := llmLimits{rpm: rpm, concurrent: concurrent}
	sharedLLMSchedulers.Lock()
	defer sharedLLMSchedulers.Unlock()
	if scheduler := sharedLLMSchedulers.byLimit[limits]; scheduler != nil {
		return scheduler
	}
	scheduler := &llmScheduler{}
	if rpm > 0 {
		scheduler.limiter = rate.NewLimiter(rate.Limit(rpm)/60, 1)
	}
	if concurrent > 0 {
		scheduler.slots = make(chan struct{}, concurrent)
	}
	sharedLLMSchedulers.byLimit[limits] = scheduler
	return scheduler
}

func acquireLLMSlot(ctx context.Context, rpm, concurrent int) (func(), error) {
	scheduler := schedulerFor(rpm, concurrent)
	if scheduler == nil {
		return func() {}, nil
	}
	if scheduler.slots != nil {
		select {
		case scheduler.slots <- struct{}{}:
		case <-ctx.Done():
			return func() {}, ctx.Err()
		}
	}
	release := func() {
		if scheduler.slots != nil {
			<-scheduler.slots
		}
	}
	if scheduler.limiter != nil {
		if err := scheduler.limiter.Wait(ctx); err != nil {
			release()
			return func() {}, err
		}
	}
	return release, nil
}

func retryAfterDuration(value string, now time.Time) time.Duration {
	if value == "" {
		return 0
	}
	if seconds, err := time.ParseDuration(value + "s"); err == nil && seconds > 0 {
		return seconds
	}
	if when, err := http.ParseTime(value); err == nil {
		if wait := when.Sub(now); wait > 0 {
			return wait
		}
	}
	return 0
}

type httpStatusError struct {
	status     int
	body       string
	retryAfter time.Duration
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("API returned %d: %s", e.status, e.body)
}

func newHTTPStatusError(status int, body, retryAfter string) error {
	if status == http.StatusTooManyRequests {
		return &httpStatusError{
			status:     status,
			body:       body,
			retryAfter: retryAfterDuration(retryAfter, time.Now()),
		}
	}
	return fmt.Errorf("API returned %d: %s", status, body)
}

func RetryAfter(err error) time.Duration {
	var statusErr *httpStatusError
	if errors.As(err, &statusErr) {
		return statusErr.retryAfter
	}
	return 0
}

func JitterRetryDelay(delay time.Duration) time.Duration {
	variation := delay / 10
	if variation <= 0 {
		return delay
	}
	return delay + time.Duration(rand.Int63n(int64(variation)+1))
}
