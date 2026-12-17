package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/xdendix/xalgorix/v4/internal/scanctx"
	"github.com/xdendix/xalgorix/v4/internal/scanheaders"
)

func TestScanHeadersQueueScheduleAndContextPropagation(t *testing.T) {
	s := newProfileTestServer(t)
	rawHeaders := "X-Bug-Bounty: researcher1\nX-Program-Token: abc:123"

	// 1. QueueState durability & resume restoration
	req := ScanRequest{
		InstanceID:  "inst-headers-1",
		Targets:     []string{"https://example.test"},
		Profile:     "bounty",
		ScanHeaders: rawHeaders,
		ScanMode:    "single",
	}
	if err := s.saveQueueStateDurable(0, req); err != nil {
		t.Fatalf("saveQueueStateDurable: %v", err)
	}
	entry, err := s.loadQueueStateEntry(s.queueStatePathForInstance(req.InstanceID))
	if err != nil {
		t.Fatalf("loadQueueStateEntry: %v", err)
	}
	if entry.state.ScanHeaders != rawHeaders {
		t.Fatalf("QueueState.ScanHeaders = %q, want %q", entry.state.ScanHeaders, rawHeaders)
	}
	resumed := scanRequestFromQueueState(entry.state, entry.path)
	if resumed.ScanHeaders != rawHeaders {
		t.Fatalf("scanRequestFromQueueState.ScanHeaders = %q, want %q", resumed.ScanHeaders, rawHeaders)
	}

	var emptyReq ScanRequest
	fillResumeRequestDefaults(&emptyReq, ScanRequest{ScanHeaders: rawHeaders})
	if emptyReq.ScanHeaders != rawHeaders {
		t.Fatalf("fillResumeRequestDefaults.ScanHeaders = %q, want %q", emptyReq.ScanHeaders, rawHeaders)
	}

	inst := &ScanInstance{
		ID:          "inst-paused-headers",
		scanDir:     t.TempDir(),
		Targets:     "https://example.test",
		Profile:     "bounty",
		ScanHeaders: rawHeaders,
		ScanMode:    "single",
	}
	pausedReq, ok, reason := s.scanRequestForPausedInstance(inst.ID, inst)
	if !ok {
		t.Fatalf("scanRequestForPausedInstance failed: %s", reason)
	}
	if pausedReq.ScanHeaders != rawHeaders {
		t.Fatalf("pausedReq.ScanHeaders = %q, want %q", pausedReq.ScanHeaders, rawHeaders)
	}

	// 2. Schedule CRUD persistence
	body, _ := json.Marshal(ScanSchedule{
		Name:        "Bounty With Headers",
		Interval:    "daily",
		Targets:     []string{"https://example.test"},
		ScanMode:    "single",
		Profile:     "bounty",
		ScanHeaders: rawHeaders,
	})
	rr := httptest.NewRecorder()
	s.handleSchedules(rr, httptest.NewRequest(http.MethodPost, "/api/schedules", bytes.NewReader(body)))
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/schedules = %d (%s)", rr.Code, rr.Body.String())
	}
	var created ScanSchedule
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created schedule: %v", err)
	}
	if created.ScanHeaders != rawHeaders {
		t.Fatalf("created.ScanHeaders = %q, want %q", created.ScanHeaders, rawHeaders)
	}

	// 3. ScanContext activation parses & stores normalized headers
	sctx := scanctx.New("ctx-headers-test", t.TempDir())
	sctx.SetScanHeaders(scanheaders.Parse(rawHeaders))
	want := []string{"X-Bug-Bounty: researcher1", "X-Program-Token: abc:123"}
	if got := sctx.ScanHeaders(); !reflect.DeepEqual(got, want) {
		t.Fatalf("sctx.ScanHeaders() = %#v, want %#v", got, want)
	}
}
