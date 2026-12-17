package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/xdendix/xalgorix/v4/internal/config"
)

func newProfileTestServer(t *testing.T) *Server {
	t.Helper()
	return &Server{
		dataDir:   t.TempDir(),
		cfg:       &config.Config{},
		schedules: make(map[string]*ScanSchedule),
		instances: make(map[string]*ScanInstance),
	}
}

func TestScheduleProfileCRUDAndDiskNormalization(t *testing.T) {
	s := newProfileTestServer(t)

	// 1. POST /api/schedules dengan "BOUNTY" harus ternormalisasi menjadi "bounty"
	createBody := `{"name":"Bounty Daily","interval":"daily","targets":["https://example.test"],"scan_mode":"single","profile":"BOUNTY"}`
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/schedules", bytes.NewBufferString(createBody))
	s.handleSchedules(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/schedules status = %d, want 200: %s", rr.Code, rr.Body.String())
	}

	var created ScanSchedule
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created schedule: %v", err)
	}
	if created.Profile != "bounty" {
		t.Fatalf("created.Profile = %q, want %q", created.Profile, "bounty")
	}

	// 2. PUT /api/schedules/{id} mengubah "bounty" -> "pentest" dan tersimpan ke disk
	updateBody := `{"name":"Pentest Daily","interval":"daily","enabled":true,"targets":["https://example.test"],"scan_mode":"single","profile":"PENTEST"}`
	rrPut := httptest.NewRecorder()
	reqPut := httptest.NewRequest(http.MethodPut, "/api/schedules/"+created.ID, bytes.NewBufferString(updateBody))
	s.handleScheduleDetail(rrPut, reqPut)
	if rrPut.Code != http.StatusOK {
		t.Fatalf("PUT /api/schedules/%s status = %d, want 200: %s", created.ID, rrPut.Code, rrPut.Body.String())
	}

	var updated ScanSchedule
	if err := json.Unmarshal(rrPut.Body.Bytes(), &updated); err != nil {
		t.Fatalf("unmarshal updated schedule: %v", err)
	}
	if updated.Profile != "pentest" {
		t.Fatalf("updated.Profile = %q, want %q", updated.Profile, "pentest")
	}

	// 3. Input kosong / invalid pada POST /api/schedules jatuh ke default "pentest"
	invalidBody := `{"name":"Default Profile","interval":"daily","targets":["https://example.test"],"scan_mode":"single","profile":"invalid-mode"}`
	rrDef := httptest.NewRecorder()
	reqDef := httptest.NewRequest(http.MethodPost, "/api/schedules", bytes.NewBufferString(invalidBody))
	s.handleSchedules(rrDef, reqDef)
	if rrDef.Code != http.StatusOK {
		t.Fatalf("POST invalid profile status = %d, want 200: %s", rrDef.Code, rrDef.Body.String())
	}
	var defaulted ScanSchedule
	if err := json.Unmarshal(rrDef.Body.Bytes(), &defaulted); err != nil {
		t.Fatalf("unmarshal defaulted schedule: %v", err)
	}
	if defaulted.Profile != "pentest" {
		t.Fatalf("defaulted.Profile = %q, want %q", defaulted.Profile, "pentest")
	}

	// 4. Reload dari disk mempertahankan profil yang sudah dinormalisasi
	sReloaded := &Server{
		dataDir:   s.dataDir,
		cfg:       &config.Config{},
		schedules: make(map[string]*ScanSchedule),
		instances: make(map[string]*ScanInstance),
	}
	sReloaded.loadSchedulesFromDisk()
	if got := sReloaded.schedules[created.ID]; got == nil || got.Profile != "pentest" {
		t.Fatalf("reloaded schedule %s profile = %v, want %q", created.ID, got, "pentest")
	}
}

func TestQueueAndResumeProfilePropagation(t *testing.T) {
	s := newProfileTestServer(t)

	// 1. saveQueueStateDurable -> loadQueueStateEntry -> scanRequestFromQueueState mempertahankan "bounty"
	const instID = "inst-bounty-queue"
	origReq := ScanRequest{
		InstanceID: instID,
		Targets:    []string{"https://example.test"},
		Profile:    "BOUNTY",
		ScanMode:   "single",
	}
	if err := s.saveQueueStateDurable(0, origReq); err != nil {
		t.Fatalf("saveQueueStateDurable: %v", err)
	}

	entry, err := s.loadQueueStateEntry(s.queueStatePathForInstance(instID))
	if err != nil {
		t.Fatalf("loadQueueStateEntry: %v", err)
	}
	if entry.state.Profile != "bounty" {
		t.Fatalf("persisted QueueState.Profile = %q, want %q", entry.state.Profile, "bounty")
	}

	resumedFromQueue := scanRequestFromQueueState(entry.state, entry.path)
	if resumedFromQueue.Profile != "bounty" {
		t.Fatalf("scanRequestFromQueueState.Profile = %q, want %q", resumedFromQueue.Profile, "bounty")
	}

	// 2. scanRequestForPausedInstance dengan queue state aktif mempertahankan "bounty"
	instWithQueue := &ScanInstance{
		Targets:  "https://example.test",
		Profile:  "bounty",
		ScanMode: "single",
	}
	pausedReq, ok, reason := s.scanRequestForPausedInstance(instID, instWithQueue)
	if !ok {
		t.Fatalf("scanRequestForPausedInstance failed: %s", reason)
	}
	if pausedReq.Profile != "bounty" {
		t.Fatalf("pausedReq.Profile = %q, want %q", pausedReq.Profile, "bounty")
	}

	// 3. scanRequestForPausedInstance fallback tanpa queue state mewarisi inst.Profile
	scanDir := filepath.Join(s.dataDir, "example.test", "2026-12-15", "scan-001")
	if err := os.MkdirAll(scanDir, 0o700); err != nil {
		t.Fatalf("mkdir scanDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(scanDir, "scan.json"), []byte(`{"id":"scan-001","target":"https://example.test","profile":"bounty","status":"paused"}`), 0o600); err != nil {
		t.Fatalf("write scan.json: %v", err)
	}
	instFallback := &ScanInstance{
		Targets:  "https://example.test",
		Profile:  "bounty",
		ScanMode: "single",
		scanDir:  scanDir,
	}
	fallbackReq, ok, reason := s.scanRequestForPausedInstance("inst-no-queue", instFallback)
	if !ok {
		t.Fatalf("scanRequestForPausedInstance fallback failed: %s", reason)
	}
	if fallbackReq.Profile != "bounty" {
		t.Fatalf("fallbackReq.Profile = %q, want %q", fallbackReq.Profile, "bounty")
	}

	// 4. fillResumeRequestDefaults mengisi Profile kosong dari defaults tanpa menimpa yang sudah ada
	emptyReq := ScanRequest{}
	fillResumeRequestDefaults(&emptyReq, ScanRequest{Profile: "bounty"})
	if emptyReq.Profile != "bounty" {
		t.Fatalf("fillResumeRequestDefaults emptyReq.Profile = %q, want %q", emptyReq.Profile, "bounty")
	}
	explicitReq := ScanRequest{Profile: "pentest"}
	fillResumeRequestDefaults(&explicitReq, ScanRequest{Profile: "bounty"})
	if explicitReq.Profile != "pentest" {
		t.Fatalf("fillResumeRequestDefaults explicitReq.Profile = %q, want %q", explicitReq.Profile, "pentest")
	}

	// 5. rerunRequestFromInstance menyalin Profile dari instance
	rerunReq := rerunRequestFromInstance(instFallback, false)
	if rerunReq.Profile != "bounty" {
		t.Fatalf("rerunRequestFromInstance.Profile = %q, want %q", rerunReq.Profile, "bounty")
	}
}
