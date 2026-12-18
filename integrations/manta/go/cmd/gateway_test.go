package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestHealthAndAPIHealthEndpoints(t *testing.T) {
	gw := NewGateway()
	h := gw.Handler()

	for _, path := range []string{"/health", "/api/health"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned %d, expected 200", path, rec.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s returned invalid JSON: %v", path, err)
		}
		if body["status"] != "ok" {
			t.Fatalf("%s status = %v, expected ok", path, body["status"])
		}
	}
}

func TestTelemetryStatsEmptyWindowSafe(t *testing.T) {
	gw := NewGateway()
	req := httptest.NewRequest(http.MethodGet, "/telemetry/stats", nil)
	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var stats map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	entities := stats["entities"].(map[string]any)
	if entities["current"].(float64) != 0 {
		t.Fatalf("expected 0 current entities, got %v", entities["current"])
	}
}

func TestSimTelemetryAndConcurrentSimStatusRaceFree(t *testing.T) {
	gw := NewGateway()
	h := gw.Handler()

	// Start simulation
	recStart := httptest.NewRecorder()
	h.ServeHTTP(recStart, httptest.NewRequest(http.MethodPost, "/sim/start", nil))
	if recStart.Code != http.StatusOK {
		t.Fatalf("start failed: %d", recStart.Code)
	}

	// Reject GET on /sim/telemetry
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, httptest.NewRequest(http.MethodGet, "/sim/telemetry", nil))
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /sim/telemetry, got %d", recGet.Code)
	}

	// Concurrent telemetry posts + /sim/status + /api/health under -race
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload, _ := json.Marshal(map[string]any{
				"type":     "frame",
				"tick":     idx + 1,
				"frame_ms": 16.0,
				"physics":  map[string]any{"contacts": 2, "bodies": 10},
			})
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/sim/telemetry", bytes.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("POST /sim/telemetry returned %d", rec.Code)
			}

			recStatus := httptest.NewRecorder()
			h.ServeHTTP(recStatus, httptest.NewRequest(http.MethodGet, "/sim/status", nil))
			if recStatus.Code != http.StatusOK {
				t.Errorf("GET /sim/status returned %d", recStatus.Code)
			}

			recHealth := httptest.NewRecorder()
			h.ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "/api/health", nil))
			if recHealth.Code != http.StatusOK {
				t.Errorf("GET /api/health returned %d", recHealth.Code)
			}
		}(i)
	}
	wg.Wait()

	recStats := httptest.NewRecorder()
	h.ServeHTTP(recStats, httptest.NewRequest(http.MethodGet, "/telemetry/stats", nil))
	if recStats.Code != http.StatusOK {
		t.Fatalf("GET /telemetry/stats returned %d", recStats.Code)
	}
	var stats map[string]any
	if err := json.Unmarshal(recStats.Body.Bytes(), &stats); err != nil {
		t.Fatalf("invalid stats JSON: %v", err)
	}
	if int(stats["tick"].(float64)) != 16 {
		t.Fatalf("expected aggregator tick 16, got %v", stats["tick"])
	}
}
