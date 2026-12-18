/*
MANTA Go API Gateway

HTTP/REST + SSE telemetry endpoint.
Provides:
- Health checks
- Simulation control (start/stop/pause/step)
- World state queries
- SSE telemetry streaming (lightweight WebSocket)
- Telemetry aggregation (windowed stats)
*/

package main

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"sync"
	"time"
)

// ──────────────────────────────────────────────────────────────
// Types
// ──────────────────────────────────────────────────────────────

type SimulationState struct {
	Running  bool    `json:"running"`
	Paused   bool    `json:"paused"`
	Ticks    int64   `json:"ticks"`
	Elapsed  float64 `json:"elapsed"`
	Entities int     `json:"entities"`
	FPS      float64 `json:"fps"`
	Cycles   int64   `json:"cognitive_cycles"`
}

type WorldState struct {
	EntityCount int     `json:"entity_count"`
	Agents      int     `json:"agents"`
	NPCs        int     `json:"npcs"`
	Walls       int     `json:"walls"`
	Items       int     `json:"items"`
	Tick        int64   `json:"tick"`
}

type TelemetryEvent struct {
	Type      string  `json:"type"`
	Timestamp float64 `json:"timestamp"`
	Data      any     `json:"data"`
}

// Windowed telemetry aggregator
type TelemetryWindow struct {
	Data     []float64
	MaxSize  int
}

func (tw *TelemetryWindow) Push(val float64) {
	tw.Data = append(tw.Data, val)
	if len(tw.Data) > tw.MaxSize {
		tw.Data = tw.Data[1:]
	}
}

func (tw *TelemetryWindow) Mean() float64 {
	if len(tw.Data) == 0 { return 0 }
	sum := 0.0
	for _, v := range tw.Data { sum += v }
	return sum / float64(len(tw.Data))
}

func (tw *TelemetryWindow) Min() float64 {
	if len(tw.Data) == 0 { return 0 }
	m := tw.Data[0]
	for _, v := range tw.Data[1:] { if v < m { m = v } }
	return m
}

func (tw *TelemetryWindow) Max() float64 {
	if len(tw.Data) == 0 { return 0 }
	m := tw.Data[0]
	for _, v := range tw.Data[1:] { if v > m { m = v } }
	return m
}

func (tw *TelemetryWindow) StdDev() float64 {
	n := len(tw.Data)
	if n < 2 { return 0 }
	mean := tw.Mean()
	sum := 0.0
	for _, v := range tw.Data { sum += (v - mean) * (v - mean) }
	return math.Sqrt(sum / float64(n-1))
}

func (tw *TelemetryWindow) P99() float64 {
	if len(tw.Data) == 0 { return 0 }
	sorted := make([]float64, len(tw.Data))
	copy(sorted, tw.Data)
	// Simple sort (small window)
	for i := 0; i < len(sorted); i++ {
		for j := i + 1; j < len(sorted); j++ {
			if sorted[j] < sorted[i] {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}
	idx := int(math.Ceil(0.99 * float64(len(sorted)))) - 1
	if idx < 0 { idx = 0 }
	if idx >= len(sorted) { idx = len(sorted) - 1 }
	return sorted[idx]
}

type TelemetryAggregator struct {
	mu            sync.RWMutex
	frameTimes    TelemetryWindow
	physicsTimes  TelemetryWindow
	renderTimes   TelemetryWindow
	contactCounts TelemetryWindow
	entityCounts  TelemetryWindow
	tick          int64
}

func NewAggregator(windowSize int) *TelemetryAggregator {
	return &TelemetryAggregator{
		frameTimes:    TelemetryWindow{MaxSize: windowSize},
		physicsTimes:  TelemetryWindow{MaxSize: windowSize},
		renderTimes:   TelemetryWindow{MaxSize: windowSize},
		contactCounts: TelemetryWindow{MaxSize: windowSize},
		entityCounts:  TelemetryWindow{MaxSize: windowSize},
	}
}

func (ta *TelemetryAggregator) RecordFrame(dt float64, physicsMs, renderMs float64, contacts, entities int) {
	ta.mu.Lock()
	defer ta.mu.Unlock()
	ta.tick++
	ta.frameTimes.Push(dt)
	ta.physicsTimes.Push(physicsMs)
	ta.renderTimes.Push(renderMs)
	ta.contactCounts.Push(float64(contacts))
	ta.entityCounts.Push(float64(entities))
}

func (ta *TelemetryAggregator) Tick() int64 {
	ta.mu.RLock()
	defer ta.mu.RUnlock()
	return ta.tick
}

func (ta *TelemetryAggregator) MeanFrameTime() float64 {
	ta.mu.RLock()
	defer ta.mu.RUnlock()
	return ta.frameTimes.Mean()
}

func (ta *TelemetryAggregator) Stats() map[string]any {
	ta.mu.RLock()
	defer ta.mu.RUnlock()

	currentEntities := 0.0
	if n := len(ta.entityCounts.Data); n > 0 {
		currentEntities = ta.entityCounts.Data[n-1]
	}

	return map[string]any{
		"tick": ta.tick,
		"frame_time": map[string]float64{
			"mean": ta.frameTimes.Mean(),
			"min":  ta.frameTimes.Min(),
			"max":  ta.frameTimes.Max(),
			"p99":  ta.frameTimes.P99(),
			"std":  ta.frameTimes.StdDev(),
		},
		"physics_ms": map[string]float64{
			"mean": ta.physicsTimes.Mean(),
			"min":  ta.physicsTimes.Min(),
			"max":  ta.physicsTimes.Max(),
			"p99":  ta.physicsTimes.P99(),
		},
		"render_ms": map[string]float64{
			"mean": ta.renderTimes.Mean(),
			"min":  ta.renderTimes.Min(),
			"max":  ta.renderTimes.Max(),
		},
		"contacts": map[string]float64{
			"mean": ta.contactCounts.Mean(),
			"max":  ta.contactCounts.Max(),
		},
		"entities": map[string]float64{
			"mean":    ta.entityCounts.Mean(),
			"current": currentEntities,
		},
	}
}

// ──────────────────────────────────────────────────────────────
// Gateway
// ──────────────────────────────────────────────────────────────

type Gateway struct {
	mu          sync.RWMutex
	simState    SimulationState
	subscribers []chan TelemetryEvent
	startTime   time.Time
	aggregator  *TelemetryAggregator
}

func NewGateway() *Gateway {
	return &Gateway{
		subscribers: make([]chan TelemetryEvent, 0),
		startTime:   time.Now(),
		aggregator:  NewAggregator(120), // 2s window at 60Hz
	}
}

func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", g.handleHealth)
	mux.HandleFunc("/api/health", g.handleHealth)
	mux.HandleFunc("/sim/status", g.handleSimStatus)
	mux.HandleFunc("/sim/start", g.handleSimStart)
	mux.HandleFunc("/sim/stop", g.handleSimStop)
	mux.HandleFunc("/sim/pause", g.handleSimPause)
	mux.HandleFunc("/sim/step", g.handleSimStep)
	mux.HandleFunc("/sim/telemetry", g.handleSimTelemetry)
	mux.HandleFunc("/world/state", g.handleWorldState)
	mux.HandleFunc("/telemetry", g.handleTelemetrySSE)
	mux.HandleFunc("/telemetry/stats", g.handleTelemetryStats)
	mux.HandleFunc("/ws", g.handleWebSocket)
	return mux
}

func (g *Gateway) Start(addr string) error {
	g.mu.Lock()
	g.startTime = time.Now()
	g.mu.Unlock()

	log.Printf("MANTA Gateway starting on %s", addr)
	return http.ListenAndServe(addr, g.Handler())
}

// ──────────────────────────────────────────────────────────────
// Handlers
// ──────────────────────────────────────────────────────────────

func (g *Gateway) handleHealth(w http.ResponseWriter, r *http.Request) {
	g.mu.RLock()
	uptime := time.Since(g.startTime).Seconds()
	g.mu.RUnlock()

	status := map[string]any{
		"status":  "ok",
		"service": "manta-gateway",
		"version": "0.1.0",
		"uptime":  uptime,
		"tick":    g.aggregator.Tick(),
	}
	writeJSON(w, status)
}

func (g *Gateway) handleSimStatus(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.simState.Elapsed = time.Since(g.startTime).Seconds()
	g.simState.FPS = 0
	if g.simState.Running && !g.simState.Paused {
		ft := g.aggregator.MeanFrameTime()
		if ft > 0 {
			g.simState.FPS = 1.0 / ft
		}
	}
	writeJSON(w, g.simState)
}

func (g *Gateway) handleSimStart(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	g.simState.Running = true
	g.simState.Paused = false
	g.mu.Unlock()

	g.broadcast(TelemetryEvent{Type: "sim_started", Timestamp: float64(time.Now().UnixNano()) / 1e9})
	writeJSON(w, map[string]string{"status": "simulation started"})
}

func (g *Gateway) handleSimStop(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	g.simState.Running = false
	g.mu.Unlock()

	g.broadcast(TelemetryEvent{Type: "sim_stopped", Timestamp: float64(time.Now().UnixNano()) / 1e9})
	writeJSON(w, map[string]string{"status": "simulation stopped"})
}

func (g *Gateway) handleSimPause(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	g.simState.Paused = !g.simState.Paused
	paused := g.simState.Paused
	g.mu.Unlock()

	msg := "simulation resumed"
	if paused { msg = "simulation paused" }
	writeJSON(w, map[string]string{"status": msg})
}

func (g *Gateway) handleSimStep(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	g.simState.Ticks++
	ticks := g.simState.Ticks
	g.mu.Unlock()

	writeJSON(w, map[string]any{"status": "stepped", "tick": ticks})
}

func (g *Gateway) handleSimTelemetry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var payload map[string]any
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "invalid json payload", http.StatusBadRequest)
		return
	}

	dt := extractFloat(payload, "dt", 0)
	frameMs := extractFloat(payload, "frame_ms", 0)
	if dt <= 0 && frameMs > 0 {
		dt = frameMs / 1000.0
	}
	physicsMs := extractFloat(payload, "physics_ms", 0)
	renderMs := extractFloat(payload, "render_ms", 0)
	contacts := int(extractFloat(payload, "contacts", 0))
	entities := int(extractFloat(payload, "entities", 0))

	if phys, ok := payload["physics"].(map[string]any); ok {
		if contacts == 0 {
			contacts = int(extractFloat(phys, "contacts", 0))
		}
		if entities == 0 {
			entities = int(extractFloat(phys, "bodies", 0))
		}
	}

	g.aggregator.RecordFrame(dt, physicsMs, renderMs, contacts, entities)

	g.mu.Lock()
	if tickVal, ok := payload["tick"]; ok {
		if tf, ok := toFloat64(tickVal); ok && int64(tf) > g.simState.Ticks {
			g.simState.Ticks = int64(tf)
		}
	} else {
		g.simState.Ticks++
	}
	if entities > 0 {
		g.simState.Entities = entities
	}
	currentTick := g.simState.Ticks
	g.mu.Unlock()

	g.broadcast(TelemetryEvent{
		Type:      "telemetry",
		Timestamp: float64(time.Now().UnixNano()) / 1e9,
		Data:      payload,
	})

	writeJSON(w, map[string]any{
		"status": "accepted",
		"tick":   currentTick,
	})
}

func toFloat64(v any) (float64, bool) {
	switch val := v.(type) {
	case float64:
		return val, true
	case int:
		return float64(val), true
	case int64:
		return float64(val), true
	default:
		return 0, false
	}
}

func extractFloat(m map[string]any, key string, fallback float64) float64 {
	if m == nil {
		return fallback
	}
	if v, ok := m[key]; ok {
		if f, ok := toFloat64(v); ok && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f
		}
	}
	return fallback
}

func (g *Gateway) handleWorldState(w http.ResponseWriter, r *http.Request) {
	g.mu.RLock()
	defer g.mu.RUnlock()

	state := WorldState{
		EntityCount: 0, Agents: 0, NPCs: 0, Walls: 0, Items: 0,
		Tick: g.simState.Ticks,
	}
	writeJSON(w, state)
}

// SSE telemetry stream
func (g *Gateway) handleTelemetrySSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	ch := make(chan TelemetryEvent, 64)
	g.mu.Lock()
	g.subscribers = append(g.subscribers, ch)
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		for i, sub := range g.subscribers {
			if sub == ch {
				g.subscribers = append(g.subscribers[:i], g.subscribers[i+1:]...)
				break
			}
		}
		g.mu.Unlock()
	}()

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			g.mu.RLock()
			data := map[string]any{
				"type":  "heartbeat",
				"tick":  g.simState.Ticks,
				"stats": g.aggregator.Stats(),
			}
			g.mu.RUnlock()
			fmt.Fprintf(w, "data: %s\n\n", mustMarshal(data))
			flusher.Flush()
		case event := <-ch:
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event.Type, mustMarshal(event))
			flusher.Flush()
		}
	}
}

// Telemetry stats endpoint
func (g *Gateway) handleTelemetryStats(w http.ResponseWriter, r *http.Request) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	writeJSON(w, g.aggregator.Stats())
}

// WebSocket observer (upgrade to SSE for simplicity)
func (g *Gateway) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/telemetry", http.StatusSeeOther)
}

// ──────────────────────────────────────────────────────────────
// Internal
// ──────────────────────────────────────────────────────────────

func (g *Gateway) broadcast(event TelemetryEvent) {
	g.mu.RLock()
	for _, ch := range g.subscribers {
		select {
		case ch <- event:
		default:
		}
	}
	g.mu.RUnlock()
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func mustMarshal(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func main() {
	// Dedicated loopback port: 8090 is held by an unrelated uvicorn app,
	// and 8767 belongs to the undisclosed proprietary model's Go cognitive server. Override with
	// MANTA_GATEWAY_ADDR when a deployment needs a different endpoint.
	addr := os.Getenv("MANTA_GATEWAY_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8794"
	}
	gw := NewGateway()
	log.Printf("MANTA Gateway v0.1.0 — listening on %s", addr)
	if err := gw.Start(addr); err != nil {
		log.Fatal(err)
	}
}
