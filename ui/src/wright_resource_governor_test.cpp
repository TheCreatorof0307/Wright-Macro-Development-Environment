// Standalone deterministic tests for Wright MDE Rapid Resource Governance.
// Compile:
//   g++ -std=c++20 -O2 -Wall -Wextra -Werror
//       ui/src/wright_resource_governor.cpp ui/src/wright_resource_governor_test.cpp
//       -o /tmp/opencode/wright_rrg_test

#include "wright_resource_governor.hpp"

#include <array>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <new>
#include <utility>

using namespace wright::governance;

// ---------------------------------------------------------------------------
// Allocation counter (verifies zero dynamic allocation in the hot path).
// ---------------------------------------------------------------------------
static std::size_t g_alloc_count = 0;

void* operator new(std::size_t n) {
    ++g_alloc_count;
    void* p = std::malloc(n == 0 ? 1 : n);
    if (p == nullptr) {
        throw std::bad_alloc();
    }
    return p;
}

void* operator new[](std::size_t n) {
    ++g_alloc_count;
    void* p = std::malloc(n == 0 ? 1 : n);
    if (p == nullptr) {
        throw std::bad_alloc();
    }
    return p;
}

void operator delete(void* p) noexcept {
    std::free(p);
}

void operator delete[](void* p) noexcept {
    std::free(p);
}

void operator delete(void* p, std::size_t) noexcept {
    std::free(p);
}

void operator delete[](void* p, std::size_t) noexcept {
    std::free(p);
}

// ---------------------------------------------------------------------------
// Tiny check harness.
// ---------------------------------------------------------------------------
static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        ++g_checks;                                                          \
        if (!(cond)) {                                                       \
            ++g_failures;                                                    \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
        }                                                                    \
    } while (0)

static constexpr std::uint64_t kT0 = 1'000'000'000ull;

static PressureSnapshot healthy(std::uint64_t ts = kT0) {
    PressureSnapshot s;
    s.timestamp_ns = ts;
    s.valid = true;
    s.thermal_temp_c = 55.0;
    s.thermal_slope_c_per_s = 0.0;
    s.mem_available_pct = 60.0;
    s.mem_available_bytes = 4ull << 30;
    s.queue_depth = 2;
    s.pending_rpc = 1;
    s.recent_p99_latency_us = 5'000;
    s.idle_cpu_ticks = 500;
    s.kill_switch = false;
    s.lockdown = false;
    s.max_compute_slots = 8;
    s.active_leases = 0;
    return s;
}

static bool is_decision(const AdmissionDecision& d, Admission a, Reason r) {
    return d.admission == a && d.reason == r && !d.probe;
}

// ---------------------------------------------------------------------------
// 1. Interactive always admitted.
// ---------------------------------------------------------------------------
static void test_interactive_always_admitted() {
    ResourceGovernor gov;
    AdmissionDecision d = gov.evaluate(Lane::Interactive, kT0);
    CHECK(is_decision(d, Admission::Admit, Reason::FastPathInteractive));

    // Unknown pressure before any snapshot.
    d = gov.evaluate(Lane::Interactive, kT0);
    CHECK(d.admission == Admission::Admit);

    // Hard pressure + kill switch + zero slots + invalid snapshot.
    PressureSnapshot s = healthy();
    s.thermal_temp_c = 120.0;
    s.thermal_slope_c_per_s = 10.0;
    s.mem_available_pct = 0.0;
    s.mem_available_bytes = 1;
    s.frame_scale_factor = 9.0;
    s.queue_depth = 10000;
    s.pending_rpc = 10000;
    s.recent_p99_latency_us = 9'999'999;
    s.kill_switch = true;
    s.lockdown = true;
    s.max_compute_slots = 0;
    s.active_leases = 100;
    CHECK(gov.update_pressure(s));
    for (int i = 0; i < 5; ++i) {
        d = gov.evaluate(Lane::Interactive, kT0);
        CHECK(is_decision(d, Admission::Admit, Reason::FastPathInteractive));
    }

    // Invalid snapshot (NaN) and stale time still admit Interactive.
    s.thermal_temp_c = std::numeric_limits<double>::quiet_NaN();
    CHECK(!gov.update_pressure(s));
    d = gov.evaluate(Lane::Interactive, kT0 + 10'000'000'000ull);
    CHECK(is_decision(d, Admission::Admit, Reason::FastPathInteractive));
    s.valid = false;
    CHECK(!gov.update_pressure(s));
    d = gov.evaluate(Lane::Interactive, kT0);
    CHECK(is_decision(d, Admission::Admit, Reason::FastPathInteractive));

    // Token acquisition always succeeds for Interactive even under extreme load.
    BudgetToken tok = gov.acquire(Lane::Interactive, kT0);
    CHECK(tok.valid());
    CHECK(tok.probe() == false);
    CHECK(tok.decision().admission == Admission::Admit);
    CHECK(tok.decision().reason == Reason::FastPathInteractive);
    tok.finish(kT0 + 1, false);
    CHECK(!tok.valid());
    CHECK(gov.stats().active_leases[lane_index(Lane::Interactive)] == 0);
    CHECK(gov.stats().total_active_leases == 0);

    // Invalid lane enum value is rejected, never admitted.
    d = gov.evaluate(static_cast<Lane>(99), kT0);
    CHECK(is_decision(d, Admission::Reject, Reason::InvalidLane));
    BudgetToken bad = gov.acquire(static_cast<Lane>(42), kT0);
    CHECK(!bad.valid());
    CHECK(bad.decision().admission == Admission::Reject);
    CHECK(bad.decision().reason == Reason::InvalidLane);
}

// ---------------------------------------------------------------------------
// 2. Healthy snapshot admits all lanes; thermal soft/hard + hysteresis.
// ---------------------------------------------------------------------------
static void test_healthy_and_thermal() {
    ResourceGovernor gov;
    PressureSnapshot s = healthy();
    CHECK(gov.update_pressure(s));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Admit,
                      Reason::WithinBudget));
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Admit,
                      Reason::WithinBudget));
    CHECK(is_decision(gov.evaluate(Lane::Maintenance, kT0), Admission::Admit,
                      Reason::WithinBudget));
    CHECK(!gov.pressure_flags().any_soft());
    CHECK(!gov.pressure_flags().any_hard());

    // Soft thermal threshold 82C.
    s.thermal_temp_c = 81.9;
    gov.update_pressure(s);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);
    s.thermal_temp_c = 82.0;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().thermal_soft);
    CHECK(!gov.pressure_flags().thermal_hard);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Defer,
                      Reason::ThermalPressure));
    CHECK(is_decision(gov.evaluate(Lane::Maintenance, kT0), Admission::Defer,
                      Reason::ThermalPressure));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Admit,
                      Reason::WithinBudget));

    // Hysteresis: 79C is above release (78C) so latch holds.
    s.thermal_temp_c = 79.0;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().thermal_soft);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Defer);
    s.thermal_temp_c = 78.0;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().thermal_soft);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Admit,
                      Reason::WithinBudget));

    // Hard thermal threshold 95C.
    s.thermal_temp_c = 96.0;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().thermal_hard);
    CHECK(gov.pressure_flags().thermal_soft);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Reject,
                      Reason::ThermalPressure));
    CHECK(is_decision(gov.evaluate(Lane::Maintenance, kT0), Admission::Reject,
                      Reason::ThermalPressure));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Defer,
                      Reason::ThermalPressure));
    CHECK(is_decision(gov.evaluate(Lane::Interactive, kT0), Admission::Admit,
                      Reason::FastPathInteractive));

    // Hard hysteresis: release at 90C.
    s.thermal_temp_c = 91.0;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().thermal_hard);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Reject);
    s.thermal_temp_c = 90.0;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().thermal_hard);
    CHECK(gov.pressure_flags().thermal_soft);  // still soft-latched until 78C
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Defer,
                      Reason::ThermalPressure));
    s.thermal_temp_c = 78.0;
    gov.update_pressure(s);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Admit,
                      Reason::WithinBudget));

    // Thermal slope trigger: 2.5 C/s >= 2.0 enters soft; release needs both
    // temp <= 78 and slope <= 0.5.
    s = healthy();
    s.thermal_temp_c = 60.0;
    s.thermal_slope_c_per_s = 2.5;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().thermal_soft);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Defer,
                      Reason::ThermalPressure));
    s.thermal_slope_c_per_s = 1.0;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().thermal_soft);
    s.thermal_slope_c_per_s = 0.5;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().thermal_soft);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);
}

// ---------------------------------------------------------------------------
// 3. Memory pressure (pct + bytes) soft/hard + hysteresis.
// ---------------------------------------------------------------------------
static void test_memory_pressure() {
    ResourceGovernor gov;
    PressureSnapshot s = healthy();

    // Percentage soft: enter <=12%, release >=18%.
    s.mem_available_pct = 10.0;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().memory_soft);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Defer,
                      Reason::MemoryPressure));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Admit,
                      Reason::WithinBudget));
    s.mem_available_pct = 15.0;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().memory_soft);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Defer);
    s.mem_available_pct = 18.0;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().memory_soft);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);

    // Bytes soft: enter <=512 MiB, release >=768 MiB (only when bytes > 0).
    s.mem_available_pct = 50.0;
    s.mem_available_bytes = 400ull << 20;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().memory_soft);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Defer,
                      Reason::MemoryPressure));
    s.mem_available_bytes = 700ull << 20;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().memory_soft);  // 700 < 768 release
    s.mem_available_bytes = 768ull << 20;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().memory_soft);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);

    // Absolute percentage hard: <=4% reject, release >=8%.
    s = healthy();
    s.mem_available_pct = 3.0;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().memory_hard);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Reject,
                      Reason::MemoryPressure));
    CHECK(is_decision(gov.evaluate(Lane::Maintenance, kT0), Admission::Reject,
                      Reason::MemoryPressure));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Defer,
                      Reason::MemoryPressure));
    s.mem_available_pct = 6.0;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().memory_hard);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Reject);
    s.mem_available_pct = 8.0;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().memory_hard);
    CHECK(gov.pressure_flags().memory_soft);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Defer,
                      Reason::MemoryPressure));
    s.mem_available_pct = 18.0;
    gov.update_pressure(s);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);

    // Bytes hard: <=192 MiB reject.
    s = healthy();
    s.mem_available_pct = 50.0;
    s.mem_available_bytes = 100ull << 20;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().memory_hard);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Reject,
                      Reason::MemoryPressure));
    s.mem_available_bytes = 400ull << 20;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().memory_hard);
    CHECK(gov.pressure_flags().memory_soft);
    s.mem_available_bytes = 800ull << 20;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().memory_soft);

    // mem_available_bytes == 0 means "not provided" (ignored).
    s = healthy();
    s.mem_available_pct = 100.0;
    s.mem_available_bytes = 0;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().any_soft());
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);
}

// ---------------------------------------------------------------------------
// 4. Queue, RPC, latency and optional TestTimeScaling frame pressure.
// ---------------------------------------------------------------------------
static void test_queue_rpc_latency_frame() {
    ResourceGovernor gov;
    PressureSnapshot s = healthy();

    // Queue: soft 32/16, hard 128/64.
    s.queue_depth = 31;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().queue_soft);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);
    s.queue_depth = 32;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().queue_soft);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Defer,
                      Reason::QueuePressure));
    s.queue_depth = 17;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().queue_soft);
    s.queue_depth = 16;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().queue_soft);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);
    s.queue_depth = 128;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().queue_hard);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Reject,
                      Reason::QueuePressure));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Defer,
                      Reason::QueuePressure));
    s.queue_depth = 64;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().queue_hard);
    CHECK(gov.pressure_flags().queue_soft);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Defer,
                      Reason::QueuePressure));
    s.queue_depth = 16;
    gov.update_pressure(s);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);

    // Pending RPC: soft 16/8, hard 64/32.
    s = healthy();
    s.pending_rpc = 16;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().rpc_soft);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Defer,
                      Reason::RpcPressure));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Admit,
                      Reason::WithinBudget));
    s.pending_rpc = 64;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().rpc_hard);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Reject,
                      Reason::RpcPressure));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Defer,
                      Reason::RpcPressure));
    s.pending_rpc = 32;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().rpc_hard);
    CHECK(gov.pressure_flags().rpc_soft);
    s.pending_rpc = 8;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().rpc_soft);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);

    // Recent p99 latency: soft 33ms/20ms, hard 100ms/66ms.
    s = healthy();
    s.recent_p99_latency_us = 33'000;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().latency_soft);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Defer,
                      Reason::LatencyPressure));
    s.recent_p99_latency_us = 100'000;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().latency_hard);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Reject,
                      Reason::LatencyPressure));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Defer,
                      Reason::LatencyPressure));
    s.recent_p99_latency_us = 66'000;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().latency_hard);
    CHECK(gov.pressure_flags().latency_soft);
    s.recent_p99_latency_us = 20'000;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().latency_soft);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);

    // Optional TestTimeScaling frame scale factor.
    s = healthy();
    gov.update_pressure(s);
    CHECK(!s.frame_scale_factor.has_value());
    CHECK(!gov.pressure_flags().frame_soft);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);
    s.frame_scale_factor = 1.5;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().frame_soft);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Defer,
                      Reason::FramePressure));
    s.frame_scale_factor = 1.3;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().frame_soft);
    s.frame_scale_factor = 1.25;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().frame_soft);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);
    s.frame_scale_factor = 3.0;
    gov.update_pressure(s);
    CHECK(gov.pressure_flags().frame_hard);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Reject,
                      Reason::FramePressure));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Defer,
                      Reason::FramePressure));
    s.frame_scale_factor = 2.0;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().frame_hard);
    CHECK(gov.pressure_flags().frame_soft);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Defer,
                      Reason::FramePressure));
    s.frame_scale_factor = 1.25;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().frame_soft);
    // Removing the optional factor clears frame latches.
    s.frame_scale_factor = std::nullopt;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().frame_soft);
    CHECK(!gov.pressure_flags().frame_hard);
}

// ---------------------------------------------------------------------------
// 5. Lane circuit breaker: open / cooldown / half-open probe / recovery.
// ---------------------------------------------------------------------------
static void test_lane_circuit_breaker() {
    Config cfg;
    cfg.lane_over_budget_threshold = 3;
    cfg.global_over_budget_threshold = 10;
    cfg.circuit_cooldown_ns = 1'000;
    ResourceGovernor gov(cfg);
    CHECK(gov.update_pressure(healthy()));

    const std::uint64_t t = kT0;
    for (int i = 0; i < 3; ++i) {
        BudgetToken tok = gov.acquire(Lane::Background, t);
        CHECK(tok.valid());
        CHECK(tok.decision().reason == Reason::WithinBudget);
        tok.finish(t, true);  // over budget
    }
    CHECK(gov.circuit(Lane::Background).state == CircuitState::Open);
    CHECK(gov.circuit(Lane::Background).consecutive_over_budget == 3);
    CHECK(gov.circuit(Lane::Background).opened_at_ns == t);
    CHECK(gov.global_circuit().state == CircuitState::Closed);
    CHECK(gov.stats().over_budget[lane_index(Lane::Background)] == 3);

    // During cooldown: Background deferred, other lanes unaffected.
    CHECK(is_decision(gov.evaluate(Lane::Background, t + 999), Admission::Defer,
                      Reason::CircuitOpen));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, t), Admission::Admit,
                      Reason::WithinBudget));
    CHECK(is_decision(gov.evaluate(Lane::Maintenance, t), Admission::Admit,
                      Reason::WithinBudget));
    CHECK(is_decision(gov.evaluate(Lane::Interactive, t), Admission::Admit,
                      Reason::FastPathInteractive));

    // Cooldown elapsed: evaluate is pure and reports a probe without mutating.
    const std::uint64_t t_probe = t + 1'000;
    AdmissionDecision d1 = gov.evaluate(Lane::Background, t_probe);
    CHECK(d1.admission == Admission::Admit);
    CHECK(d1.reason == Reason::CircuitHalfOpenProbe);
    CHECK(d1.probe);
    CHECK(gov.circuit(Lane::Background).state == CircuitState::Open);
    AdmissionDecision d2 = gov.evaluate(Lane::Background, t_probe);
    CHECK(d1 == d2);
    CHECK(gov.circuit(Lane::Background).state == CircuitState::Open);

    // Acquire transitions to HalfOpen and admits exactly one probe.
    BudgetToken probe = gov.acquire(Lane::Background, t_probe);
    CHECK(probe.valid());
    CHECK(probe.probe());
    CHECK(probe.decision().reason == Reason::CircuitHalfOpenProbe);
    CHECK(gov.circuit(Lane::Background).state == CircuitState::HalfOpen);
    CHECK(gov.circuit(Lane::Background).probe_in_flight);
    CHECK(gov.stats().total_probes_started == 1);

    // Second admission while probe is in flight is deferred.
    CHECK(is_decision(gov.evaluate(Lane::Background, t_probe), Admission::Defer,
                      Reason::CircuitHalfOpenBusy));
    BudgetToken busy = gov.acquire(Lane::Background, t_probe);
    CHECK(!busy.valid());
    CHECK(busy.decision().reason == Reason::CircuitHalfOpenBusy);
    CHECK(is_decision(gov.evaluate(Lane::Foreground, t_probe), Admission::Admit,
                      Reason::WithinBudget));

    // Failed probe reopens the breaker with a fresh cooldown from completion.
    probe.finish(t_probe + 50, true);
    CHECK(gov.circuit(Lane::Background).state == CircuitState::Open);
    CHECK(gov.circuit(Lane::Background).opened_at_ns == t_probe + 50);
    CHECK(!gov.circuit(Lane::Background).probe_in_flight);
    CHECK(gov.stats().total_probe_failures == 1);
    CHECK(gov.stats().total_probe_successes == 0);
    CHECK(is_decision(gov.evaluate(Lane::Background, t_probe + 50 + 999), Admission::Defer,
                      Reason::CircuitOpen));

    // Second probe succeeds and closes the breaker.
    const std::uint64_t t_probe2 = t_probe + 50 + 1'000;
    BudgetToken probe2 = gov.acquire(Lane::Background, t_probe2);
    CHECK(probe2.valid());
    CHECK(probe2.probe());
    CHECK(gov.circuit(Lane::Background).state == CircuitState::HalfOpen);
    probe2.finish(t_probe2 + 10, false);
    CHECK(gov.circuit(Lane::Background).state == CircuitState::Closed);
    CHECK(gov.circuit(Lane::Background).consecutive_over_budget == 0);
    CHECK(!gov.circuit(Lane::Background).probe_in_flight);
    CHECK(gov.stats().total_probe_successes == 1);
    CHECK(gov.stats().total_probe_failures == 1);

    BudgetToken normal = gov.acquire(Lane::Background, t_probe2 + 11);
    CHECK(normal.valid());
    CHECK(!normal.probe());
    CHECK(normal.decision().reason == Reason::WithinBudget);
    normal.finish(t_probe2 + 12, false);
}

// ---------------------------------------------------------------------------
// 6. Unfinished probe token is fail-closed (counts as failed probe).
// ---------------------------------------------------------------------------
static void test_unfinished_probe_fails_closed() {
    Config cfg;
    cfg.lane_over_budget_threshold = 1;
    cfg.global_over_budget_threshold = 100;
    cfg.circuit_cooldown_ns = 100;
    ResourceGovernor gov(cfg);
    gov.update_pressure(healthy());

    BudgetToken tok = gov.acquire(Lane::Background, kT0);
    CHECK(tok.valid());
    tok.finish(kT0, true);
    CHECK(gov.circuit(Lane::Background).state == CircuitState::Open);
    CHECK(gov.stats().total_probe_failures == 0);

    const std::uint64_t t_probe = kT0 + 100;
    {
        BudgetToken probe = gov.acquire(Lane::Background, t_probe);
        CHECK(probe.valid());
        CHECK(probe.probe());
        CHECK(gov.circuit(Lane::Background).state == CircuitState::HalfOpen);
    }  // destroyed without finish -> failed probe
    CHECK(gov.circuit(Lane::Background).state == CircuitState::Open);
    CHECK(!gov.circuit(Lane::Background).probe_in_flight);
    CHECK(gov.circuit(Lane::Background).opened_at_ns == t_probe);
    CHECK(gov.stats().total_probe_failures == 1);
    CHECK(gov.stats().total_active_leases == 0);
    CHECK(is_decision(gov.evaluate(Lane::Background, t_probe + 99), Admission::Defer,
                      Reason::CircuitOpen));
    AdmissionDecision ready = gov.evaluate(Lane::Background, t_probe + 100);
    CHECK(ready.admission == Admission::Admit);
    CHECK(ready.probe);
}

// ---------------------------------------------------------------------------
// 7. Global circuit breaker across lanes + probe with success.
// ---------------------------------------------------------------------------
static void test_global_circuit_breaker() {
    Config cfg;
    cfg.lane_over_budget_threshold = 5;
    cfg.global_over_budget_threshold = 3;
    cfg.circuit_cooldown_ns = 1'000;
    ResourceGovernor gov(cfg);
    gov.update_pressure(healthy());
    const std::uint64_t t = kT0;

    for (int i = 0; i < 2; ++i) {
        BudgetToken tok = gov.acquire(Lane::Background, t);
        CHECK(tok.valid());
        tok.finish(t, true);
    }
    BudgetToken fg = gov.acquire(Lane::Foreground, t);
    CHECK(fg.valid());
    fg.finish(t, true);

    // 2 Background + 1 Foreground = 3 global consecutive over-budget.
    CHECK(gov.global_circuit().state == CircuitState::Open);
    CHECK(gov.global_circuit().consecutive_over_budget == 3);
    CHECK(gov.circuit(Lane::Background).state == CircuitState::Closed);
    CHECK(gov.circuit(Lane::Background).consecutive_over_budget == 2);
    CHECK(gov.circuit(Lane::Foreground).state == CircuitState::Closed);
    CHECK(gov.circuit(Lane::Foreground).consecutive_over_budget == 1);
    CHECK(gov.circuit(Lane::Maintenance).state == CircuitState::Closed);

    for (Lane lane : {Lane::Foreground, Lane::Background, Lane::Maintenance}) {
        CHECK(is_decision(gov.evaluate(lane, t + 1), Admission::Defer,
                          Reason::CircuitOpen));
    }
    CHECK(is_decision(gov.evaluate(Lane::Interactive, t + 1), Admission::Admit,
                      Reason::FastPathInteractive));

    // Probe can be claimed by any non-interactive lane.
    const std::uint64_t t_probe = t + 1'000;
    AdmissionDecision pre = gov.evaluate(Lane::Maintenance, t_probe);
    CHECK(pre.admission == Admission::Admit);
    CHECK(pre.reason == Reason::CircuitHalfOpenProbe);
    CHECK(pre.probe);
    BudgetToken probe = gov.acquire(Lane::Maintenance, t_probe);
    CHECK(probe.valid());
    CHECK(probe.probe());
    CHECK(gov.global_circuit().state == CircuitState::HalfOpen);
    CHECK(gov.global_circuit().probe_in_flight);
    CHECK(is_decision(gov.evaluate(Lane::Background, t_probe), Admission::Defer,
                      Reason::CircuitHalfOpenBusy));

    probe.finish(t_probe + 100, false);
    CHECK(gov.global_circuit().state == CircuitState::Closed);
    CHECK(!gov.global_circuit().probe_in_flight);
    CHECK(gov.stats().total_probe_successes == 1);

    BudgetToken bg = gov.acquire(Lane::Background, t_probe + 101);
    CHECK(bg.valid());
    CHECK(!bg.probe());
    CHECK(bg.decision().reason == Reason::WithinBudget);
    bg.finish(t_probe + 102, false);
    CHECK(gov.circuit(Lane::Background).consecutive_over_budget == 0);
}

// ---------------------------------------------------------------------------
// 8. Over-budget escalation resets on within-budget completion; interactive
//    completions never feed breaker streaks.
// ---------------------------------------------------------------------------
static void test_over_budget_escalation() {
    Config cfg;
    cfg.lane_over_budget_threshold = 4;
    cfg.global_over_budget_threshold = 100;
    cfg.circuit_cooldown_ns = 1'000;
    ResourceGovernor gov(cfg);
    gov.update_pressure(healthy());

    for (int i = 0; i < 3; ++i) {
        BudgetToken tok = gov.acquire(Lane::Background, kT0);
        CHECK(tok.valid());
        tok.finish(kT0, true);
    }
    CHECK(gov.circuit(Lane::Background).state == CircuitState::Closed);
    CHECK(gov.circuit(Lane::Background).consecutive_over_budget == 3);

    BudgetToken ok = gov.acquire(Lane::Background, kT0);
    CHECK(ok.valid());
    ok.finish(kT0, false);
    CHECK(gov.circuit(Lane::Background).consecutive_over_budget == 0);

    for (int i = 0; i < 3; ++i) {
        BudgetToken tok = gov.acquire(Lane::Background, kT0);
        CHECK(tok.valid());
        tok.finish(kT0, true);
    }
    CHECK(gov.circuit(Lane::Background).state == CircuitState::Closed);
    BudgetToken fourth = gov.acquire(Lane::Background, kT0);
    CHECK(fourth.valid());
    fourth.finish(kT0 + 5, true);
    CHECK(gov.circuit(Lane::Background).state == CircuitState::Open);
    CHECK(gov.circuit(Lane::Background).opened_at_ns == kT0 + 5);

    // Interactive over-budget completions do not open any breaker.
    ResourceGovernor gov2;
    gov2.update_pressure(healthy());
    for (int i = 0; i < 10; ++i) {
        BudgetToken tok = gov2.acquire(Lane::Interactive, kT0);
        CHECK(tok.valid());
        tok.finish(kT0, true);
    }
    CHECK(gov2.circuit(Lane::Interactive).state == CircuitState::Closed);
    CHECK(gov2.circuit(Lane::Interactive).consecutive_over_budget == 0);
    CHECK(gov2.global_circuit().state == CircuitState::Closed);
    CHECK(gov2.global_circuit().consecutive_over_budget == 0);
    CHECK(gov2.stats().over_budget[lane_index(Lane::Interactive)] == 10);
}

// ---------------------------------------------------------------------------
// 9. Hysteresis prevents oscillation around thresholds.
// ---------------------------------------------------------------------------
static void test_hysteresis_no_oscillation() {
    ResourceGovernor gov;
    PressureSnapshot s = healthy();

    // Thermal: alternate 83 (enter) / 80 (above release 78) 100 times.
    gov.update_pressure(s);
    for (int i = 0; i < 100; ++i) {
        s.thermal_temp_c = 83.0;
        gov.update_pressure(s);
        CHECK(gov.pressure_flags().thermal_soft);
        CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Defer);
        s.thermal_temp_c = 80.0;
        gov.update_pressure(s);
        CHECK(gov.pressure_flags().thermal_soft);
        CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Defer);
    }
    s.thermal_temp_c = 78.0;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().thermal_soft);
    s.thermal_temp_c = 81.5;  // below enter, above release: no re-latch
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().thermal_soft);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);

    // Queue: alternate 32 (enter) / 17 (above release 16) 100 times.
    s = healthy();
    gov.update_pressure(s);
    for (int i = 0; i < 100; ++i) {
        s.queue_depth = 32;
        gov.update_pressure(s);
        CHECK(gov.pressure_flags().queue_soft);
        CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Defer);
        s.queue_depth = 17;
        gov.update_pressure(s);
        CHECK(gov.pressure_flags().queue_soft);
        CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Defer);
    }
    s.queue_depth = 16;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().queue_soft);
    s.queue_depth = 31;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().queue_soft);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);

    // Memory: alternate 10 / 15 (above release 18) 50 times.
    s = healthy();
    gov.update_pressure(s);
    for (int i = 0; i < 50; ++i) {
        s.mem_available_pct = 10.0;
        gov.update_pressure(s);
        CHECK(gov.pressure_flags().memory_soft);
        s.mem_available_pct = 15.0;
        gov.update_pressure(s);
        CHECK(gov.pressure_flags().memory_soft);
        CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Defer);
    }
    s.mem_available_pct = 18.0;
    gov.update_pressure(s);
    CHECK(!gov.pressure_flags().memory_soft);
    CHECK(gov.evaluate(Lane::Background, kT0).admission == Admission::Admit);
}

// ---------------------------------------------------------------------------
// 10. Fail-closed: unknown / invalid / stale / future pressure + invalid inputs.
// ---------------------------------------------------------------------------
static void test_fail_closed_and_invalid_inputs() {
    ResourceGovernor gov;

    // No snapshot yet: fail-closed for non-interactive, interactive admitted.
    CHECK(!gov.has_snapshot());
    CHECK(!gov.snapshot_valid());
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Reject,
                      Reason::PressureUnknown));
    CHECK(is_decision(gov.evaluate(Lane::Maintenance, kT0), Admission::Reject,
                      Reason::PressureUnknown));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Defer,
                      Reason::PressureUnknown));
    CHECK(is_decision(gov.evaluate(Lane::Interactive, kT0), Admission::Admit,
                      Reason::FastPathInteractive));

    // Explicitly unknown snapshot.
    PressureSnapshot s = healthy();
    s.valid = false;
    CHECK(!gov.update_pressure(s));
    CHECK(gov.has_snapshot());
    CHECK(!gov.snapshot_valid());
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Reject,
                      Reason::PressureUnknown));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Defer,
                      Reason::PressureUnknown));

    // Structural invalid inputs: NaN / inf / out-of-range pct / bad frame scale.
    const double nan = std::numeric_limits<double>::quiet_NaN();
    const double inf = std::numeric_limits<double>::infinity();
    bool ok = false;

    s = healthy();
    s.thermal_temp_c = nan;
    ok = gov.update_pressure(s);
    CHECK(!ok);
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Reject,
                      Reason::InvalidSnapshot));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Defer,
                      Reason::InvalidSnapshot));
    CHECK(is_decision(gov.evaluate(Lane::Interactive, kT0), Admission::Admit,
                      Reason::FastPathInteractive));

    s = healthy();
    s.thermal_slope_c_per_s = inf;
    ok = gov.update_pressure(s);
    CHECK(!ok);
    CHECK(gov.evaluate(Lane::Background, kT0).reason == Reason::InvalidSnapshot);

    s = healthy();
    s.mem_available_pct = 150.0;
    ok = gov.update_pressure(s);
    CHECK(!ok);
    CHECK(gov.evaluate(Lane::Background, kT0).reason == Reason::InvalidSnapshot);

    s = healthy();
    s.mem_available_pct = -0.1;
    ok = gov.update_pressure(s);
    CHECK(!ok);
    CHECK(gov.evaluate(Lane::Background, kT0).reason == Reason::InvalidSnapshot);

    s = healthy();
    s.frame_scale_factor = nan;
    ok = gov.update_pressure(s);
    CHECK(!ok);
    CHECK(gov.evaluate(Lane::Background, kT0).reason == Reason::InvalidSnapshot);

    s = healthy();
    s.frame_scale_factor = -2.0;
    ok = gov.update_pressure(s);
    CHECK(!ok);
    CHECK(gov.evaluate(Lane::Background, kT0).reason == Reason::InvalidSnapshot);

    // Stale snapshot (default stale_after_ns = 500ms).
    s = healthy(kT0);
    CHECK(gov.update_pressure(s));
    CHECK(gov.snapshot_valid());
    CHECK(gov.evaluate(Lane::Background, kT0 + 500'000'000ull).admission == Admission::Admit);
    const std::uint64_t stale_now = kT0 + 500'000'001ull;
    CHECK(is_decision(gov.evaluate(Lane::Background, stale_now), Admission::Reject,
                      Reason::PressureStale));
    CHECK(is_decision(gov.evaluate(Lane::Maintenance, stale_now), Admission::Reject,
                      Reason::PressureStale));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, stale_now), Admission::Defer,
                      Reason::PressureStale));
    CHECK(is_decision(gov.evaluate(Lane::Interactive, stale_now), Admission::Admit,
                      Reason::FastPathInteractive));

    // Future timestamp (now before observation) is treated stale/fail-closed.
    s = healthy(kT0 + 100);
    CHECK(gov.update_pressure(s));
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Reject,
                      Reason::PressureStale));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Defer,
                      Reason::PressureStale));
    CHECK(is_decision(gov.evaluate(Lane::Interactive, kT0), Admission::Admit,
                      Reason::FastPathInteractive));

    // Invalid config falls back atomically to safe defaults.
    Config bad;
    bad.thermal_soft_release_c = 90.0;  // >= enter 82
    ResourceGovernor g1(bad);
    CHECK(g1.config() == Config{});

    Config bad2;
    bad2.circuit_cooldown_ns = 0;
    ResourceGovernor g2(bad2);
    CHECK(g2.config() == Config{});

    Config bad3;
    bad3.frame_soft_enter_scale = 1.0;
    bad3.frame_soft_release_scale = 1.25;
    ResourceGovernor g3(bad3);
    CHECK(g3.config() == Config{});

    Config bad4;
    bad4.lane_over_budget_threshold = 0;
    ResourceGovernor g4(bad4);
    CHECK(g4.config() == Config{});

    Config bad5;
    bad5.mem_hard_avail_bytes = 10;
    bad5.mem_soft_avail_bytes = 5;
    ResourceGovernor g5(bad5);
    CHECK(g5.config() == Config{});
}

// ---------------------------------------------------------------------------
// 11. Kill switch / lockdown.
// ---------------------------------------------------------------------------
static void test_kill_switch() {
    ResourceGovernor gov;
    PressureSnapshot s = healthy();
    s.kill_switch = true;
    CHECK(gov.update_pressure(s));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Defer,
                      Reason::KillSwitch));
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Reject,
                      Reason::KillSwitch));
    CHECK(is_decision(gov.evaluate(Lane::Maintenance, kT0), Admission::Reject,
                      Reason::KillSwitch));
    CHECK(is_decision(gov.evaluate(Lane::Interactive, kT0), Admission::Admit,
                      Reason::FastPathInteractive));

    s = healthy();
    s.lockdown = true;
    CHECK(gov.update_pressure(s));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Defer,
                      Reason::KillSwitch));
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Reject,
                      Reason::KillSwitch));
    CHECK(is_decision(gov.evaluate(Lane::Maintenance, kT0), Admission::Reject,
                      Reason::KillSwitch));
    CHECK(is_decision(gov.evaluate(Lane::Interactive, kT0), Admission::Admit,
                      Reason::FastPathInteractive));

    BudgetToken tok = gov.acquire(Lane::Background, kT0);
    CHECK(!tok.valid());
    CHECK(tok.decision().admission == Admission::Reject);
    CHECK(tok.decision().reason == Reason::KillSwitch);
}

// ---------------------------------------------------------------------------
// 12. Compute slots + RAII BudgetToken / OperationGuard semantics.
// ---------------------------------------------------------------------------
static void test_slots_and_raii() {
    ResourceGovernor gov;
    PressureSnapshot s = healthy();
    s.max_compute_slots = 2;
    CHECK(gov.update_pressure(s));

    BudgetToken t1 = gov.acquire(Lane::Background, kT0);
    CHECK(t1.valid());
    CHECK(t1.id() != 0);
    BudgetToken t2 = gov.acquire(Lane::Foreground, kT0);
    CHECK(t2.valid());
    CHECK(t1.id() != t2.id());
    CHECK(gov.stats().total_active_leases == 2);
    CHECK(gov.stats().active_leases[lane_index(Lane::Background)] == 1);
    CHECK(gov.stats().active_leases[lane_index(Lane::Foreground)] == 1);
    CHECK(gov.stats().admitted[lane_index(Lane::Background)] == 1);

    CHECK(is_decision(gov.evaluate(Lane::Background, kT0), Admission::Defer,
                      Reason::SlotsExhausted));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0), Admission::Defer,
                      Reason::SlotsExhausted));
    CHECK(is_decision(gov.evaluate(Lane::Maintenance, kT0), Admission::Defer,
                      Reason::SlotsExhausted));
    CHECK(is_decision(gov.evaluate(Lane::Interactive, kT0), Admission::Admit,
                      Reason::FastPathInteractive));
    // evaluate() is pure; only acquire() updates counters.
    CHECK(gov.stats().deferred[lane_index(Lane::Background)] == 0);

    BudgetToken deferred = gov.acquire(Lane::Background, kT0);
    CHECK(!deferred.valid());
    CHECK(deferred.decision().admission == Admission::Defer);
    CHECK(deferred.decision().reason == Reason::SlotsExhausted);
    CHECK(gov.stats().deferred[lane_index(Lane::Background)] == 1);
    CHECK(gov.stats().total_deferred == 1);

    // Interactive is admitted even when slots are full and still tracked.
    BudgetToken ti1 = gov.acquire(Lane::Interactive, kT0);
    BudgetToken ti2 = gov.acquire(Lane::Interactive, kT0);
    CHECK(ti1.valid());
    CHECK(ti2.valid());
    CHECK(gov.stats().total_active_leases == 4);
    CHECK(gov.stats().active_leases[lane_index(Lane::Interactive)] == 2);

    // Releasing frees capacity.
    t1.finish(kT0 + 1, false);
    CHECK(!t1.valid());
    CHECK(gov.stats().total_active_leases == 3);
    CHECK(gov.evaluate(Lane::Background, kT0 + 1).admission == Admission::Defer);
    ti1.finish(kT0 + 1, false);
    ti2.finish(kT0 + 1, false);
    CHECK(gov.stats().total_active_leases == 1);

    // Scope-guarded OperationGuard auto releases on destruction.
    {
        OperationGuard guard = gov.acquire(Lane::Foreground, kT0 + 2);
        CHECK(guard.valid());
        CHECK(gov.stats().total_active_leases == 2);
        CHECK(gov.evaluate(Lane::Background, kT0 + 2).reason == Reason::SlotsExhausted);
    }
    CHECK(gov.stats().total_active_leases == 1);
    CHECK(gov.stats().completed[lane_index(Lane::Foreground)] == 1);

    t2.finish(kT0 + 3, false);
    CHECK(gov.stats().total_active_leases == 0);

    // Move semantics: exactly one active owner, destination releases.
    BudgetToken a = gov.acquire(Lane::Background, kT0 + 4);
    CHECK(a.valid());
    const std::uint64_t moved_id = a.id();
    BudgetToken b = std::move(a);
    CHECK(!a.valid());
    CHECK(b.valid());
    CHECK(b.id() == moved_id);
    CHECK(gov.stats().total_active_leases == 1);
    b.finish(kT0 + 5, true);
    CHECK(!b.valid());
    const GovernorStats after_first_finish = gov.stats();
    b.finish(kT0 + 6, true);  // idempotent
    CHECK(gov.stats() == after_first_finish);
    CHECK(gov.stats().total_active_leases == 0);

    // mark_over_budget() makes even finish(now, false) count as over budget.
    const std::uint64_t ob_before = gov.stats().over_budget[lane_index(Lane::Background)];
    BudgetToken marked = gov.acquire(Lane::Background, kT0 + 7);
    CHECK(marked.valid());
    marked.mark_over_budget();
    marked.finish(kT0 + 8, false);
    CHECK(gov.stats().over_budget[lane_index(Lane::Background)] == ob_before + 1);

    // External leases and zero-slot capacity fail closed for non-interactive.
    s = healthy(kT0 + 10);
    s.max_compute_slots = 2;
    s.active_leases = 2;
    CHECK(gov.update_pressure(s));
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0 + 10), Admission::Defer,
                      Reason::SlotsExhausted));
    s.active_leases = std::numeric_limits<std::uint32_t>::max();
    CHECK(gov.update_pressure(s));
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0 + 10), Admission::Defer,
                      Reason::SlotsExhausted));
    s.active_leases = 0;
    s.max_compute_slots = 0;
    CHECK(gov.update_pressure(s));
    CHECK(is_decision(gov.evaluate(Lane::Background, kT0 + 10), Admission::Defer,
                      Reason::SlotsExhausted));
    CHECK(is_decision(gov.evaluate(Lane::Foreground, kT0 + 10), Admission::Defer,
                      Reason::SlotsExhausted));
    BudgetToken zero_slot_interactive = gov.acquire(Lane::Interactive, kT0 + 10);
    CHECK(zero_slot_interactive.valid());
    zero_slot_interactive.finish(kT0 + 11, false);

    // Maintenance idle-CPU gate.
    Config idle_cfg;
    idle_cfg.maintenance_min_idle_cpu_ticks = 100;
    ResourceGovernor idle_gov(idle_cfg);
    PressureSnapshot idle_s = healthy();
    idle_s.idle_cpu_ticks = 99;
    CHECK(idle_gov.update_pressure(idle_s));
    CHECK(is_decision(idle_gov.evaluate(Lane::Maintenance, kT0), Admission::Defer,
                      Reason::IdleCpuUnavailable));
    CHECK(is_decision(idle_gov.evaluate(Lane::Background, kT0), Admission::Admit,
                      Reason::WithinBudget));
    idle_s.idle_cpu_ticks = 100;
    CHECK(idle_gov.update_pressure(idle_s));
    CHECK(is_decision(idle_gov.evaluate(Lane::Maintenance, kT0), Admission::Admit,
                      Reason::WithinBudget));
}

// ---------------------------------------------------------------------------
// 13. Fixed capacities, zero allocations in the hot path, naming helpers.
// ---------------------------------------------------------------------------
static void test_fixed_capacities_and_allocations() {
    static_assert(kLaneCount == 4, "expected exactly four fixed lanes");
    static_assert(kMaxCircuitBreakers == 5, "expected 4 lane + 1 global breakers");
    static_assert(static_cast<int>(Lane::Interactive) == 0);
    static_assert(static_cast<int>(Lane::Foreground) == 1);
    static_assert(static_cast<int>(Lane::Background) == 2);
    static_assert(static_cast<int>(Lane::Maintenance) == 3);
    CHECK(kLaneCount == 4);
    CHECK(kMaxCircuitBreakers == 5);
    CHECK(lane_name(Lane::Interactive) != nullptr);
    CHECK(lane_name(static_cast<Lane>(42)) != nullptr);
    CHECK(admission_name(Admission::Admit) != nullptr);
    CHECK(reason_name(Reason::ThermalPressure) != nullptr);
    CHECK(circuit_state_name(CircuitState::HalfOpen) != nullptr);
    CHECK(lane_index(Lane::Maintenance) == 3);

    // Zero dynamic allocations across update/evaluate/acquire/finish.
    ResourceGovernor gov;
    CHECK(gov.update_pressure(healthy()));
    g_alloc_count = 0;
    std::uint64_t checksum = 0;
    for (int i = 0; i < 16; ++i) {
        AdmissionDecision d = gov.evaluate(static_cast<Lane>(i % 4), kT0);
        checksum += static_cast<unsigned>(d.admission) + static_cast<unsigned>(d.reason);
        if ((i % 4) == 2) {
            BudgetToken tok = gov.acquire(Lane::Background, kT0);
            if (tok.valid()) {
                tok.mark_over_budget();
                tok.finish(kT0 + 1, true);
            }
        }
    }
    PressureSnapshot s = healthy(kT0 + 2);
    s.queue_depth = 4;
    const bool accepted = gov.update_pressure(s);
    AdmissionDecision last = gov.evaluate(Lane::Maintenance, kT0 + 2);
    checksum += accepted ? 1u : 0u;
    checksum += static_cast<unsigned>(last.admission);
    const std::size_t hot_allocs = g_alloc_count;
    CHECK(hot_allocs == 0);
    CHECK(checksum != 0);
    std::printf("RRG hot-path allocations: %zu\n", hot_allocs);
}

// ---------------------------------------------------------------------------
// 14. Determinism: identical sequences produce identical state/decisions, and
//     evaluate() is pure (no mutation).
// ---------------------------------------------------------------------------
static std::array<AdmissionDecision, 9> determinism_script(ResourceGovernor& gov) {
    std::array<AdmissionDecision, 9> out{};
    std::size_t n = 0;

    PressureSnapshot s = healthy(kT0);
    s.queue_depth = 40;
    gov.update_pressure(s);
    out[n++] = gov.evaluate(Lane::Background, kT0);
    out[n++] = gov.evaluate(Lane::Interactive, kT0);
    {
        BudgetToken d = gov.acquire(Lane::Background, kT0);
        out[n++] = d.decision();
    }
    s.queue_depth = 10;
    s.timestamp_ns = kT0 + 10;
    gov.update_pressure(s);
    out[n++] = gov.evaluate(Lane::Background, kT0 + 10);
    BudgetToken t = gov.acquire(Lane::Foreground, kT0 + 10);
    out[n++] = t.decision();
    t.finish(kT0 + 11, true);
    out[n++] = gov.evaluate(Lane::Foreground, kT0 + 12);
    {
        BudgetToken t2 = gov.acquire(Lane::Background, kT0 + 12);
        out[n++] = t2.decision();
        t2.finish(kT0 + 13, false);
    }
    s.thermal_temp_c = 83.0;
    s.timestamp_ns = kT0 + 14;
    gov.update_pressure(s);
    out[n++] = gov.evaluate(Lane::Background, kT0 + 14);
    return out;
}

static void test_determinism() {
    ResourceGovernor a;
    ResourceGovernor b;
    const auto da = determinism_script(a);
    const auto db = determinism_script(b);
    CHECK(da == db);
    CHECK(a.stats() == b.stats());
    CHECK(a.pressure_flags() == b.pressure_flags());
    CHECK(a.global_circuit() == b.global_circuit());
    for (std::size_t i = 0; i < kLaneCount; ++i) {
        CHECK(a.circuit(static_cast<Lane>(i)) == b.circuit(static_cast<Lane>(i)));
    }

    // evaluate() must be pure: state and stats unchanged after repeated calls.
    const GovernorStats stats_before = a.stats();
    const PressureFlags flags_before = a.pressure_flags();
    const CircuitSnapshot bg_before = a.circuit(Lane::Background);
    const CircuitSnapshot global_before = a.global_circuit();
    AdmissionDecision first{};
    for (int i = 0; i < 1000; ++i) {
        AdmissionDecision d =
            a.evaluate(static_cast<Lane>(static_cast<unsigned>(i) & 3u), kT0 + 14);
        if (i == 0) {
            first = d;
        } else if ((i & 3) == 0) {
            CHECK(d == first);
        }
    }
    CHECK(a.stats() == stats_before);
    CHECK(a.pressure_flags() == flags_before);
    CHECK(a.circuit(Lane::Background) == bg_before);
    CHECK(a.global_circuit() == global_before);
}

// ---------------------------------------------------------------------------
// 15. Rough admission latency gate: pure evaluate target < 1 us/call.
// ---------------------------------------------------------------------------
static void test_admission_latency() {
    ResourceGovernor gov;
    CHECK(gov.update_pressure(healthy()));

    std::uint64_t sink = 0;
    for (int i = 0; i < 10'000; ++i) {  // warmup
        const AdmissionDecision d =
            gov.evaluate(static_cast<Lane>(static_cast<unsigned>(i) & 3u), kT0);
        sink += static_cast<std::uint64_t>(d.admission) +
                static_cast<std::uint64_t>(d.reason);
    }

    constexpr int kIters = 200'000;
    const auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < kIters; ++i) {
        const AdmissionDecision d =
            gov.evaluate(static_cast<Lane>(static_cast<unsigned>(i) & 3u), kT0);
        sink += static_cast<std::uint64_t>(d.admission) +
                static_cast<std::uint64_t>(d.reason);
    }
    const auto stop = std::chrono::steady_clock::now();
    const double total_ns =
        std::chrono::duration<double, std::nano>(stop - start).count();
    const double ns_per_call = total_ns / static_cast<double>(kIters);
    std::printf("RRG admission evaluate latency: %.2f ns/call over %d calls (checksum=%llu)\n",
                ns_per_call, kIters, static_cast<unsigned long long>(sink));
    CHECK(ns_per_call < 1000.0);
}

int main() {
    test_interactive_always_admitted();
    test_healthy_and_thermal();
    test_memory_pressure();
    test_queue_rpc_latency_frame();
    test_lane_circuit_breaker();
    test_unfinished_probe_fails_closed();
    test_global_circuit_breaker();
    test_over_budget_escalation();
    test_hysteresis_no_oscillation();
    test_fail_closed_and_invalid_inputs();
    test_kill_switch();
    test_slots_and_raii();
    test_fixed_capacities_and_allocations();
    test_determinism();
    test_admission_latency();

    std::printf("wright_rrg_test: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
