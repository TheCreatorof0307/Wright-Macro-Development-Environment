// Wright MDE — Rapid Resource Governance (RRG) core.
//
// Standalone C++20, zero Qt dependency, zero dynamic allocation in the hot path,
// no timers and no threads: all time is supplied explicitly by the caller (ns),
// so admission, circuit breaker and hysteresis behavior are fully deterministic.
//
// Lane priority contract:
//   Interactive  : always admitted, never deferred/throttled, fast path.
//   Foreground   : deferred under hard pressure / kill switch / circuit / slots;
//                  admitted under soft pressure if slots are available.
//   Background   : deferred under soft pressure, rejected under hard pressure,
//                  kill switch or unknown/stale pressure (fail-closed).
//   Maintenance  : same as Background plus optional idle-CPU gate.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace wright::governance {

inline constexpr std::size_t kLaneCount = 4;
inline constexpr std::size_t kMaxCircuitBreakers = kLaneCount + 1;

enum class Lane : std::uint8_t {
    Interactive = 0,
    Foreground = 1,
    Background = 2,
    Maintenance = 3,
};

inline constexpr bool is_valid_lane(Lane lane) noexcept {
    return static_cast<unsigned>(lane) < kLaneCount;
}

inline constexpr std::size_t lane_index(Lane lane) noexcept {
    return static_cast<std::size_t>(lane);
}

enum class Admission : std::uint8_t {
    Admit = 0,
    Defer = 1,
    Reject = 2,
};

enum class Reason : std::uint8_t {
    None = 0,
    FastPathInteractive,
    WithinBudget,
    ThermalPressure,
    MemoryPressure,
    FramePressure,
    QueuePressure,
    RpcPressure,
    LatencyPressure,
    SlotsExhausted,
    IdleCpuUnavailable,
    CircuitOpen,
    CircuitHalfOpenProbe,
    CircuitHalfOpenBusy,
    KillSwitch,
    PressureUnknown,
    PressureStale,
    InvalidSnapshot,
    InvalidLane,
};

enum class CircuitState : std::uint8_t {
    Closed = 0,
    Open = 1,
    HalfOpen = 2,
};

struct AdmissionDecision {
    Admission admission = Admission::Defer;
    Reason reason = Reason::InvalidSnapshot;
    Lane lane = Lane::Interactive;
    bool probe = false;

    bool operator==(const AdmissionDecision&) const = default;
};

struct PressureSnapshot {
    // Observation timestamp (caller-supplied monotonic nanoseconds).
    std::uint64_t timestamp_ns = 0;
    // false => sensor data explicitly unknown; non-interactive lanes fail closed.
    bool valid = true;

    // Thermal (degrees Celsius, rising slope in C/s).
    double thermal_temp_c = 0.0;
    double thermal_slope_c_per_s = 0.0;

    // Memory (percentage available 0..100; bytes 0 means "not provided").
    double mem_available_pct = 100.0;
    std::uint64_t mem_available_bytes = 0;

    // Optional TestTimeScaling scale factor (1.0 = nominal, >1 = degraded).
    std::optional<double> frame_scale_factor;

    // Queue and async RPC depth.
    std::uint32_t queue_depth = 0;
    std::uint32_t pending_rpc = 0;

    // Recent p99 operation latency in microseconds.
    std::uint64_t recent_p99_latency_us = 0;

    // Idle CPU ticks (used only for the optional maintenance idle gate).
    std::uint64_t idle_cpu_ticks = 0;

    // Governance kill switch / lockdown (either rejects non-interactive work).
    bool kill_switch = false;
    bool lockdown = false;

    // Compute slot capacity and externally held leases.
    std::uint32_t max_compute_slots = 8;
    std::uint32_t active_leases = 0;

    bool operator==(const PressureSnapshot&) const = default;
};

struct PressureFlags {
    bool thermal_soft = false;
    bool thermal_hard = false;
    bool memory_soft = false;
    bool memory_hard = false;
    bool frame_soft = false;
    bool frame_hard = false;
    bool queue_soft = false;
    bool queue_hard = false;
    bool rpc_soft = false;
    bool rpc_hard = false;
    bool latency_soft = false;
    bool latency_hard = false;

    [[nodiscard]] constexpr bool any_soft() const noexcept {
        return thermal_soft || memory_soft || frame_soft || queue_soft || rpc_soft || latency_soft;
    }

    [[nodiscard]] constexpr bool any_hard() const noexcept {
        return thermal_hard || memory_hard || frame_hard || queue_hard || rpc_hard || latency_hard;
    }

    bool operator==(const PressureFlags&) const = default;
};

struct CircuitSnapshot {
    CircuitState state = CircuitState::Closed;
    std::uint32_t consecutive_over_budget = 0;
    std::uint64_t opened_at_ns = 0;
    bool probe_in_flight = false;

    bool operator==(const CircuitSnapshot&) const = default;
};

struct GovernorStats {
    std::array<std::uint64_t, kLaneCount> admitted{};
    std::array<std::uint64_t, kLaneCount> deferred{};
    std::array<std::uint64_t, kLaneCount> rejected{};
    std::array<std::uint64_t, kLaneCount> completed{};
    std::array<std::uint64_t, kLaneCount> over_budget{};
    std::array<std::uint64_t, kLaneCount> active_leases{};
    std::uint64_t total_active_leases = 0;
    std::uint64_t total_deferred = 0;
    std::uint64_t total_rejected = 0;
    std::uint64_t total_probes_started = 0;
    std::uint64_t total_probe_successes = 0;
    std::uint64_t total_probe_failures = 0;

    bool operator==(const GovernorStats&) const = default;
};

// Tunables. Invalid configurations (non-finite, conflicting thresholds) fall
// back atomically to Config{} defaults inside ResourceGovernor.
struct Config {
    // Thermal thresholds (C). Soft also trips on rising thermal slope.
    double thermal_soft_enter_c = 82.0;
    double thermal_soft_release_c = 78.0;
    double thermal_hard_enter_c = 95.0;
    double thermal_hard_release_c = 90.0;
    double thermal_slope_enter_c_per_s = 2.0;
    double thermal_slope_release_c_per_s = 0.5;

    // Memory thresholds. Available percentage enters at or BELOW the enter
    // value and releases at or ABOVE the release value. Bytes are only checked
    // when PressureSnapshot::mem_available_bytes > 0.
    double mem_hard_avail_pct = 4.0;
    double mem_hard_release_pct = 8.0;
    double mem_soft_avail_pct = 12.0;
    double mem_soft_release_pct = 18.0;
    std::uint64_t mem_hard_avail_bytes = 192ull << 20;
    std::uint64_t mem_hard_release_bytes = 384ull << 20;
    std::uint64_t mem_soft_avail_bytes = 512ull << 20;
    std::uint64_t mem_soft_release_bytes = 768ull << 20;

    // Queue depth thresholds (enter at/above, release at/below).
    std::uint32_t queue_soft_release = 16;
    std::uint32_t queue_soft_enter = 32;
    std::uint32_t queue_hard_release = 64;
    std::uint32_t queue_hard_enter = 128;

    // Pending async RPC thresholds.
    std::uint32_t rpc_soft_release = 8;
    std::uint32_t rpc_soft_enter = 16;
    std::uint32_t rpc_hard_release = 32;
    std::uint32_t rpc_hard_enter = 64;

    // Recent p99 latency thresholds (microseconds).
    std::uint64_t latency_soft_release_us = 20'000;
    std::uint64_t latency_soft_enter_us = 33'000;
    std::uint64_t latency_hard_release_us = 66'000;
    std::uint64_t latency_hard_enter_us = 100'000;

    // TestTimeScaling frame pressure scale thresholds.
    double frame_soft_release_scale = 1.25;
    double frame_soft_enter_scale = 1.5;
    double frame_hard_release_scale = 2.0;
    double frame_hard_enter_scale = 3.0;

    // Snapshot freshness. 0 disables the staleness age check (explicit unknown
    // snapshots still fail closed).
    std::uint64_t stale_after_ns = 500'000'000;

    // Maintenance lane requires at least this many idle CPU ticks (0 = off).
    std::uint64_t maintenance_min_idle_cpu_ticks = 0;

    // Circuit breaker: consecutive over-budget completions before opening,
    // cooldown before a single half-open probe is allowed.
    std::uint32_t lane_over_budget_threshold = 4;
    std::uint32_t global_over_budget_threshold = 4;
    std::uint64_t circuit_cooldown_ns = 250'000'000;

    bool operator==(const Config&) const = default;
};

class ResourceGovernor;

// RAII lease handle. Automatically releases the active lease and records
// completion on destruction. Explicit finish(now_ns, over_budget) records the
// operation outcome; an unfinished probe token is treated as a failed probe
// (fail-closed). Marking over_budget() causes the eventual release to count as
// an over-budget completion.
class BudgetToken {
public:
    BudgetToken() noexcept = default;
    ~BudgetToken() noexcept;

    BudgetToken(BudgetToken&& other) noexcept;
    BudgetToken& operator=(BudgetToken&& other) noexcept;
    BudgetToken(const BudgetToken&) = delete;
    BudgetToken& operator=(const BudgetToken&) = delete;

    [[nodiscard]] bool valid() const noexcept { return active_ && gov_ != nullptr; }
    [[nodiscard]] Lane lane() const noexcept { return lane_; }
    [[nodiscard]] std::uint64_t id() const noexcept { return id_; }
    [[nodiscard]] bool probe() const noexcept { return probe_; }
    [[nodiscard]] AdmissionDecision decision() const noexcept { return decision_; }

    void mark_over_budget() noexcept { over_budget_ = true; }

    // Records completion at now_ns and releases the lease. Idempotent.
    void finish(std::uint64_t now_ns, bool over_budget = false) noexcept;

    // Releases using the caller-supplied time of the last governor operation.
    void release() noexcept;

private:
    friend class ResourceGovernor;

    ResourceGovernor* gov_ = nullptr;
    Lane lane_ = Lane::Interactive;
    std::uint64_t id_ = 0;
    std::uint64_t acquired_ns_ = 0;
    AdmissionDecision decision_{};
    bool active_ = false;
    bool probe_ = false;
    bool probe_lane_ = false;
    bool probe_global_ = false;
    bool over_budget_ = false;
};

using OperationGuard = BudgetToken;

class ResourceGovernor {
public:
    explicit ResourceGovernor(Config config = Config{}) noexcept;

    ResourceGovernor(const ResourceGovernor&) = delete;
    ResourceGovernor& operator=(const ResourceGovernor&) = delete;
    ResourceGovernor(ResourceGovernor&&) = delete;
    ResourceGovernor& operator=(ResourceGovernor&&) = delete;

    // Cheap snapshot ingestion; updates hysteresis latches and breaker inputs.
    // Returns false when the snapshot is explicitly unknown or structurally
    // invalid (non-interactive lanes then fail closed).
    bool update_pressure(const PressureSnapshot& snapshot) noexcept;

    // Pure admission evaluation (const, no mutation, no allocation). This is
    // the hot fast path; target is well under 1 microsecond per call.
    [[nodiscard]] AdmissionDecision evaluate(Lane lane, std::uint64_t now_ns) const noexcept;

    // Evaluates admission and, on Admit, reserves one active lease and returns
    // a valid RAII token. On Defer/Reject returns an invalid token carrying the
    // deterministic decision (decision().reason).
    [[nodiscard]] BudgetToken acquire(Lane lane, std::uint64_t now_ns) noexcept;

    [[nodiscard]] const Config& config() const noexcept { return cfg_; }
    [[nodiscard]] const PressureSnapshot& snapshot() const noexcept { return snapshot_; }
    [[nodiscard]] PressureFlags pressure_flags() const noexcept { return flags_; }
    [[nodiscard]] CircuitSnapshot circuit(Lane lane) const noexcept;
    [[nodiscard]] CircuitSnapshot global_circuit() const noexcept;
    [[nodiscard]] GovernorStats stats() const noexcept { return stats_; }
    [[nodiscard]] bool has_snapshot() const noexcept { return has_snapshot_; }
    [[nodiscard]] bool snapshot_valid() const noexcept { return snap_status_ == SnapshotStatus::Valid; }

private:
    friend class BudgetToken;

    enum class SnapshotStatus : std::uint8_t {
        NoSnapshot = 0,
        Valid = 1,
        MarkedUnknown = 2,
        StructInvalid = 3,
    };

    enum class BreakerView : std::uint8_t {
        Ok = 0,
        ReadyForProbe = 1,
        Blocked = 2,
        Busy = 3,
    };

    struct CircuitBreaker {
        CircuitState state = CircuitState::Closed;
        std::uint32_t consecutive_over_budget = 0;
        std::uint64_t opened_at_ns = 0;
        bool probe_in_flight = false;
    };

    void finish_token(Lane lane, bool probe_lane, bool probe_global, std::uint64_t now_ns,
                      bool over_budget) noexcept;
    [[nodiscard]] BreakerView breaker_view(const CircuitBreaker& breaker,
                                           std::uint64_t now_ns) const noexcept;
    [[nodiscard]] bool cooldown_elapsed(const CircuitBreaker& breaker,
                                        std::uint64_t now_ns) const noexcept;
    [[nodiscard]] Reason hard_pressure_reason() const noexcept;
    [[nodiscard]] Reason soft_pressure_reason() const noexcept;
    void update_latches(const PressureSnapshot& snapshot) noexcept;
    void record_over_budget(CircuitBreaker& breaker, bool is_probe, std::uint32_t threshold,
                            std::uint64_t now_ns) noexcept;
    void record_within_budget(CircuitBreaker& breaker, bool is_probe) noexcept;

    Config cfg_{};
    PressureSnapshot snapshot_{};
    PressureFlags flags_{};
    std::array<CircuitBreaker, kLaneCount> lane_breakers_{};
    CircuitBreaker global_breaker_{};
    GovernorStats stats_{};
    bool has_snapshot_ = false;
    SnapshotStatus snap_status_ = SnapshotStatus::NoSnapshot;
    std::uint64_t last_now_ns_ = 0;
    std::uint64_t next_token_id_ = 0;
};

[[nodiscard]] const char* lane_name(Lane lane) noexcept;
[[nodiscard]] const char* admission_name(Admission admission) noexcept;
[[nodiscard]] const char* reason_name(Reason reason) noexcept;
[[nodiscard]] const char* circuit_state_name(CircuitState state) noexcept;

}  // namespace wright::governance
