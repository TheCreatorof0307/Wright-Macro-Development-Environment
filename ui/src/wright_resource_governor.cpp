#include "wright_resource_governor.hpp"

#include <algorithm>
#include <cmath>
#include <limits>

namespace wright::governance {
namespace {

inline void sat_inc(std::uint64_t& value) noexcept {
    if (value < std::numeric_limits<std::uint64_t>::max()) {
        ++value;
    }
}

inline bool all_finite(double a, double b, double c, double d, double e, double f) noexcept {
    return std::isfinite(a) && std::isfinite(b) && std::isfinite(c) && std::isfinite(d) &&
           std::isfinite(e) && std::isfinite(f);
}

bool valid_threshold_pair(std::uint32_t release, std::uint32_t enter) noexcept {
    return release < enter;
}

bool valid_latency_pair(std::uint64_t release, std::uint64_t enter) noexcept {
    return release < enter;
}

bool valid_config(const Config& c) noexcept {
    if (!all_finite(c.thermal_soft_enter_c, c.thermal_soft_release_c, c.thermal_hard_enter_c,
                    c.thermal_hard_release_c, c.thermal_slope_enter_c_per_s,
                    c.thermal_slope_release_c_per_s)) {
        return false;
    }
    if (!all_finite(c.mem_hard_avail_pct, c.mem_hard_release_pct, c.mem_soft_avail_pct,
                    c.mem_soft_release_pct, c.frame_soft_release_scale,
                    c.frame_soft_enter_scale)) {
        return false;
    }
    if (!std::isfinite(c.frame_hard_release_scale) || !std::isfinite(c.frame_hard_enter_scale)) {
        return false;
    }

    // Thermal.
    if (c.thermal_soft_release_c < 0.0 || !(c.thermal_soft_release_c < c.thermal_soft_enter_c) ||
        !(c.thermal_soft_enter_c <= c.thermal_hard_enter_c)) {
        return false;
    }
    if (c.thermal_hard_release_c < 0.0 || !(c.thermal_hard_release_c < c.thermal_hard_enter_c)) {
        return false;
    }
    if (c.thermal_slope_release_c_per_s < 0.0 ||
        !(c.thermal_slope_release_c_per_s < c.thermal_slope_enter_c_per_s)) {
        return false;
    }

    // Memory.
    if (c.mem_hard_avail_pct < 0.0 || !(c.mem_hard_avail_pct < c.mem_hard_release_pct) ||
        !(c.mem_hard_release_pct <= c.mem_soft_avail_pct) ||
        !(c.mem_soft_avail_pct < c.mem_soft_release_pct) || c.mem_soft_release_pct > 100.0) {
        return false;
    }
    if (!(c.mem_hard_avail_bytes < c.mem_hard_release_bytes) ||
        !(c.mem_hard_release_bytes <= c.mem_soft_avail_bytes) ||
        !(c.mem_soft_avail_bytes < c.mem_soft_release_bytes)) {
        return false;
    }

    // Queue.
    if (!valid_threshold_pair(c.queue_soft_release, c.queue_soft_enter) ||
        !(c.queue_soft_enter <= c.queue_hard_enter) ||
        !(c.queue_soft_release <= c.queue_hard_release) ||
        !(c.queue_hard_release < c.queue_hard_enter)) {
        return false;
    }

    // RPC.
    if (!valid_threshold_pair(c.rpc_soft_release, c.rpc_soft_enter) ||
        !(c.rpc_soft_enter <= c.rpc_hard_enter) ||
        !(c.rpc_soft_release <= c.rpc_hard_release) ||
        !(c.rpc_hard_release < c.rpc_hard_enter)) {
        return false;
    }

    // Latency.
    if (!valid_latency_pair(c.latency_soft_release_us, c.latency_soft_enter_us) ||
        !(c.latency_soft_enter_us <= c.latency_hard_enter_us) ||
        !(c.latency_soft_release_us <= c.latency_hard_release_us) ||
        !(c.latency_hard_release_us < c.latency_hard_enter_us)) {
        return false;
    }

    // Frame scale.
    if (c.frame_soft_release_scale < 1.0 ||
        !(c.frame_soft_release_scale < c.frame_soft_enter_scale) ||
        !(c.frame_soft_enter_scale <= c.frame_hard_enter_scale)) {
        return false;
    }
    if (c.frame_hard_release_scale < 1.0 ||
        !(c.frame_hard_release_scale < c.frame_hard_enter_scale)) {
        return false;
    }

    // Breakers.
    if (c.lane_over_budget_threshold < 1 || c.global_over_budget_threshold < 1) {
        return false;
    }
    if (c.circuit_cooldown_ns == 0) {
        return false;
    }
    return true;
}

bool structurally_valid(const PressureSnapshot& s) noexcept {
    if (!std::isfinite(s.thermal_temp_c) || !std::isfinite(s.thermal_slope_c_per_s)) {
        return false;
    }
    if (!std::isfinite(s.mem_available_pct) || s.mem_available_pct < 0.0 ||
        s.mem_available_pct > 100.0) {
        return false;
    }
    if (s.frame_scale_factor.has_value()) {
        const double scale = *s.frame_scale_factor;
        if (!std::isfinite(scale) || scale <= 0.0) {
            return false;
        }
    }
    return true;
}

inline bool latch_update(bool latched, bool entered, bool released) noexcept {
    return latched ? !released : entered;
}

}  // namespace

ResourceGovernor::ResourceGovernor(Config config) noexcept
    : cfg_(valid_config(config) ? config : Config{}) {}

bool ResourceGovernor::update_pressure(const PressureSnapshot& snapshot) noexcept {
    last_now_ns_ = std::max(last_now_ns_, snapshot.timestamp_ns);
    snapshot_ = snapshot;
    has_snapshot_ = true;

    if (!snapshot.valid) {
        snap_status_ = SnapshotStatus::MarkedUnknown;
        return false;
    }
    if (!structurally_valid(snapshot)) {
        snap_status_ = SnapshotStatus::StructInvalid;
        return false;
    }
    snap_status_ = SnapshotStatus::Valid;
    update_latches(snapshot);
    return true;
}

void ResourceGovernor::update_latches(const PressureSnapshot& s) noexcept {
    // Thermal soft: temperature OR rising slope; requires both temperature and
    // slope to normalize before releasing.
    flags_.thermal_soft = latch_update(
        flags_.thermal_soft,
        s.thermal_temp_c >= cfg_.thermal_soft_enter_c ||
            s.thermal_slope_c_per_s >= cfg_.thermal_slope_enter_c_per_s,
        s.thermal_temp_c <= cfg_.thermal_soft_release_c &&
            s.thermal_slope_c_per_s <= cfg_.thermal_slope_release_c_per_s);
    flags_.thermal_hard = latch_update(
        flags_.thermal_hard, s.thermal_temp_c >= cfg_.thermal_hard_enter_c,
        s.thermal_temp_c <= cfg_.thermal_hard_release_c);

    // Memory: percentage available (lower is worse). Bytes checked only when
    // provided (> 0).
    const bool has_bytes = s.mem_available_bytes > 0;
    flags_.memory_soft = latch_update(
        flags_.memory_soft,
        s.mem_available_pct <= cfg_.mem_soft_avail_pct ||
            (has_bytes && s.mem_available_bytes <= cfg_.mem_soft_avail_bytes),
        s.mem_available_pct >= cfg_.mem_soft_release_pct &&
            (!has_bytes || s.mem_available_bytes >= cfg_.mem_soft_release_bytes));
    flags_.memory_hard = latch_update(
        flags_.memory_hard,
        s.mem_available_pct <= cfg_.mem_hard_avail_pct ||
            (has_bytes && s.mem_available_bytes <= cfg_.mem_hard_avail_bytes),
        s.mem_available_pct >= cfg_.mem_hard_release_pct &&
            (!has_bytes || s.mem_available_bytes >= cfg_.mem_hard_release_bytes));

    // TestTimeScaling frame pressure (optional input).
    if (s.frame_scale_factor.has_value()) {
        const double scale = *s.frame_scale_factor;
        flags_.frame_soft = latch_update(flags_.frame_soft,
                                         scale >= cfg_.frame_soft_enter_scale,
                                         scale <= cfg_.frame_soft_release_scale);
        flags_.frame_hard = latch_update(flags_.frame_hard,
                                         scale >= cfg_.frame_hard_enter_scale,
                                         scale <= cfg_.frame_hard_release_scale);
    } else {
        flags_.frame_soft = false;
        flags_.frame_hard = false;
    }

    flags_.queue_soft = latch_update(flags_.queue_soft,
                                     s.queue_depth >= cfg_.queue_soft_enter,
                                     s.queue_depth <= cfg_.queue_soft_release);
    flags_.queue_hard = latch_update(flags_.queue_hard,
                                     s.queue_depth >= cfg_.queue_hard_enter,
                                     s.queue_depth <= cfg_.queue_hard_release);

    flags_.rpc_soft = latch_update(flags_.rpc_soft, s.pending_rpc >= cfg_.rpc_soft_enter,
                                   s.pending_rpc <= cfg_.rpc_soft_release);
    flags_.rpc_hard = latch_update(flags_.rpc_hard, s.pending_rpc >= cfg_.rpc_hard_enter,
                                   s.pending_rpc <= cfg_.rpc_hard_release);

    flags_.latency_soft = latch_update(flags_.latency_soft,
                                       s.recent_p99_latency_us >= cfg_.latency_soft_enter_us,
                                       s.recent_p99_latency_us <= cfg_.latency_soft_release_us);
    flags_.latency_hard = latch_update(flags_.latency_hard,
                                       s.recent_p99_latency_us >= cfg_.latency_hard_enter_us,
                                       s.recent_p99_latency_us <= cfg_.latency_hard_release_us);
}

Reason ResourceGovernor::hard_pressure_reason() const noexcept {
    if (flags_.thermal_hard) return Reason::ThermalPressure;
    if (flags_.memory_hard) return Reason::MemoryPressure;
    if (flags_.frame_hard) return Reason::FramePressure;
    if (flags_.queue_hard) return Reason::QueuePressure;
    if (flags_.rpc_hard) return Reason::RpcPressure;
    if (flags_.latency_hard) return Reason::LatencyPressure;
    return Reason::None;
}

Reason ResourceGovernor::soft_pressure_reason() const noexcept {
    if (flags_.thermal_soft) return Reason::ThermalPressure;
    if (flags_.memory_soft) return Reason::MemoryPressure;
    if (flags_.frame_soft) return Reason::FramePressure;
    if (flags_.queue_soft) return Reason::QueuePressure;
    if (flags_.rpc_soft) return Reason::RpcPressure;
    if (flags_.latency_soft) return Reason::LatencyPressure;
    return Reason::None;
}

bool ResourceGovernor::cooldown_elapsed(const CircuitBreaker& breaker,
                                        std::uint64_t now_ns) const noexcept {
    if (now_ns < breaker.opened_at_ns) {
        return false;  // Clock moved backwards: remain open (fail-closed).
    }
    return (now_ns - breaker.opened_at_ns) >= cfg_.circuit_cooldown_ns;
}

ResourceGovernor::BreakerView ResourceGovernor::breaker_view(const CircuitBreaker& breaker,
                                                             std::uint64_t now_ns) const noexcept {
    switch (breaker.state) {
        case CircuitState::Closed:
            return BreakerView::Ok;
        case CircuitState::Open:
            return cooldown_elapsed(breaker, now_ns) ? BreakerView::ReadyForProbe
                                                     : BreakerView::Blocked;
        case CircuitState::HalfOpen:
            return breaker.probe_in_flight ? BreakerView::Busy : BreakerView::ReadyForProbe;
    }
    return BreakerView::Blocked;
}

AdmissionDecision ResourceGovernor::evaluate(Lane lane, std::uint64_t now_ns) const noexcept {
    AdmissionDecision decision{};
    decision.lane = lane;

    if (!is_valid_lane(lane)) {
        decision.admission = Admission::Reject;
        decision.reason = Reason::InvalidLane;
        return decision;
    }

    // Interactive fast path: never deferred, throttled, or rejected.
    if (lane == Lane::Interactive) {
        decision.admission = Admission::Admit;
        decision.reason = Reason::FastPathInteractive;
        return decision;
    }

    auto fail_closed = [&](Reason reason) noexcept {
        decision.admission = (lane == Lane::Foreground) ? Admission::Defer : Admission::Reject;
        decision.reason = reason;
        decision.probe = false;
        return decision;
    };

    // Trust boundary: unknown, invalid, or stale pressure fails closed for
    // non-interactive lanes (Background/Maintenance rejected, Foreground
    // deferred).
    if (!has_snapshot_) {
        return fail_closed(Reason::PressureUnknown);
    }
    if (snap_status_ == SnapshotStatus::MarkedUnknown) {
        return fail_closed(Reason::PressureUnknown);
    }
    if (snap_status_ == SnapshotStatus::StructInvalid) {
        return fail_closed(Reason::InvalidSnapshot);
    }
    if (snapshot_.timestamp_ns > now_ns) {
        return fail_closed(Reason::PressureStale);
    }
    if (cfg_.stale_after_ns > 0 && (now_ns - snapshot_.timestamp_ns) > cfg_.stale_after_ns) {
        return fail_closed(Reason::PressureStale);
    }

    // Governance kill switch / lockdown.
    if (snapshot_.kill_switch || snapshot_.lockdown) {
        decision.admission = (lane == Lane::Foreground) ? Admission::Defer : Admission::Reject;
        decision.reason = Reason::KillSwitch;
        return decision;
    }

    // Circuit breakers (lane + global). Interactive already bypassed above.
    const std::size_t idx = lane_index(lane);
    const BreakerView lane_view = breaker_view(lane_breakers_[idx], now_ns);
    const BreakerView global_view = breaker_view(global_breaker_, now_ns);
    if (lane_view == BreakerView::Blocked || global_view == BreakerView::Blocked) {
        decision.admission = Admission::Defer;
        decision.reason = Reason::CircuitOpen;
        return decision;
    }
    if (lane_view == BreakerView::Busy || global_view == BreakerView::Busy) {
        decision.admission = Admission::Defer;
        decision.reason = Reason::CircuitHalfOpenBusy;
        return decision;
    }
    if (lane_view == BreakerView::ReadyForProbe || global_view == BreakerView::ReadyForProbe) {
        decision.admission = Admission::Admit;
        decision.reason = Reason::CircuitHalfOpenProbe;
        decision.probe = true;
        return decision;
    }

    // Pressure: hard => Reject Background/Maintenance, Defer Foreground.
    const Reason hard = hard_pressure_reason();
    if (hard != Reason::None) {
        decision.admission = (lane == Lane::Foreground) ? Admission::Defer : Admission::Reject;
        decision.reason = hard;
        return decision;
    }

    // Pressure: soft => Defer Background/Maintenance; Foreground may proceed.
    const Reason soft = soft_pressure_reason();
    if (soft != Reason::None && lane != Lane::Foreground) {
        decision.admission = Admission::Defer;
        decision.reason = soft;
        return decision;
    }

    // Compute slot budget (external leases + internal active tokens).
    const std::uint64_t external = snapshot_.active_leases;
    const std::uint64_t internal = stats_.total_active_leases;
    const std::uint64_t max_u64 = std::numeric_limits<std::uint64_t>::max();
    const std::uint64_t effective = (external > max_u64 - internal) ? max_u64 : external + internal;
    if (snapshot_.max_compute_slots == 0 || effective >= snapshot_.max_compute_slots) {
        decision.admission = Admission::Defer;
        decision.reason = Reason::SlotsExhausted;
        return decision;
    }

    // Optional idle-CPU gate for Maintenance only.
    if (lane == Lane::Maintenance && cfg_.maintenance_min_idle_cpu_ticks > 0 &&
        snapshot_.idle_cpu_ticks < cfg_.maintenance_min_idle_cpu_ticks) {
        decision.admission = Admission::Defer;
        decision.reason = Reason::IdleCpuUnavailable;
        return decision;
    }

    decision.admission = Admission::Admit;
    decision.reason = Reason::WithinBudget;
    return decision;
}

BudgetToken ResourceGovernor::acquire(Lane lane, std::uint64_t now_ns) noexcept {
    AdmissionDecision decision = evaluate(lane, now_ns);

    BudgetToken token;
    token.lane_ = lane;
    token.decision_ = decision;

    if (!is_valid_lane(lane)) {
        sat_inc(stats_.total_rejected);
        return token;
    }

    const std::size_t idx = lane_index(lane);
    if (decision.admission == Admission::Defer) {
        sat_inc(stats_.deferred[idx]);
        sat_inc(stats_.total_deferred);
        return token;
    }
    if (decision.admission == Admission::Reject) {
        sat_inc(stats_.rejected[idx]);
        sat_inc(stats_.total_rejected);
        return token;
    }

    last_now_ns_ = now_ns;

    bool probe_lane = false;
    bool probe_global = false;
    if (decision.probe) {
        if (lane != Lane::Interactive) {
            CircuitBreaker& lane_breaker = lane_breakers_[idx];
            if (lane_breaker.state == CircuitState::Open && cooldown_elapsed(lane_breaker, now_ns)) {
                lane_breaker.state = CircuitState::HalfOpen;
                lane_breaker.probe_in_flight = false;
            }
            if (lane_breaker.state == CircuitState::HalfOpen && !lane_breaker.probe_in_flight) {
                lane_breaker.probe_in_flight = true;
                probe_lane = true;
            }
            if (global_breaker_.state == CircuitState::Open &&
                cooldown_elapsed(global_breaker_, now_ns)) {
                global_breaker_.state = CircuitState::HalfOpen;
                global_breaker_.probe_in_flight = false;
            }
            if (global_breaker_.state == CircuitState::HalfOpen &&
                !global_breaker_.probe_in_flight) {
                global_breaker_.probe_in_flight = true;
                probe_global = true;
            }
        }
        token.probe_ = true;
        sat_inc(stats_.total_probes_started);
    }

    sat_inc(stats_.admitted[idx]);
    sat_inc(stats_.active_leases[idx]);
    sat_inc(stats_.total_active_leases);

    ++next_token_id_;
    if (next_token_id_ == 0) {
        ++next_token_id_;
    }

    token.gov_ = this;
    token.id_ = next_token_id_;
    token.acquired_ns_ = now_ns;
    token.active_ = true;
    token.probe_lane_ = probe_lane;
    token.probe_global_ = probe_global;
    token.over_budget_ = false;
    return token;
}

void ResourceGovernor::record_over_budget(CircuitBreaker& breaker, bool is_probe,
                                          std::uint32_t threshold, std::uint64_t now_ns) noexcept {
    if (is_probe) {
        breaker.state = CircuitState::Open;
        breaker.probe_in_flight = false;
        breaker.opened_at_ns = now_ns;
        breaker.consecutive_over_budget = threshold;
        return;
    }
    if (breaker.consecutive_over_budget < std::numeric_limits<std::uint32_t>::max()) {
        ++breaker.consecutive_over_budget;
    }
    if (breaker.state == CircuitState::Closed) {
        if (breaker.consecutive_over_budget >= threshold) {
            breaker.state = CircuitState::Open;
            breaker.opened_at_ns = now_ns;
            breaker.probe_in_flight = false;
        }
    } else if (breaker.state == CircuitState::HalfOpen && !breaker.probe_in_flight) {
        breaker.state = CircuitState::Open;
        breaker.opened_at_ns = now_ns;
        breaker.consecutive_over_budget = threshold;
        breaker.probe_in_flight = false;
    }
}

void ResourceGovernor::record_within_budget(CircuitBreaker& breaker, bool is_probe) noexcept {
    if (is_probe) {
        breaker.state = CircuitState::Closed;
        breaker.probe_in_flight = false;
        breaker.consecutive_over_budget = 0;
        breaker.opened_at_ns = 0;
        return;
    }
    if (breaker.state == CircuitState::Closed) {
        breaker.consecutive_over_budget = 0;
    } else if (breaker.state == CircuitState::HalfOpen) {
        if (!breaker.probe_in_flight) {
            breaker.state = CircuitState::Closed;
            breaker.consecutive_over_budget = 0;
            breaker.opened_at_ns = 0;
        } else {
            breaker.consecutive_over_budget = 0;
        }
    }
}

void ResourceGovernor::finish_token(Lane lane, bool probe_lane, bool probe_global,
                                    std::uint64_t now_ns, bool over_budget) noexcept {
    if (!is_valid_lane(lane)) {
        return;
    }
    const std::size_t idx = lane_index(lane);

    if (stats_.active_leases[idx] > 0) {
        --stats_.active_leases[idx];
    }
    if (stats_.total_active_leases > 0) {
        --stats_.total_active_leases;
    }
    sat_inc(stats_.completed[idx]);
    if (over_budget) {
        sat_inc(stats_.over_budget[idx]);
    }

    if (probe_lane || probe_global) {
        if (over_budget) {
            sat_inc(stats_.total_probe_failures);
        } else {
            sat_inc(stats_.total_probe_successes);
        }
    }

    // Interactive leases are accounted for slots/metrics only; they never feed
    // breaker streaks (Interactive is never throttled).
    if (lane == Lane::Interactive) {
        return;
    }

    CircuitBreaker& lane_breaker = lane_breakers_[idx];
    if (over_budget) {
        record_over_budget(lane_breaker, probe_lane, cfg_.lane_over_budget_threshold, now_ns);
        record_over_budget(global_breaker_, probe_global, cfg_.global_over_budget_threshold,
                           now_ns);
    } else {
        record_within_budget(lane_breaker, probe_lane);
        record_within_budget(global_breaker_, probe_global);
    }
}

CircuitSnapshot ResourceGovernor::circuit(Lane lane) const noexcept {
    if (!is_valid_lane(lane)) {
        return CircuitSnapshot{};
    }
    const CircuitBreaker& breaker = lane_breakers_[lane_index(lane)];
    return CircuitSnapshot{breaker.state, breaker.consecutive_over_budget, breaker.opened_at_ns,
                           breaker.probe_in_flight};
}

CircuitSnapshot ResourceGovernor::global_circuit() const noexcept {
    return CircuitSnapshot{global_breaker_.state, global_breaker_.consecutive_over_budget,
                           global_breaker_.opened_at_ns, global_breaker_.probe_in_flight};
}

// ---------------------------------------------------------------------------
// BudgetToken / OperationGuard (RAII)
// ---------------------------------------------------------------------------

BudgetToken::~BudgetToken() noexcept {
    release();
}

BudgetToken::BudgetToken(BudgetToken&& other) noexcept
    : gov_(other.gov_),
      lane_(other.lane_),
      id_(other.id_),
      acquired_ns_(other.acquired_ns_),
      decision_(other.decision_),
      active_(other.active_),
      probe_(other.probe_),
      probe_lane_(other.probe_lane_),
      probe_global_(other.probe_global_),
      over_budget_(other.over_budget_) {
    other.gov_ = nullptr;
    other.active_ = false;
}

BudgetToken& BudgetToken::operator=(BudgetToken&& other) noexcept {
    if (this == &other) {
        return *this;
    }
    release();
    gov_ = other.gov_;
    lane_ = other.lane_;
    id_ = other.id_;
    acquired_ns_ = other.acquired_ns_;
    decision_ = other.decision_;
    active_ = other.active_;
    probe_ = other.probe_;
    probe_lane_ = other.probe_lane_;
    probe_global_ = other.probe_global_;
    over_budget_ = other.over_budget_;
    other.gov_ = nullptr;
    other.active_ = false;
    return *this;
}

void BudgetToken::finish(std::uint64_t now_ns, bool over_budget) noexcept {
    if (!active_ || gov_ == nullptr) {
        return;
    }
    const bool effective_over_budget = over_budget || over_budget_;
    ResourceGovernor* governor = gov_;
    active_ = false;
    gov_ = nullptr;
    governor->finish_token(lane_, probe_lane_, probe_global_, now_ns, effective_over_budget);
}

void BudgetToken::release() noexcept {
    if (!active_ || gov_ == nullptr) {
        return;
    }
    ResourceGovernor* governor = gov_;
    // An unfinished probe is treated as a failed probe (fail-closed).
    const bool effective_over_budget = over_budget_ || probe_;
    const std::uint64_t now_ns = governor->last_now_ns_;
    active_ = false;
    gov_ = nullptr;
    governor->finish_token(lane_, probe_lane_, probe_global_, now_ns, effective_over_budget);
}

// ---------------------------------------------------------------------------
// Naming helpers (static literals; no allocation)
// ---------------------------------------------------------------------------

const char* lane_name(Lane lane) noexcept {
    switch (lane) {
        case Lane::Interactive:
            return "Interactive";
        case Lane::Foreground:
            return "Foreground";
        case Lane::Background:
            return "Background";
        case Lane::Maintenance:
            return "Maintenance";
    }
    return "Invalid";
}

const char* admission_name(Admission admission) noexcept {
    switch (admission) {
        case Admission::Admit:
            return "Admit";
        case Admission::Defer:
            return "Defer";
        case Admission::Reject:
            return "Reject";
    }
    return "Unknown";
}

const char* reason_name(Reason reason) noexcept {
    switch (reason) {
        case Reason::None:
            return "None";
        case Reason::FastPathInteractive:
            return "FastPathInteractive";
        case Reason::WithinBudget:
            return "WithinBudget";
        case Reason::ThermalPressure:
            return "ThermalPressure";
        case Reason::MemoryPressure:
            return "MemoryPressure";
        case Reason::FramePressure:
            return "FramePressure";
        case Reason::QueuePressure:
            return "QueuePressure";
        case Reason::RpcPressure:
            return "RpcPressure";
        case Reason::LatencyPressure:
            return "LatencyPressure";
        case Reason::SlotsExhausted:
            return "SlotsExhausted";
        case Reason::IdleCpuUnavailable:
            return "IdleCpuUnavailable";
        case Reason::CircuitOpen:
            return "CircuitOpen";
        case Reason::CircuitHalfOpenProbe:
            return "CircuitHalfOpenProbe";
        case Reason::CircuitHalfOpenBusy:
            return "CircuitHalfOpenBusy";
        case Reason::KillSwitch:
            return "KillSwitch";
        case Reason::PressureUnknown:
            return "PressureUnknown";
        case Reason::PressureStale:
            return "PressureStale";
        case Reason::InvalidSnapshot:
            return "InvalidSnapshot";
        case Reason::InvalidLane:
            return "InvalidLane";
    }
    return "Unknown";
}

const char* circuit_state_name(CircuitState state) noexcept {
    switch (state) {
        case CircuitState::Closed:
            return "Closed";
        case CircuitState::Open:
            return "Open";
        case CircuitState::HalfOpen:
            return "HalfOpen";
    }
    return "Unknown";
}

}  // namespace wright::governance
