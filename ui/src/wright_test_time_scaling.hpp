#pragma once

// Wright MDE Test-Time Scaling (TTS) budget controller.
//
// Deterministic, allocation-free after initialization, timer-free per-frame
// budget pressure controller adapted from Manta-Ray's TestTimeScaling model
// for the Wright MDE runtime.
//
// Behavior contract:
//   - Target frame budget is derived from a refresh rate (Hz) or supplied
//     explicitly in milliseconds. Invalid targets fall back to 60 Hz.
//   - Frame durations are kept in a fixed-capacity ring (kHistoryCapacity).
//     Pressure is derived from the mean of the newest min(history_count,
//     kSampleWindow) samples:
//         ratio  = mean_frame_ms / target_frame_ms
//         target = clamp(max(0, ratio - 1) * pressure_gain, 0, max_pressure)
//         pressure = clamp(pressure * (1 - alpha) + target * alpha,
//                          0, max_pressure)
//   - Hysteresis deadband:
//         pressure > high_threshold -> scale -= scale_down_step
//         pressure < low_threshold  -> scale += scale_up_step
//         otherwise                 -> scale is held exactly
//     The global budget scale is always clamped to [0.1, 1.0].
//   - Per-subsystem effective budget:
//         effective_scale = max(global_scale, subsystem.floor_scale)
//         effective_budget_ms = base_budget_ms * effective_scale
//     Default priority floors:
//         Background  -> 0.10 (fully scalable)
//         Normal      -> 0.25
//         Interactive -> 1.00 (protected lane: never scaled below base)
//         Critical    -> 1.00 (protected lane: never scaled below base)
//     An explicit floor_scale in [0.1, 1.0] may be passed at registration;
//     non-finite or negative values select the priority default.
//   - can_afford(id, estimated_ms) admits work when
//         estimated_ms <= effective_budget_ms * 0.8 (headroom factor).
//     Unknown ids and non-finite/negative estimates fail closed (false).
//   - Invalid frame/time inputs (NaN, infinities, negatives) are ignored and
//     counted in invalid_inputs; excessively large finite inputs are clamped
//     explicitly (kMaxFrameMs / kMaxActualMs). No state changes occur for
//     ignored inputs.
//   - reset() clears runtime state (pressure, scale, history, counters) while
//     preserving registered subsystems and the sanitized configuration.
//   - No heap allocation occurs anywhere in this class; names are stored in
//     fixed char arrays. No clocks or timers are used.

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace wright::governance {

class TestTimeScaling {
public:
    enum class Priority : std::uint8_t {
        Background = 0,
        Normal = 1,
        Interactive = 2,
        Critical = 3,
    };

    static constexpr std::size_t kMaxSubsystems = 32;
    static constexpr std::size_t kHistoryCapacity = 128;
    static constexpr std::size_t kSampleWindow = 30;
    static constexpr std::size_t kMaxNameLength = 31;

    static constexpr double kMinScale = 0.1;
    static constexpr double kMaxScale = 1.0;
    static constexpr double kDefaultTargetFrameMs = 1000.0 / 60.0;
    static constexpr double kMinTargetFrameMs = 0.1;
    static constexpr double kMaxTargetFrameMs = 10000.0;
    static constexpr double kMaxFrameMs = 10000.0;
    static constexpr double kMaxActualMs = 10000.0;
    static constexpr double kMinBudgetMs = 0.001;
    static constexpr double kMaxBudgetMs = 1000000.0;
    static constexpr double kAffordHeadroom = 0.8;

    // Sentinel selecting the default floor for the subsystem priority.
    static constexpr double kDefaultFloor = -1.0;

    struct Config {
        double target_frame_ms = kDefaultTargetFrameMs;
        double pressure_alpha = 0.1;
        double pressure_gain = 2.0;
        double max_pressure = 4.0;
        double high_threshold = 0.5;
        double low_threshold = 0.15;
        double scale_down_step = 0.05;
        double scale_up_step = 0.02;
        double actual_time_alpha = 0.1;
    };

    struct SubsystemSnapshot {
        std::array<char, kMaxNameLength + 1> name{};
        int priority = 0;
        double base_budget_ms = 0.0;
        double floor_scale = 0.0;
        double effective_scale = 0.0;
        double effective_budget_ms = 0.0;
        double actual_time_ms = 0.0;
        std::uint32_t over_budget_count = 0;
        std::uint32_t consecutive_over_budget = 0;
        std::uint32_t denial_count = 0;
    };

    struct Snapshot {
        Config config{};
        double pressure = 0.0;
        double budget_scale = kMaxScale;
        double last_frame_ms = 0.0;
        double last_mean_frame_ms = 0.0;
        std::uint64_t frames_observed = 0;
        std::uint64_t invalid_inputs = 0;
        std::uint64_t afford_checks = 0;
        std::uint64_t afford_denials = 0;
        std::size_t history_count = 0;
        // Index of the next ring slot to write; oldest sample when full.
        std::size_t history_head = 0;
        std::array<double, kHistoryCapacity> frame_history{};
        std::size_t subsystem_count = 0;
        std::array<SubsystemSnapshot, kMaxSubsystems> subsystems{};
    };

    TestTimeScaling();
    explicit TestTimeScaling(double target_frame_ms);
    explicit TestTimeScaling(const Config& config);

    // 1000.0 / refresh_hz clamped to [kMinTargetFrameMs, kMaxTargetFrameMs];
    // non-finite or non-positive refresh rates return kDefaultTargetFrameMs.
    static double frame_ms_for_refresh_hz(double refresh_hz);
    static TestTimeScaling from_refresh_hz(double refresh_hz);
    static TestTimeScaling from_refresh_hz(double refresh_hz,
                                           const Config& base_config);

    // Returns the subsystem id [0, subsystem_count) or -1 if rejected:
    // empty/overlong/duplicate name, non-finite/non-positive base budget,
    // or capacity exhausted. Names longer than kMaxNameLength are rejected.
    // priority int overload clamps to [0, 3].
    int register_subsystem(std::string_view name, double base_budget_ms,
                           Priority priority,
                           double floor_scale = kDefaultFloor);
    int register_subsystem(std::string_view name, double base_budget_ms,
                           int priority, double floor_scale = kDefaultFloor);

    int find_subsystem(std::string_view name) const;
    int subsystem_count() const;

    // Feeds one frame duration (ms), updates pressure with EMA and applies
    // hysteresis to the global budget scale. Returns the current scale.
    double update_pressure(double frame_ms);

    // Checks whether estimated_ms fits inside 0.8 * effective budget.
    // Mutates afford_checks/afford_denials/invalid_inputs/denial_count.
    bool can_afford(int subsystem_id, double estimated_ms);

    // Records observed work time for a subsystem. Over-budget is strictly
    // actual_ms > effective_budget_ms.
    void record_time(int subsystem_id, double actual_ms);

    double scale() const;
    double pressure() const;
    double target_frame_ms() const;
    const Config& config() const;

    double subsystem_budget_ms(int subsystem_id) const;
    double subsystem_scale(int subsystem_id) const;
    double subsystem_actual_time_ms(int subsystem_id) const;
    std::uint32_t subsystem_over_budget_count(int subsystem_id) const;

    // Resets runtime state; registrations and config are preserved.
    void reset();

    // Deterministic copy of all controller state.
    Snapshot snapshot() const;

    static double default_floor_for_priority(Priority priority);
    static const char* priority_name(Priority priority);

private:
    struct Subsystem {
        std::array<char, kMaxNameLength + 1> name{};
        double base_budget_ms = 0.0;
        double floor_scale = 0.0;
        double effective_budget_ms = 0.0;
        double actual_time_ms = 0.0;
        Priority priority = Priority::Normal;
        std::uint32_t over_budget_count = 0;
        std::uint32_t consecutive_over_budget = 0;
        std::uint32_t denial_count = 0;
    };

    static Config sanitize_config(Config config);
    static Config target_config(double target_frame_ms);
    static void saturating_increment(std::uint32_t& value);

    double effective_scale_for(const Subsystem& subsystem) const;
    double compute_mean_window() const;
    void refresh_subsystem_budgets();

    Config config_{};
    double pressure_ = 0.0;
    double budget_scale_ = kMaxScale;
    double last_frame_ms_ = 0.0;
    double last_mean_frame_ms_ = 0.0;
    std::uint64_t frames_observed_ = 0;
    std::uint64_t invalid_inputs_ = 0;
    std::uint64_t afford_checks_ = 0;
    std::uint64_t afford_denials_ = 0;

    std::array<double, kHistoryCapacity> history_{};
    std::size_t history_head_ = 0;  // next write slot
    std::size_t history_count_ = 0;

    std::array<Subsystem, kMaxSubsystems> subsystems_{};
    std::size_t subsystem_count_ = 0;
};

using TtsPriority = TestTimeScaling::Priority;
using TtsConfig = TestTimeScaling::Config;
using TtsSnapshot = TestTimeScaling::Snapshot;

}  // namespace wright::governance
