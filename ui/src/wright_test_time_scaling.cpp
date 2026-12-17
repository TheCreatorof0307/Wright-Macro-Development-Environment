#include "wright_test_time_scaling.hpp"

#include <algorithm>
#include <cmath>
#include <limits>

namespace wright::governance {
namespace {

constexpr double kDefaultPressureAlpha = 0.1;
constexpr double kDefaultPressureGain = 2.0;
constexpr double kDefaultMaxPressure = 4.0;
constexpr double kDefaultHighThreshold = 0.5;
constexpr double kDefaultLowThreshold = 0.15;
constexpr double kDefaultScaleDownStep = 0.05;
constexpr double kDefaultScaleUpStep = 0.02;
constexpr double kDefaultActualTimeAlpha = 0.1;

bool is_finite_positive(double value) {
    return std::isfinite(value) && value > 0.0;
}

double sanitize_unit_alpha(double value, double fallback) {
    if (!std::isfinite(value) || value <= 0.0 || value > 1.0) {
        return fallback;
    }
    return value;
}

}  // namespace

TestTimeScaling::TestTimeScaling() : TestTimeScaling(Config{}) {}

TestTimeScaling::TestTimeScaling(double target_frame_ms)
    : TestTimeScaling(target_config(target_frame_ms)) {}

TestTimeScaling::TestTimeScaling(const Config& config)
    : config_(sanitize_config(config)) {}

// static
TestTimeScaling::Config TestTimeScaling::target_config(double target_frame_ms) {
    Config config;
    config.target_frame_ms = target_frame_ms;
    return config;
}

// static
TestTimeScaling::Config TestTimeScaling::sanitize_config(Config config) {
    Config out;

    if (is_finite_positive(config.target_frame_ms)) {
        out.target_frame_ms = std::clamp(
            config.target_frame_ms, kMinTargetFrameMs, kMaxTargetFrameMs);
    } else {
        out.target_frame_ms = kDefaultTargetFrameMs;
    }

    out.pressure_alpha =
        sanitize_unit_alpha(config.pressure_alpha, kDefaultPressureAlpha);

    if (std::isfinite(config.pressure_gain) && config.pressure_gain >= 0.0) {
        out.pressure_gain = std::clamp(config.pressure_gain, 0.0, 100.0);
    } else {
        out.pressure_gain = kDefaultPressureGain;
    }

    if (is_finite_positive(config.max_pressure)) {
        out.max_pressure = std::clamp(config.max_pressure, 0.1, 1000.0);
    } else {
        out.max_pressure = kDefaultMaxPressure;
    }

    double high = (std::isfinite(config.high_threshold) &&
                   config.high_threshold >= 0.0)
                      ? config.high_threshold
                      : kDefaultHighThreshold;
    double low = (std::isfinite(config.low_threshold) &&
                  config.low_threshold >= 0.0)
                     ? config.low_threshold
                     : kDefaultLowThreshold;
    high = std::clamp(high, 0.0, out.max_pressure);
    low = std::clamp(low, 0.0, out.max_pressure);
    if (!(high > low)) {
        // Rebuild a proportional deadband inside [0, max_pressure].
        low = std::min(kDefaultLowThreshold, out.max_pressure * 0.25);
        high = std::min(kDefaultHighThreshold, out.max_pressure * 0.75);
        if (!(high > low)) {
            low = 0.0;
            high = out.max_pressure;
        }
    }
    out.high_threshold = high;
    out.low_threshold = low;

    if (is_finite_positive(config.scale_down_step)) {
        out.scale_down_step =
            std::clamp(config.scale_down_step, 1e-6, 1.0);
    } else {
        out.scale_down_step = kDefaultScaleDownStep;
    }

    if (is_finite_positive(config.scale_up_step)) {
        out.scale_up_step = std::clamp(config.scale_up_step, 1e-6, 1.0);
    } else {
        out.scale_up_step = kDefaultScaleUpStep;
    }

    out.actual_time_alpha =
        sanitize_unit_alpha(config.actual_time_alpha, kDefaultActualTimeAlpha);

    return out;
}

// static
double TestTimeScaling::frame_ms_for_refresh_hz(double refresh_hz) {
    if (!std::isfinite(refresh_hz) || refresh_hz <= 0.0) {
        return kDefaultTargetFrameMs;
    }
    const double frame_ms = 1000.0 / refresh_hz;
    if (!std::isfinite(frame_ms) || frame_ms <= 0.0) {
        return kDefaultTargetFrameMs;
    }
    return std::clamp(frame_ms, kMinTargetFrameMs, kMaxTargetFrameMs);
}

// static
TestTimeScaling TestTimeScaling::from_refresh_hz(double refresh_hz) {
    Config config;
    config.target_frame_ms = frame_ms_for_refresh_hz(refresh_hz);
    return TestTimeScaling(config);
}

// static
TestTimeScaling TestTimeScaling::from_refresh_hz(double refresh_hz,
                                                 const Config& base_config) {
    Config config = base_config;
    if (std::isfinite(refresh_hz) && refresh_hz > 0.0) {
        config.target_frame_ms = frame_ms_for_refresh_hz(refresh_hz);
    }
    return TestTimeScaling(config);
}

// static
double TestTimeScaling::default_floor_for_priority(Priority priority) {
    switch (priority) {
        case Priority::Background:
            return kMinScale;
        case Priority::Normal:
            return 0.25;
        case Priority::Interactive:
            return kMaxScale;
        case Priority::Critical:
            return kMaxScale;
    }
    return 0.25;
}

// static
const char* TestTimeScaling::priority_name(Priority priority) {
    switch (priority) {
        case Priority::Background:
            return "background";
        case Priority::Normal:
            return "normal";
        case Priority::Interactive:
            return "interactive";
        case Priority::Critical:
            return "critical";
    }
    return "unknown";
}

// static
void TestTimeScaling::saturating_increment(std::uint32_t& value) {
    if (value != std::numeric_limits<std::uint32_t>::max()) {
        ++value;
    }
}

int TestTimeScaling::register_subsystem(std::string_view name,
                                        double base_budget_ms,
                                        Priority priority,
                                        double floor_scale) {
    if (subsystem_count_ >= kMaxSubsystems) {
        return -1;
    }
    if (name.empty() || name.size() > kMaxNameLength) {
        return -1;
    }
    for (const char ch : name) {
        if (ch == '\0') {
            return -1;
        }
    }
    if (!is_finite_positive(base_budget_ms)) {
        return -1;
    }
    for (std::size_t i = 0; i < subsystem_count_; ++i) {
        if (std::string_view(subsystems_[i].name.data()) == name) {
            return -1;
        }
    }

    Subsystem& subsystem = subsystems_[subsystem_count_];
    subsystem = Subsystem{};
    for (std::size_t i = 0; i < name.size(); ++i) {
        subsystem.name[i] = name[i];
    }
    subsystem.name[name.size()] = '\0';

    subsystem.base_budget_ms =
        std::clamp(base_budget_ms, kMinBudgetMs, kMaxBudgetMs);
    subsystem.priority = priority;

    if (std::isfinite(floor_scale) && floor_scale >= 0.0) {
        subsystem.floor_scale = std::clamp(floor_scale, kMinScale, kMaxScale);
    } else {
        subsystem.floor_scale = default_floor_for_priority(priority);
    }

    const double effective_scale = effective_scale_for(subsystem);
    subsystem.effective_budget_ms = subsystem.base_budget_ms * effective_scale;

    const int id = static_cast<int>(subsystem_count_);
    ++subsystem_count_;
    return id;
}

int TestTimeScaling::register_subsystem(std::string_view name,
                                        double base_budget_ms, int priority,
                                        double floor_scale) {
    const int clamped = priority < 0 ? 0 : (priority > 3 ? 3 : priority);
    return register_subsystem(name, base_budget_ms,
                              static_cast<Priority>(clamped), floor_scale);
}

int TestTimeScaling::find_subsystem(std::string_view name) const {
    for (std::size_t i = 0; i < subsystem_count_; ++i) {
        if (std::string_view(subsystems_[i].name.data()) == name) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

int TestTimeScaling::subsystem_count() const {
    return static_cast<int>(subsystem_count_);
}

double TestTimeScaling::effective_scale_for(
    const Subsystem& subsystem) const {
    return std::max(budget_scale_, subsystem.floor_scale);
}

double TestTimeScaling::compute_mean_window() const {
    const std::size_t samples =
        std::min(history_count_, kSampleWindow);
    if (samples == 0) {
        return 0.0;
    }
    double sum = 0.0;
    for (std::size_t i = 0; i < samples; ++i) {
        const std::size_t index =
            (history_head_ + kHistoryCapacity - 1 - i) % kHistoryCapacity;
        sum += history_[index];
    }
    return sum / static_cast<double>(samples);
}

void TestTimeScaling::refresh_subsystem_budgets() {
    for (std::size_t i = 0; i < subsystem_count_; ++i) {
        Subsystem& subsystem = subsystems_[i];
        subsystem.effective_budget_ms =
            subsystem.base_budget_ms * effective_scale_for(subsystem);
    }
}

double TestTimeScaling::update_pressure(double frame_ms) {
    if (!std::isfinite(frame_ms) || frame_ms < 0.0) {
        ++invalid_inputs_;
        return budget_scale_;
    }

    const double clamped = std::clamp(frame_ms, 0.0, kMaxFrameMs);
    history_[history_head_] = clamped;
    history_head_ = (history_head_ + 1) % kHistoryCapacity;
    if (history_count_ < kHistoryCapacity) {
        ++history_count_;
    }
    ++frames_observed_;
    last_frame_ms_ = clamped;

    const double mean = compute_mean_window();
    last_mean_frame_ms_ = mean;

    const double ratio = mean / config_.target_frame_ms;
    double target = 0.0;
    if (ratio > 1.0) {
        target = std::min((ratio - 1.0) * config_.pressure_gain,
                          config_.max_pressure);
    }

    const double alpha = config_.pressure_alpha;
    pressure_ = pressure_ * (1.0 - alpha) + target * alpha;
    pressure_ = std::clamp(pressure_, 0.0, config_.max_pressure);

    if (pressure_ > config_.high_threshold) {
        budget_scale_ =
            std::max(kMinScale, budget_scale_ - config_.scale_down_step);
    } else if (pressure_ < config_.low_threshold) {
        budget_scale_ =
            std::min(kMaxScale, budget_scale_ + config_.scale_up_step);
    }

    refresh_subsystem_budgets();
    return budget_scale_;
}

bool TestTimeScaling::can_afford(int subsystem_id, double estimated_ms) {
    ++afford_checks_;

    if (subsystem_id < 0 ||
        static_cast<std::size_t>(subsystem_id) >= subsystem_count_) {
        ++invalid_inputs_;
        ++afford_denials_;
        return false;
    }

    Subsystem& subsystem = subsystems_[static_cast<std::size_t>(subsystem_id)];

    if (!std::isfinite(estimated_ms) || estimated_ms < 0.0) {
        ++invalid_inputs_;
        ++afford_denials_;
        saturating_increment(subsystem.denial_count);
        return false;
    }

    const double limit = subsystem.effective_budget_ms * kAffordHeadroom;
    if (estimated_ms <= limit) {
        return true;
    }

    ++afford_denials_;
    saturating_increment(subsystem.denial_count);
    return false;
}

void TestTimeScaling::record_time(int subsystem_id, double actual_ms) {
    if (subsystem_id < 0 ||
        static_cast<std::size_t>(subsystem_id) >= subsystem_count_) {
        ++invalid_inputs_;
        return;
    }
    if (!std::isfinite(actual_ms) || actual_ms < 0.0) {
        ++invalid_inputs_;
        return;
    }

    Subsystem& subsystem = subsystems_[static_cast<std::size_t>(subsystem_id)];
    const bool over_budget = actual_ms > subsystem.effective_budget_ms;
    const double clamped = std::min(actual_ms, kMaxActualMs);
    const double alpha = config_.actual_time_alpha;
    subsystem.actual_time_ms =
        std::clamp(subsystem.actual_time_ms * (1.0 - alpha) + clamped * alpha,
                   0.0, kMaxActualMs);

    if (over_budget) {
        saturating_increment(subsystem.over_budget_count);
        saturating_increment(subsystem.consecutive_over_budget);
    } else if (subsystem.consecutive_over_budget > 0) {
        --subsystem.consecutive_over_budget;
    }
}

double TestTimeScaling::scale() const {
    return budget_scale_;
}

double TestTimeScaling::pressure() const {
    return pressure_;
}

double TestTimeScaling::target_frame_ms() const {
    return config_.target_frame_ms;
}

const TestTimeScaling::Config& TestTimeScaling::config() const {
    return config_;
}

double TestTimeScaling::subsystem_budget_ms(int subsystem_id) const {
    if (subsystem_id < 0 ||
        static_cast<std::size_t>(subsystem_id) >= subsystem_count_) {
        return 0.0;
    }
    return subsystems_[static_cast<std::size_t>(subsystem_id)]
        .effective_budget_ms;
}

double TestTimeScaling::subsystem_scale(int subsystem_id) const {
    if (subsystem_id < 0 ||
        static_cast<std::size_t>(subsystem_id) >= subsystem_count_) {
        return 0.0;
    }
    return effective_scale_for(
        subsystems_[static_cast<std::size_t>(subsystem_id)]);
}

double TestTimeScaling::subsystem_actual_time_ms(int subsystem_id) const {
    if (subsystem_id < 0 ||
        static_cast<std::size_t>(subsystem_id) >= subsystem_count_) {
        return 0.0;
    }
    return subsystems_[static_cast<std::size_t>(subsystem_id)].actual_time_ms;
}

std::uint32_t TestTimeScaling::subsystem_over_budget_count(
    int subsystem_id) const {
    if (subsystem_id < 0 ||
        static_cast<std::size_t>(subsystem_id) >= subsystem_count_) {
        return 0;
    }
    return subsystems_[static_cast<std::size_t>(subsystem_id)]
        .over_budget_count;
}

void TestTimeScaling::reset() {
    pressure_ = 0.0;
    budget_scale_ = kMaxScale;
    last_frame_ms_ = 0.0;
    last_mean_frame_ms_ = 0.0;
    frames_observed_ = 0;
    invalid_inputs_ = 0;
    afford_checks_ = 0;
    afford_denials_ = 0;
    history_.fill(0.0);
    history_head_ = 0;
    history_count_ = 0;

    for (std::size_t i = 0; i < subsystem_count_; ++i) {
        Subsystem& subsystem = subsystems_[i];
        subsystem.actual_time_ms = 0.0;
        subsystem.over_budget_count = 0;
        subsystem.consecutive_over_budget = 0;
        subsystem.denial_count = 0;
    }
    refresh_subsystem_budgets();
}

TestTimeScaling::Snapshot TestTimeScaling::snapshot() const {
    Snapshot snap{};
    snap.config = config_;
    snap.pressure = pressure_;
    snap.budget_scale = budget_scale_;
    snap.last_frame_ms = last_frame_ms_;
    snap.last_mean_frame_ms = last_mean_frame_ms_;
    snap.frames_observed = frames_observed_;
    snap.invalid_inputs = invalid_inputs_;
    snap.afford_checks = afford_checks_;
    snap.afford_denials = afford_denials_;
    snap.history_count = history_count_;
    snap.history_head = history_head_;
    snap.frame_history = history_;
    snap.subsystem_count = subsystem_count_;

    for (std::size_t i = 0; i < subsystem_count_; ++i) {
        const Subsystem& src = subsystems_[i];
        SubsystemSnapshot& dst = snap.subsystems[i];
        dst.name = src.name;
        dst.priority = static_cast<int>(src.priority);
        dst.base_budget_ms = src.base_budget_ms;
        dst.floor_scale = src.floor_scale;
        dst.effective_scale = effective_scale_for(src);
        dst.effective_budget_ms = src.effective_budget_ms;
        dst.actual_time_ms = src.actual_time_ms;
        dst.over_budget_count = src.over_budget_count;
        dst.consecutive_over_budget = src.consecutive_over_budget;
        dst.denial_count = src.denial_count;
    }
    return snap;
}

}  // namespace wright::governance
