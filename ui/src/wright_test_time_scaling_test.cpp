#include "wright_test_time_scaling.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>

namespace {

using wright::governance::TestTimeScaling;

int g_checks = 0;
int g_failures = 0;

void check(bool condition, const char* expr, const char* file, int line) {
    ++g_checks;
    if (!condition) {
        ++g_failures;
        std::cerr << "FAIL " << file << ":" << line << ": " << expr << "\n";
    }
}

void check_near(double actual, double expected, double eps, const char* file,
                int line) {
    ++g_checks;
    if (!(std::fabs(actual - expected) <= eps)) {
        ++g_failures;
        std::cerr << "FAIL " << file << ":" << line << ": expected "
                  << expected << " got " << actual << " (eps " << eps << ")\n";
    }
}

#define CHECK(cond) check((cond), #cond, __FILE__, __LINE__)
#define CHECK_NEAR(actual, expected, eps) \
    check_near((actual), (expected), (eps), __FILE__, __LINE__)

static_assert(TestTimeScaling::kMaxSubsystems == 32);
static_assert(TestTimeScaling::kHistoryCapacity == 128);
static_assert(TestTimeScaling::kMinScale == 0.1);
static_assert(TestTimeScaling::kMaxScale == 1.0);

bool same_config(const TestTimeScaling::Config& a,
                 const TestTimeScaling::Config& b) {
    return a.target_frame_ms == b.target_frame_ms &&
           a.pressure_alpha == b.pressure_alpha &&
           a.pressure_gain == b.pressure_gain &&
           a.max_pressure == b.max_pressure &&
           a.high_threshold == b.high_threshold &&
           a.low_threshold == b.low_threshold &&
           a.scale_down_step == b.scale_down_step &&
           a.scale_up_step == b.scale_up_step &&
           a.actual_time_alpha == b.actual_time_alpha;
}

bool same_snapshot(const TestTimeScaling::Snapshot& a,
                   const TestTimeScaling::Snapshot& b) {
    if (!same_config(a.config, b.config) || a.pressure != b.pressure ||
        a.budget_scale != b.budget_scale ||
        a.last_frame_ms != b.last_frame_ms ||
        a.last_mean_frame_ms != b.last_mean_frame_ms ||
        a.frames_observed != b.frames_observed ||
        a.invalid_inputs != b.invalid_inputs ||
        a.afford_checks != b.afford_checks ||
        a.afford_denials != b.afford_denials ||
        a.history_count != b.history_count ||
        a.history_head != b.history_head ||
        a.frame_history != b.frame_history ||
        a.subsystem_count != b.subsystem_count) {
        return false;
    }
    for (std::size_t i = 0; i < TestTimeScaling::kMaxSubsystems; ++i) {
        const auto& sa = a.subsystems[i];
        const auto& sb = b.subsystems[i];
        if (sa.name != sb.name || sa.priority != sb.priority ||
            sa.base_budget_ms != sb.base_budget_ms ||
            sa.floor_scale != sb.floor_scale ||
            sa.effective_scale != sb.effective_scale ||
            sa.effective_budget_ms != sb.effective_budget_ms ||
            sa.actual_time_ms != sb.actual_time_ms ||
            sa.over_budget_count != sb.over_budget_count ||
            sa.consecutive_over_budget != sb.consecutive_over_budget ||
            sa.denial_count != sb.denial_count) {
            return false;
        }
    }
    return true;
}

void test_target_refresh_calculation() {
    CHECK_NEAR(TestTimeScaling::frame_ms_for_refresh_hz(60.0),
               1000.0 / 60.0, 1e-12);
    CHECK_NEAR(TestTimeScaling::frame_ms_for_refresh_hz(120.0),
               1000.0 / 120.0, 1e-12);
    CHECK_NEAR(TestTimeScaling::frame_ms_for_refresh_hz(144.0),
               1000.0 / 144.0, 1e-12);

    CHECK(TestTimeScaling::frame_ms_for_refresh_hz(0.0) ==
          TestTimeScaling::kDefaultTargetFrameMs);
    CHECK(TestTimeScaling::frame_ms_for_refresh_hz(-60.0) ==
          TestTimeScaling::kDefaultTargetFrameMs);
    CHECK(TestTimeScaling::frame_ms_for_refresh_hz(
              std::numeric_limits<double>::quiet_NaN()) ==
          TestTimeScaling::kDefaultTargetFrameMs);
    CHECK(TestTimeScaling::frame_ms_for_refresh_hz(
              std::numeric_limits<double>::infinity()) ==
          TestTimeScaling::kDefaultTargetFrameMs);

    CHECK(TestTimeScaling::frame_ms_for_refresh_hz(1e9) ==
          TestTimeScaling::kMinTargetFrameMs);
    CHECK(TestTimeScaling::frame_ms_for_refresh_hz(1e-9) ==
          TestTimeScaling::kMaxTargetFrameMs);

    TestTimeScaling default_tts;
    CHECK(default_tts.target_frame_ms() ==
          TestTimeScaling::kDefaultTargetFrameMs);
    CHECK(default_tts.scale() == 1.0);
    CHECK(default_tts.pressure() == 0.0);

    TestTimeScaling t60 = TestTimeScaling::from_refresh_hz(60.0);
    CHECK_NEAR(t60.target_frame_ms(), 1000.0 / 60.0, 1e-12);

    TestTimeScaling t120 = TestTimeScaling::from_refresh_hz(120.0);
    CHECK_NEAR(t120.target_frame_ms(), 8.333333333333334, 1e-12);

    TestTimeScaling invalid_hz = TestTimeScaling::from_refresh_hz(-1.0);
    CHECK(invalid_hz.target_frame_ms() ==
          TestTimeScaling::kDefaultTargetFrameMs);

    TestTimeScaling explicit_target(8.0);
    CHECK_NEAR(explicit_target.target_frame_ms(), 8.0, 0.0);
    TestTimeScaling explicit_invalid(0.0);
    CHECK(explicit_invalid.target_frame_ms() ==
          TestTimeScaling::kDefaultTargetFrameMs);
    TestTimeScaling explicit_negative(-4.0);
    CHECK(explicit_negative.target_frame_ms() ==
          TestTimeScaling::kDefaultTargetFrameMs);
    TestTimeScaling explicit_nan(
        std::numeric_limits<double>::quiet_NaN());
    CHECK(explicit_nan.target_frame_ms() ==
          TestTimeScaling::kDefaultTargetFrameMs);
    TestTimeScaling explicit_tiny(1e-9);
    CHECK(explicit_tiny.target_frame_ms() ==
          TestTimeScaling::kMinTargetFrameMs);
    TestTimeScaling explicit_huge(1e9);
    CHECK(explicit_huge.target_frame_ms() ==
          TestTimeScaling::kMaxTargetFrameMs);

    TestTimeScaling::Config base_config;
    base_config.pressure_alpha = 0.25;
    base_config.target_frame_ms = 99.0;
    TestTimeScaling configured =
        TestTimeScaling::from_refresh_hz(50.0, base_config);
    CHECK_NEAR(configured.target_frame_ms(), 20.0, 1e-12);
    CHECK_NEAR(configured.config().pressure_alpha, 0.25, 0.0);

    TestTimeScaling::Config config;
    config.target_frame_ms = 20.0;
    TestTimeScaling custom(config);
    CHECK_NEAR(custom.target_frame_ms(), 20.0, 0.0);
}

void test_pressure_rise_and_decay() {
    TestTimeScaling t;
    CHECK(t.update_pressure(50.0) == t.scale());
    CHECK_NEAR(t.pressure(), 0.4, 1e-12);
    CHECK_NEAR(t.scale(), 1.0, 0.0);

    t.update_pressure(50.0);
    CHECK_NEAR(t.pressure(), 0.76, 1e-12);
    CHECK_NEAR(t.scale(), 0.95, 1e-12);

    for (int i = 0; i < 100; ++i) {
        t.update_pressure(50.0);
    }
    CHECK(t.pressure() > 3.9);
    CHECK(t.pressure() <= t.config().max_pressure);
    CHECK_NEAR(t.scale(), TestTimeScaling::kMinScale, 0.0);

    for (int i = 0; i < 120; ++i) {
        t.update_pressure(8.0);
    }
    CHECK(t.pressure() >= 0.0);
    CHECK(t.pressure() < 1e-4);
    CHECK_NEAR(t.scale(), 1.0, 0.0);

    for (int i = 0; i < 100; ++i) {
        t.update_pressure(8.0);
    }
    CHECK(t.pressure() >= 0.0);
    CHECK(t.pressure() < 1e-8);
    CHECK_NEAR(t.scale(), 1.0, 0.0);
}

void test_hysteresis_deadband() {
    TestTimeScaling t;
    t.update_pressure(50.0);
    CHECK_NEAR(t.pressure(), 0.4, 1e-12);
    CHECK_NEAR(t.scale(), 1.0, 0.0);

    t.update_pressure(50.0);
    CHECK_NEAR(t.pressure(), 0.76, 1e-12);
    CHECK_NEAR(t.scale(), 0.95, 1e-12);

    const double high = t.config().high_threshold;
    const double low = t.config().low_threshold;
    CHECK(high > low);
    CHECK_NEAR(high, 0.5, 0.0);
    CHECK_NEAR(low, 0.15, 0.0);

    // frame_mid yields an equilibrium pressure of 0.3, inside the
    // hysteresis deadband (0.15, 0.5).
    const double frame_mid = t.target_frame_ms() * 1.15;
    int guard = 0;
    while (t.pressure() >= high && guard < 1000) {
        t.update_pressure(frame_mid);
        ++guard;
    }
    CHECK(guard < 1000);
    CHECK(t.pressure() < high);
    CHECK(t.pressure() > low);

    const double held_scale = t.scale();
    for (int i = 0; i < 150; ++i) {
        t.update_pressure(frame_mid);
    }
    CHECK_NEAR(t.pressure(), 0.3, 1e-6);
    CHECK(t.scale() == held_scale);

    // Pressure crosses below low: scale increases by exactly one up step.
    guard = 0;
    while (t.pressure() >= low && guard < 1000) {
        t.update_pressure(8.0);
        ++guard;
    }
    CHECK(guard < 1000);
    CHECK(t.pressure() < low);
    CHECK_NEAR(t.scale(), held_scale + t.config().scale_up_step, 1e-12);

    // Recovery continues while pressure stays below low, capped at 1.0.
    for (int i = 0; i < 100; ++i) {
        t.update_pressure(8.0);
    }
    CHECK(t.pressure() < low);
    CHECK_NEAR(t.scale(), 1.0, 0.0);
}

void test_budget_clamp_and_priority_floors() {
    TestTimeScaling t;
    const int bg = t.register_subsystem("bg", 10.0,
                                        TestTimeScaling::Priority::Background);
    const int normal = t.register_subsystem(
        "normal", 10.0, TestTimeScaling::Priority::Normal);
    const int interactive = t.register_subsystem(
        "interactive", 10.0, TestTimeScaling::Priority::Interactive);
    const int critical = t.register_subsystem(
        "critical", 10.0, TestTimeScaling::Priority::Critical);
    const int custom =
        t.register_subsystem("custom", 20.0,
                             TestTimeScaling::Priority::Normal, 0.75);
    const int floor_high =
        t.register_subsystem("floor.hi", 10.0,
                             TestTimeScaling::Priority::Normal, 5.0);
    const int floor_low =
        t.register_subsystem("floor.lo", 10.0,
                             TestTimeScaling::Priority::Normal, 0.01);
    const int floor_nan = t.register_subsystem(
        "floor.nan", 10.0, TestTimeScaling::Priority::Interactive,
        std::numeric_limits<double>::quiet_NaN());
    CHECK(bg == 0);
    CHECK(normal == 1);
    CHECK(interactive == 2);
    CHECK(critical == 3);
    CHECK(custom == 4);
    CHECK(floor_high == 5);
    CHECK(floor_low == 6);
    CHECK(floor_nan == 7);

    const auto initial = t.snapshot();
    CHECK_NEAR(initial.subsystems[0].floor_scale, 0.1, 0.0);
    CHECK_NEAR(initial.subsystems[1].floor_scale, 0.25, 0.0);
    CHECK_NEAR(initial.subsystems[2].floor_scale, 1.0, 0.0);
    CHECK_NEAR(initial.subsystems[3].floor_scale, 1.0, 0.0);
    CHECK_NEAR(initial.subsystems[4].floor_scale, 0.75, 0.0);
    CHECK_NEAR(initial.subsystems[5].floor_scale, 1.0, 0.0);
    CHECK_NEAR(initial.subsystems[6].floor_scale, 0.1, 0.0);
    CHECK_NEAR(initial.subsystems[7].floor_scale, 1.0, 0.0);

    for (int i = 0; i < 100; ++i) {
        t.update_pressure(50.0);
    }
    CHECK_NEAR(t.scale(), TestTimeScaling::kMinScale, 0.0);
    CHECK_NEAR(t.subsystem_budget_ms(bg), 1.0, 1e-12);
    CHECK_NEAR(t.subsystem_budget_ms(normal), 2.5, 1e-12);
    CHECK_NEAR(t.subsystem_budget_ms(interactive), 10.0, 1e-12);
    CHECK_NEAR(t.subsystem_budget_ms(critical), 10.0, 1e-12);
    CHECK_NEAR(t.subsystem_budget_ms(custom), 15.0, 1e-12);
    CHECK_NEAR(t.subsystem_budget_ms(floor_high), 10.0, 1e-12);
    CHECK_NEAR(t.subsystem_budget_ms(floor_low), 1.0, 1e-12);
    CHECK_NEAR(t.subsystem_budget_ms(floor_nan), 10.0, 1e-12);

    CHECK_NEAR(t.subsystem_scale(bg), 0.1, 1e-12);
    CHECK_NEAR(t.subsystem_scale(normal), 0.25, 1e-12);
    CHECK_NEAR(t.subsystem_scale(interactive), 1.0, 1e-12);
    CHECK_NEAR(t.subsystem_scale(critical), 1.0, 1e-12);
    CHECK_NEAR(t.subsystem_scale(custom), 0.75, 1e-12);

    const auto pressured = t.snapshot();
    CHECK_NEAR(pressured.subsystems[2].effective_scale, 1.0, 1e-12);
    CHECK_NEAR(pressured.subsystems[2].effective_budget_ms, 10.0, 1e-12);

    for (int i = 0; i < 100; ++i) {
        t.update_pressure(8.0);
    }
    CHECK_NEAR(t.scale(), 1.0, 0.0);
    CHECK_NEAR(t.subsystem_budget_ms(bg), 10.0, 1e-12);
    CHECK_NEAR(t.subsystem_budget_ms(normal), 10.0, 1e-12);
    CHECK_NEAR(t.subsystem_budget_ms(interactive), 10.0, 1e-12);
    CHECK_NEAR(t.subsystem_budget_ms(critical), 10.0, 1e-12);
    CHECK_NEAR(t.subsystem_budget_ms(custom), 20.0, 1e-12);

    // Step-size clamping with extreme config values.
    TestTimeScaling::Config fast_config;
    fast_config.scale_down_step = 100.0;
    fast_config.scale_up_step = 100.0;
    TestTimeScaling fast(fast_config);
    CHECK_NEAR(fast.config().scale_down_step, 1.0, 0.0);
    CHECK_NEAR(fast.config().scale_up_step, 1.0, 0.0);
    fast.update_pressure(50.0);
    CHECK_NEAR(fast.scale(), 1.0, 0.0);
    fast.update_pressure(50.0);
    CHECK_NEAR(fast.scale(), TestTimeScaling::kMinScale, 0.0);
    int guard = 0;
    while (fast.pressure() >= fast.config().low_threshold && guard < 1000) {
        fast.update_pressure(8.0);
        ++guard;
    }
    CHECK(guard < 1000);
    CHECK_NEAR(fast.scale(), 1.0, 0.0);

    // Default floors helper matches documented values.
    CHECK_NEAR(TestTimeScaling::default_floor_for_priority(
                   TestTimeScaling::Priority::Background),
               0.1, 0.0);
    CHECK_NEAR(TestTimeScaling::default_floor_for_priority(
                   TestTimeScaling::Priority::Normal),
               0.25, 0.0);
    CHECK_NEAR(TestTimeScaling::default_floor_for_priority(
                   TestTimeScaling::Priority::Interactive),
               1.0, 0.0);
    CHECK_NEAR(TestTimeScaling::default_floor_for_priority(
                   TestTimeScaling::Priority::Critical),
               1.0, 0.0);
    CHECK(std::string_view(TestTimeScaling::priority_name(
              TestTimeScaling::Priority::Background)) == "background");
    CHECK(std::string_view(TestTimeScaling::priority_name(
              TestTimeScaling::Priority::Normal)) == "normal");
    CHECK(std::string_view(TestTimeScaling::priority_name(
              TestTimeScaling::Priority::Interactive)) == "interactive");
    CHECK(std::string_view(TestTimeScaling::priority_name(
              TestTimeScaling::Priority::Critical)) == "critical");
}

void test_can_afford_and_record_time() {
    TestTimeScaling t;
    const int id = t.register_subsystem(
        "terminal.paint", 4.0, TestTimeScaling::Priority::Normal);
    CHECK(id == 0);

    CHECK(t.can_afford(id, 0.0));
    CHECK(t.can_afford(id, 3.2));
    CHECK(!t.can_afford(id, 3.21));
    CHECK(!t.can_afford(id, -1.0));
    CHECK(!t.can_afford(99, 1.0));
    CHECK(!t.can_afford(id, std::numeric_limits<double>::quiet_NaN()));
    CHECK(!t.can_afford(id, std::numeric_limits<double>::infinity()));

    auto snap = t.snapshot();
    CHECK(snap.afford_checks == 7);
    CHECK(snap.afford_denials == 5);
    CHECK(snap.invalid_inputs == 4);
    CHECK(snap.subsystems[0].denial_count == 4);

    t.reset();
    snap = t.snapshot();
    CHECK(snap.afford_checks == 0);
    CHECK(snap.afford_denials == 0);
    CHECK(snap.invalid_inputs == 0);
    CHECK(snap.subsystems[0].denial_count == 0);
    CHECK(t.subsystem_count() == 1);
    CHECK(t.find_subsystem("terminal.paint") == 0);

    t.record_time(id, 2.0);
    CHECK_NEAR(t.subsystem_actual_time_ms(id), 0.2, 1e-12);
    CHECK(t.subsystem_over_budget_count(id) == 0);

    t.record_time(id, 10.0);
    CHECK_NEAR(t.subsystem_actual_time_ms(id), 1.18, 1e-12);
    CHECK(t.subsystem_over_budget_count(id) == 1);
    CHECK(t.snapshot().subsystems[0].consecutive_over_budget == 1);

    t.record_time(id, 10.0);
    CHECK_NEAR(t.subsystem_actual_time_ms(id), 2.062, 1e-12);
    CHECK(t.subsystem_over_budget_count(id) == 2);
    CHECK(t.snapshot().subsystems[0].consecutive_over_budget == 2);

    t.record_time(id, 1.0);
    CHECK_NEAR(t.subsystem_actual_time_ms(id), 1.9558, 1e-12);
    CHECK(t.subsystem_over_budget_count(id) == 2);
    CHECK(t.snapshot().subsystems[0].consecutive_over_budget == 1);

    t.record_time(id, 1.0);
    CHECK_NEAR(t.subsystem_actual_time_ms(id), 1.86022, 1e-12);
    CHECK(t.snapshot().subsystems[0].consecutive_over_budget == 0);

    t.record_time(id, 1.0);
    CHECK_NEAR(t.subsystem_actual_time_ms(id), 1.774198, 1e-12);
    CHECK(t.snapshot().subsystems[0].consecutive_over_budget == 0);

    t.record_time(id, std::numeric_limits<double>::quiet_NaN());
    t.record_time(-1, 1.0);
    t.record_time(id, -0.5);
    snap = t.snapshot();
    CHECK(snap.invalid_inputs == 3);
    CHECK_NEAR(t.subsystem_actual_time_ms(id), 1.774198, 1e-12);

    t.record_time(id, 1e9);
    CHECK_NEAR(t.subsystem_actual_time_ms(id), 1001.5967782, 1e-6);
    CHECK(t.subsystem_over_budget_count(id) == 3);
    CHECK(t.snapshot().subsystems[0].consecutive_over_budget == 1);
    CHECK(t.subsystem_actual_time_ms(id) <= TestTimeScaling::kMaxActualMs);

    // Under pressure, normal floor 0.25 -> budget 4.0 * 0.25 = 1.0.
    t.reset();
    for (int i = 0; i < 100; ++i) {
        t.update_pressure(50.0);
    }
    CHECK_NEAR(t.subsystem_budget_ms(id), 1.0, 1e-12);
    CHECK(t.can_afford(id, 0.8));
    CHECK(!t.can_afford(id, 0.81));

    CHECK(t.subsystem_actual_time_ms(-1) == 0.0);
    CHECK(t.subsystem_budget_ms(-1) == 0.0);
    CHECK(t.subsystem_scale(-1) == 0.0);
    CHECK(t.subsystem_over_budget_count(-1) == 0);
}

void test_subsystem_isolation_and_registration() {
    TestTimeScaling t;
    const int a = t.register_subsystem(
        "sub.a", 5.0, TestTimeScaling::Priority::Normal);
    const int b = t.register_subsystem(
        "sub.b", 7.0, TestTimeScaling::Priority::Background);
    CHECK(a == 0);
    CHECK(b == 1);
    CHECK(t.subsystem_count() == 2);
    CHECK(t.find_subsystem("sub.a") == 0);
    CHECK(t.find_subsystem("sub.b") == 1);
    CHECK(t.find_subsystem("missing") == -1);

    CHECK(t.register_subsystem("sub.a", 5.0,
                               TestTimeScaling::Priority::Normal) == -1);
    CHECK(t.register_subsystem("", 5.0,
                               TestTimeScaling::Priority::Normal) == -1);
    CHECK(t.register_subsystem(std::string_view("bad\0name", 8), 5.0,
                               TestTimeScaling::Priority::Normal) == -1);
    const std::string name31(31, 'a');
    const std::string name32(32, 'a');
    TestTimeScaling name_tts;
    CHECK(name_tts.register_subsystem(name31, 1.0,
                                      TestTimeScaling::Priority::Normal) == 0);
    CHECK(name_tts.register_subsystem(name32, 1.0,
                                      TestTimeScaling::Priority::Normal) == -1);

    CHECK(t.register_subsystem("bad.nan",
                               std::numeric_limits<double>::quiet_NaN(),
                               TestTimeScaling::Priority::Normal) == -1);
    CHECK(t.register_subsystem("bad.zero", 0.0,
                               TestTimeScaling::Priority::Normal) == -1);
    CHECK(t.register_subsystem("bad.neg", -1.0,
                               TestTimeScaling::Priority::Normal) == -1);
    CHECK(t.register_subsystem("bad.inf",
                               std::numeric_limits<double>::infinity(),
                               TestTimeScaling::Priority::Normal) == -1);

    const int int_low =
        t.register_subsystem("int.low", 3.0, -7);
    const int int_high =
        t.register_subsystem("int.high", 3.0, 99);
    const int inter = t.register_subsystem(
        "prio.interactive", 10.0, TestTimeScaling::Priority::Interactive);
    const int custom =
        t.register_subsystem("custom.floor", 20.0,
                             TestTimeScaling::Priority::Normal, 0.75);
    CHECK(int_low == 2);
    CHECK(int_high == 3);
    CHECK(inter == 4);
    CHECK(custom == 5);

    auto snap = t.snapshot();
    CHECK(snap.subsystem_count == 6);
    CHECK(std::string_view(snap.subsystems[2].name.data()) == "int.low");
    CHECK(snap.subsystems[2].priority == 0);
    CHECK_NEAR(snap.subsystems[2].floor_scale, 0.1, 0.0);
    CHECK(std::string_view(snap.subsystems[3].name.data()) == "int.high");
    CHECK(snap.subsystems[3].priority == 3);
    CHECK_NEAR(snap.subsystems[3].floor_scale, 1.0, 0.0);
    CHECK(std::string_view(snap.subsystems[4].name.data()) ==
          "prio.interactive");
    CHECK_NEAR(snap.subsystems[4].floor_scale, 1.0, 0.0);
    CHECK_NEAR(snap.subsystems[5].floor_scale, 0.75, 0.0);
    CHECK(snap.subsystems[6].name[0] == '\0');
    CHECK(snap.subsystems[6].base_budget_ms == 0.0);
    CHECK(snap.subsystems[6].effective_budget_ms == 0.0);

    // Isolation: activity on sub.a does not touch sub.b.
    t.record_time(a, 2.0);
    CHECK(!t.can_afford(b, 100.0));

    snap = t.snapshot();
    CHECK_NEAR(snap.subsystems[0].actual_time_ms, 0.2, 1e-12);
    CHECK(snap.subsystems[0].over_budget_count == 0);
    CHECK(snap.subsystems[0].denial_count == 0);
    CHECK_NEAR(snap.subsystems[1].actual_time_ms, 0.0, 0.0);
    CHECK(snap.subsystems[1].over_budget_count == 0);
    CHECK(snap.subsystems[1].denial_count == 1);

    t.record_time(b, 50.0);
    snap = t.snapshot();
    CHECK_NEAR(snap.subsystems[0].actual_time_ms, 0.2, 1e-12);
    CHECK(snap.subsystems[0].over_budget_count == 0);
    CHECK_NEAR(snap.subsystems[1].actual_time_ms, 5.0, 1e-12);
    CHECK(snap.subsystems[1].over_budget_count == 1);

    // Fixed capacity: fill to kMaxSubsystems, reject overflow.
    const int before_capacity_fill = t.subsystem_count();
    int added = 0;
    int last_id = -1;
    char name_buffer[32];
    for (int i = 0; i < 100; ++i) {
        std::snprintf(name_buffer, sizeof(name_buffer), "cap.%02d", i);
        const int id = t.register_subsystem(
            name_buffer, 1.0, TestTimeScaling::Priority::Background);
        if (id < 0) {
            break;
        }
        ++added;
        last_id = id;
    }
    CHECK(t.subsystem_count() == 32);
    CHECK(t.subsystem_count() ==
          static_cast<int>(TestTimeScaling::kMaxSubsystems));
    CHECK(added == 32 - before_capacity_fill);
    CHECK(last_id == 31);
    CHECK(t.register_subsystem("overflow", 1.0,
                               TestTimeScaling::Priority::Normal) == -1);
    CHECK(t.subsystem_count() == 32);
    CHECK(t.snapshot().subsystem_count == 32);
}

void test_invalid_inputs_and_bounds() {
    TestTimeScaling t;
    const int id = t.register_subsystem(
        "sub", 4.0, TestTimeScaling::Priority::Normal);

    CHECK(t.update_pressure(std::numeric_limits<double>::quiet_NaN()) == 1.0);
    CHECK(t.update_pressure(std::numeric_limits<double>::infinity()) == 1.0);
    CHECK(t.update_pressure(-std::numeric_limits<double>::infinity()) == 1.0);
    CHECK(t.update_pressure(-1.0) == 1.0);

    auto snap = t.snapshot();
    CHECK(snap.frames_observed == 0);
    CHECK(snap.invalid_inputs == 4);
    CHECK(snap.history_count == 0);
    CHECK(snap.pressure == 0.0);
    CHECK(snap.budget_scale == 1.0);

    t.update_pressure(-0.0);
    snap = t.snapshot();
    CHECK(snap.frames_observed == 1);
    CHECK(snap.invalid_inputs == 4);
    CHECK(snap.history_count == 1);
    CHECK(snap.last_frame_ms == 0.0);

    // Over-large finite frame is clamped to kMaxFrameMs.
    CHECK(t.update_pressure(1e18) == 1.0);
    snap = t.snapshot();
    CHECK(snap.last_frame_ms == TestTimeScaling::kMaxFrameMs);
    CHECK_NEAR(snap.last_mean_frame_ms, 5000.0, 1e-12);
    CHECK_NEAR(snap.pressure, 0.4, 1e-12);
    const std::size_t newest_slot =
        (snap.history_head + TestTimeScaling::kHistoryCapacity - 1) %
        TestTimeScaling::kHistoryCapacity;
    CHECK(snap.frame_history[newest_slot] == TestTimeScaling::kMaxFrameMs);

    // Invalid config values are sanitized to safe defaults.
    TestTimeScaling::Config bad;
    bad.target_frame_ms = -5.0;
    bad.pressure_alpha = 0.0;
    bad.pressure_gain = -1.0;
    bad.max_pressure = -2.0;
    bad.high_threshold = 0.1;
    bad.low_threshold = 0.9;
    bad.scale_down_step = 0.0;
    bad.scale_up_step = std::numeric_limits<double>::quiet_NaN();
    bad.actual_time_alpha = 2.0;
    TestTimeScaling sanitized(bad);
    const auto& sc = sanitized.config();
    CHECK(sc.target_frame_ms == TestTimeScaling::kDefaultTargetFrameMs);
    CHECK(sc.pressure_alpha == 0.1);
    CHECK(sc.pressure_gain == 2.0);
    CHECK(sc.max_pressure == 4.0);
    CHECK(sc.high_threshold == 0.5);
    CHECK(sc.low_threshold == 0.15);
    CHECK(sc.scale_down_step == 0.05);
    CHECK(sc.scale_up_step == 0.02);
    CHECK(sc.actual_time_alpha == 0.1);

    // Extreme but valid config values are clamped.
    TestTimeScaling::Config extreme;
    extreme.pressure_alpha = 5.0;
    extreme.pressure_gain = 1e6;
    extreme.max_pressure = 1e9;
    extreme.high_threshold = 1e12;
    extreme.low_threshold = 1e12;
    extreme.scale_down_step = -3.0;
    extreme.scale_up_step = 5.0;
    extreme.actual_time_alpha = -2.0;
    extreme.target_frame_ms = 1e12;
    TestTimeScaling bounded_config(extreme);
    const auto& bc = bounded_config.config();
    CHECK(bc.target_frame_ms == TestTimeScaling::kMaxTargetFrameMs);
    CHECK(bc.pressure_alpha == 0.1);
    CHECK_NEAR(bc.pressure_gain, 100.0, 0.0);
    CHECK_NEAR(bc.max_pressure, 1000.0, 0.0);
    CHECK(bc.high_threshold > bc.low_threshold);
    CHECK(bc.high_threshold <= bc.max_pressure);
    CHECK(bc.low_threshold >= 0.0);
    CHECK_NEAR(bc.scale_down_step, 0.05, 0.0);
    CHECK_NEAR(bc.scale_up_step, 1.0, 0.0);
    CHECK_NEAR(bc.actual_time_alpha, 0.1, 0.0);

    t.reset();
    t.record_time(id, 100.0);
    CHECK_NEAR(t.subsystem_actual_time_ms(id), 10.0, 1e-12);
    CHECK(t.subsystem_over_budget_count(id) == 1);
}

void test_fixed_capacity_history() {
    TestTimeScaling t;
    for (int i = 0; i < 500; ++i) {
        t.update_pressure((i % 2 == 0) ? 10.0 : 20.0);
    }
    const auto snap = t.snapshot();
    CHECK(snap.frames_observed == 500);
    CHECK(snap.history_count == TestTimeScaling::kHistoryCapacity);
    CHECK(snap.history_head == 500 % TestTimeScaling::kHistoryCapacity);
    CHECK(snap.history_head == 116);
    CHECK_NEAR(snap.last_frame_ms, 20.0, 0.0);
    CHECK_NEAR(snap.last_mean_frame_ms, 15.0, 1e-12);
    // Oldest retained sample is i = 372 (even -> 10.0) at head slot 116.
    CHECK_NEAR(snap.frame_history[116], 10.0, 0.0);
    // Newest sample is i = 499 (odd -> 20.0) at slot 115.
    CHECK_NEAR(snap.frame_history[115], 20.0, 0.0);
    CHECK(snap.history_count <= TestTimeScaling::kHistoryCapacity);
}

void test_deterministic_repeatability_and_reset() {
    TestTimeScaling::Config config;
    config.target_frame_ms = 12.0;
    config.pressure_alpha = 0.2;
    config.pressure_gain = 2.5;

    TestTimeScaling t1(config);
    TestTimeScaling t2(config);

    auto setup = [](TestTimeScaling& t) {
        t.register_subsystem("terminal.paint", 4.0,
                             TestTimeScaling::Priority::Interactive);
        t.register_subsystem("agent.stream", 3.0,
                             TestTimeScaling::Priority::Normal);
        t.register_subsystem("swarm.graph", 2.0,
                             TestTimeScaling::Priority::Background);
        t.register_subsystem("layout", 2.5,
                             TestTimeScaling::Priority::Critical);
    };
    setup(t1);
    setup(t2);

    auto feed = [](TestTimeScaling& t) {
        for (int i = 0; i < 240; ++i) {
            const double frame =
                8.0 + static_cast<double>((i * 17) % 23) * 0.75;
            t.update_pressure(frame);
            if (i % 3 == 0) {
                (void)t.can_afford(i % 4, 1.5 + (i % 5) * 0.5);
            }
            if (i % 4 == 0) {
                t.record_time(i % 4, 0.8 + (i % 7) * 0.4);
            }
            if (i % 31 == 0) {
                t.update_pressure(-1.0);
            }
        }
    };

    feed(t1);
    feed(t2);

    const auto snap1 = t1.snapshot();
    const auto snap2 = t2.snapshot();
    CHECK(same_snapshot(snap1, snap2));
    CHECK(snap1.frames_observed == 240);
    CHECK(snap1.invalid_inputs == 8);
    CHECK(snap1.history_count == TestTimeScaling::kHistoryCapacity);
    CHECK(snap1.subsystem_count == 4);
    CHECK(snap1.budget_scale >= TestTimeScaling::kMinScale);
    CHECK(snap1.budget_scale <= TestTimeScaling::kMaxScale);

    t1.reset();
    const auto reset_snap = t1.snapshot();
    CHECK(reset_snap.pressure == 0.0);
    CHECK(reset_snap.budget_scale == 1.0);
    CHECK(reset_snap.last_frame_ms == 0.0);
    CHECK(reset_snap.last_mean_frame_ms == 0.0);
    CHECK(reset_snap.frames_observed == 0);
    CHECK(reset_snap.invalid_inputs == 0);
    CHECK(reset_snap.afford_checks == 0);
    CHECK(reset_snap.afford_denials == 0);
    CHECK(reset_snap.history_count == 0);
    CHECK(reset_snap.history_head == 0);
    CHECK(reset_snap.subsystem_count == 4);
    for (std::size_t i = 0; i < TestTimeScaling::kHistoryCapacity; ++i) {
        CHECK(reset_snap.frame_history[i] == 0.0);
    }
    for (std::size_t i = 0; i < 4; ++i) {
        const auto& sub = reset_snap.subsystems[i];
        CHECK(sub.effective_scale == 1.0);
        CHECK(sub.effective_budget_ms == sub.base_budget_ms);
        CHECK(sub.actual_time_ms == 0.0);
        CHECK(sub.over_budget_count == 0);
        CHECK(sub.consecutive_over_budget == 0);
        CHECK(sub.denial_count == 0);
    }
    CHECK(std::string_view(reset_snap.subsystems[0].name.data()) ==
          "terminal.paint");
    CHECK(std::string_view(reset_snap.subsystems[3].name.data()) == "layout");
    CHECK_NEAR(reset_snap.subsystems[0].base_budget_ms, 4.0, 0.0);
    CHECK_NEAR(reset_snap.subsystems[3].base_budget_ms, 2.5, 0.0);
    CHECK_NEAR(reset_snap.config.target_frame_ms, 12.0, 0.0);
    CHECK_NEAR(reset_snap.config.pressure_alpha, 0.2, 0.0);

    feed(t1);
    CHECK(same_snapshot(t1.snapshot(), snap1));
}

void test_snapshot_defaults() {
    TestTimeScaling t;
    const auto snap = t.snapshot();
    CHECK(snap.subsystem_count == 0);
    CHECK(snap.history_count == 0);
    CHECK(snap.history_head == 0);
    CHECK(snap.pressure == 0.0);
    CHECK(snap.budget_scale == 1.0);
    CHECK(snap.config.target_frame_ms ==
          TestTimeScaling::kDefaultTargetFrameMs);
    CHECK(snap.config.pressure_alpha == 0.1);
    CHECK(snap.config.scale_down_step == 0.05);
    CHECK(snap.config.scale_up_step == 0.02);
    for (std::size_t i = 0; i < TestTimeScaling::kMaxSubsystems; ++i) {
        CHECK(snap.subsystems[i].name[0] == '\0');
        CHECK(snap.subsystems[i].base_budget_ms == 0.0);
        CHECK(snap.subsystems[i].effective_budget_ms == 0.0);
        CHECK(snap.subsystems[i].actual_time_ms == 0.0);
    }
    for (std::size_t i = 0; i < TestTimeScaling::kHistoryCapacity; ++i) {
        CHECK(snap.frame_history[i] == 0.0);
    }
}

}  // namespace

int main() {
    test_target_refresh_calculation();
    test_pressure_rise_and_decay();
    test_hysteresis_deadband();
    test_budget_clamp_and_priority_floors();
    test_can_afford_and_record_time();
    test_subsystem_isolation_and_registration();
    test_invalid_inputs_and_bounds();
    test_fixed_capacity_history();
    test_deterministic_repeatability_and_reset();
    test_snapshot_defaults();

    if (g_failures != 0) {
        std::cerr << "wright_tts_test: " << g_failures << " of " << g_checks
                  << " checks FAILED\n";
        return 1;
    }
    std::cout << "wright_tts_test: ALL " << g_checks << " checks PASSED\n";
    return 0;
}
