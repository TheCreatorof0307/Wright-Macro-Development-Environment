// MANTA RAY — Navigation & Control Systems (Rust)
//
// High-performance steering, motor control, and navigation.
// Designed to handle 100+ agents at 60 FPS.
//
// FFI interface for Python via ctypes.

use std::collections::HashMap;
use std::os::raw::{c_double, c_int, c_ulonglong};

// ──────────────────────────────────────────────────────────────
// VECTOR MATH
// ──────────────────────────────────────────────────────────────

#[inline]
fn vec2_len(x: f32, y: f32) -> f32 {
    (x * x + y * y).sqrt()
}

#[inline]
fn vec2_normalize(x: f32, y: f32) -> (f32, f32) {
    let l = vec2_len(x, y);
    if l > 1e-8 { (x / l, y / l) } else { (0.0, 0.0) }
}

// ──────────────────────────────────────────────────────────────
// STEERING OUTPUT
// ──────────────────────────────────────────────────────────────

#[repr(C)]
pub struct SteeringOutput {
    pub linear_x: f32,
    pub linear_y: f32,
    pub angular: f32,
    pub weight: f32,
}

impl SteeringOutput {
    pub fn zero() -> Self {
        SteeringOutput { linear_x: 0.0, linear_y: 0.0, angular: 0.0, weight: 0.0 }
    }
}

// ──────────────────────────────────────────────────────────────
// STEERING BEHAVIORS
// ──────────────────────────────────────────────────────────────

pub struct SteeringBehaviors;

impl SteeringBehaviors {
    /// Steer toward target with arrival (slows down when close).
    #[inline]
    pub fn arrive(
        px: f32, py: f32, rot: f32,
        tx: f32, ty: f32,
        max_speed: f32, slow_radius: f32,
    ) -> SteeringOutput {
        let dx = tx - px;
        let dy = ty - py;
        let dist = vec2_len(dx, dy);
        if dist < 0.01 {
            return SteeringOutput::zero();
        }

        let desired_speed = if dist < slow_radius {
            max_speed * (dist / slow_radius)
        } else {
            max_speed
        };

        let (dx, dy) = vec2_normalize(dx, dy);
        let desired_x = dx * desired_speed;
        let desired_y = dy * desired_speed;
        let current_x = rot.cos() * max_speed * 0.5;
        let current_y = rot.sin() * max_speed * 0.5;

        let max_force = 10.0;
        let mut steer_x = (desired_x - current_x) * max_force;
        let mut steer_y = (desired_y - current_y) * max_force;

        // Clamp
        let force = vec2_len(steer_x, steer_y);
        if force > max_force {
            steer_x = steer_x / force * max_force;
            steer_y = steer_y / force * max_force;
        }

        SteeringOutput { linear_x: steer_x, linear_y: steer_y, angular: 0.0, weight: 1.0 }
    }

    /// Steer away from target if within flee distance.
    #[inline]
    pub fn flee(
        px: f32, py: f32,
        tx: f32, ty: f32,
        max_speed: f32, flee_dist: f32,
    ) -> SteeringOutput {
        let dx = px - tx;
        let dy = py - ty;
        let dist = vec2_len(dx, dy);
        if dist > flee_dist || dist < 0.01 {
            return SteeringOutput::zero();
        }

        let (dx, dy) = vec2_normalize(dx, dy);
        SteeringOutput {
            linear_x: dx * max_speed,
            linear_y: dy * max_speed,
            angular: 0.0,
            weight: 1.0,
        }
    }

    /// Wander with persistent state via state pointer.
    #[inline]
    pub fn wander(
        px: f32, py: f32, rot: f32,
        wander_dist: f32, wander_radius: f32, wander_jitter: f32,
        state: *mut f32, // [angle] — persistent wander state
    ) -> SteeringOutput {
        if state.is_null() { return SteeringOutput::zero(); }
        let angle = unsafe { *state };

        // Jitter
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEED: AtomicU64 = AtomicU64::new(42);
        let s = SEED.fetch_add(1, Ordering::Relaxed);
        let jitter = ((s as f32 / 4294967296.0) - 0.5) * 2.0 * wander_jitter;
        let new_angle = angle + jitter;
        unsafe { *state = new_angle; }

        // Circle ahead
        let cx = px + rot.cos() * wander_dist;
        let cy = py + rot.sin() * wander_dist;
        let tx = cx + new_angle.cos() * wander_radius;
        let ty = cy + new_angle.sin() * wander_radius;

        let dx = tx - px;
        let dy = ty - py;
        let force = 0.5;
        SteeringOutput {
            linear_x: dx * force,
            linear_y: dy * force,
            angular: 0.0,
            weight: 1.0,
        }
    }

    /// Avoid nearby obstacles.
    #[inline]
    pub fn avoid_obstacles(
        px: f32, py: f32,
        obstacle_x: *const f32,
        obstacle_y: *const f32,
        obstacle_count: usize,
        avoid_dist: f32,
    ) -> SteeringOutput {
        if obstacle_count == 0 || obstacle_x.is_null() || obstacle_y.is_null() {
            return SteeringOutput::zero();
        }

        let mut steer_x = 0.0f32;
        let mut steer_y = 0.0f32;

        for i in 0..obstacle_count {
            let ox = unsafe { *obstacle_x.add(i) };
            let oy = unsafe { *obstacle_y.add(i) };
            let dx = px - ox;
            let dy = py - oy;
            let dist = vec2_len(dx, dy);

            if dist < avoid_dist && dist > 0.01 {
                let weight = (avoid_dist - dist) / avoid_dist;
                let (dx, dy) = vec2_normalize(dx, dy);
                steer_x += dx * weight;
                steer_y += dy * weight;
            }
        }

        let max_force = 1.0;
        let force = vec2_len(steer_x, steer_y);
        if force > 0.0 {
            steer_x = steer_x / force * max_force;
            steer_y = steer_y / force * max_force;
        }

        SteeringOutput { linear_x: steer_x, linear_y: steer_y, angular: 0.0, weight: 1.0 }
    }
}

// ──────────────────────────────────────────────────────────────
// MOTOR CONTROLLER
// ──────────────────────────────────────────────────────────────

pub struct MotorController {
    pub max_speed: f32,
    pub max_angular: f32,
    pub acceleration: f32,
    pub angular_accel: f32,
    pub dead_zone: f32,
}

impl MotorController {
    pub fn new(max_speed: f32, max_angular: f32, acceleration: f32, angular_accel: f32) -> Self {
        MotorController {
            max_speed,
            max_angular,
            acceleration,
            angular_accel,
            dead_zone: 0.05,
        }
    }

    /// Apply steering to velocity. Returns (new_vx, new_vy, new_rotation).
    #[inline]
    pub fn apply(&self, vx: f32, vy: f32, rotation: f32,
                 steer_x: f32, steer_y: f32, dt: f32) -> (f32, f32, f32) {
        let mut vx = vx + steer_x * dt * self.acceleration;
        let mut vy = vy + steer_y * dt * self.acceleration;

        // Clamp speed
        let speed = vec2_len(vx, vy);
        if speed > self.max_speed {
            vx = vx / speed * self.max_speed;
            vy = vy / speed * self.max_speed;
        }

        // Dead zone
        if speed < self.dead_zone {
            vx = 0.0;
            vy = 0.0;
        }

        (vx, vy, rotation)
    }
}

// ──────────────────────────────────────────────────────────────
// NAVIGATION SYSTEM (batch processing for 100+ agents)
// ──────────────────────────────────────────────────────────────

pub struct NavigationSystem {
    pub agents: Vec<AgentNav>,
    motor: MotorController,
}

#[repr(C)]
pub struct AgentNav {
    pub id: u64,
    pub px: f32,
    pub py: f32,
    pub rotation: f32,
    pub vx: f32,
    pub vy: f32,
    pub goal_x: f32,
    pub goal_y: f32,
    pub max_speed: f32,
    pub behavior: u32, // 0=idle, 1=seek, 2=flee, 3=patrol, 4=wander
    pub active: bool,
    pub wander_state: f32, // persistent angle for wander
}

impl NavigationSystem {
    pub fn new(max_speed: f32) -> Self {
        NavigationSystem {
            agents: Vec::with_capacity(1024),
            motor: MotorController::new(max_speed, 3.0, 10.0, 5.0),
        }
    }

    pub fn add_agent(&mut self, id: u64, px: f32, py: f32, rotation: f32,
                     goal_x: f32, goal_y: f32, behavior: u32) {
        self.agents.push(AgentNav {
            id, px, py, rotation,
            vx: 0.0, vy: 0.0,
            goal_x, goal_y,
            max_speed: self.motor.max_speed,
            behavior,
            active: true,
            wander_state: 0.0,
        });
    }

    /// Update all agents in one batch — SIMD-friendly linear memory access.
    pub fn update_batch(&mut self, dt: f32,
                        obstacle_x: *const f32,
                        obstacle_y: *const f32,
                        obstacle_count: usize) {
        let avoid_dist = 1.5;

        for agent in &mut self.agents {
            if !agent.active { continue; }

            // Compute steering based on behavior
            let steer = match agent.behavior {
                1 => SteeringBehaviors::arrive(
                    agent.px, agent.py, agent.rotation,
                    agent.goal_x, agent.goal_y,
                    agent.max_speed, 1.5,
                ),
                2 => SteeringBehaviors::flee(
                    agent.px, agent.py,
                    agent.goal_x, agent.goal_y,
                    agent.max_speed, 3.0,
                ),
                4 => SteeringBehaviors::wander(
                    agent.px, agent.py, agent.rotation,
                    3.0, 1.0, 0.3,
                    &mut agent.wander_state,
                ),
                _ => SteeringOutput::zero(),
            };

            // Obstacle avoidance (additive)
            let avoid = SteeringBehaviors::avoid_obstacles(
                agent.px, agent.py,
                obstacle_x, obstacle_y,
                obstacle_count,
                avoid_dist,
            );

            let total_steer_x = steer.linear_x + avoid.linear_x * 0.5;
            let total_steer_y = steer.linear_y + avoid.linear_y * 0.5;

            // Apply through motor
            let (new_vx, new_vy, new_rot) = self.motor.apply(
                agent.vx, agent.vy, agent.rotation,
                total_steer_x, total_steer_y, dt,
            );
            agent.vx = new_vx;
            agent.vy = new_vy;
            agent.rotation = new_rot;

            // Integrate position
            agent.px += agent.vx * dt;
            agent.py += agent.vy * dt;
        }
    }

    /// Get agent positions as flat arrays (for FFI output).
    pub fn get_positions(&self, out_ids: *mut u64, out_x: *mut f32, out_y: *mut f32, out_count: *mut usize) {
        let count = self.agents.iter().filter(|a| a.active).count();
        let mut i = 0;
        for agent in &self.agents {
            if !agent.active { continue; }
            unsafe {
                *out_ids.add(i) = agent.id;
                *out_x.add(i) = agent.px;
                *out_y.add(i) = agent.py;
            }
            i += 1;
        }
        unsafe { *out_count = count; }
    }
}

// ──────────────────────────────────────────────────────────────
// COURSE CORRECTION (Rust — batch processing)
// ──────────────────────────────────────────────────────────────

pub struct CourseTracker {
    pub agent_id: u64,
    pub goal_x: f32,
    pub goal_y: f32,
    pub start_time: f64,
    pub expected_duration: f64,
    pub last_px: f32,
    pub last_py: f32,
    pub last_time: f64,
    pub velocity_toward_goal: f32,
    pub stuck_counter: i32,
    pub recovery_attempts: i32,
    pub max_recoveries: i32,
    pub abandoned: bool,
}

pub struct CourseCorrectionSystem {
    trackers: HashMap<u64, CourseTracker>,
    pub stuck_threshold: f32,
    pub off_path_distance: f32,
}

impl CourseCorrectionSystem {
    pub fn new(stuck_threshold: f32, off_path_distance: f32) -> Self {
        CourseCorrectionSystem {
            trackers: HashMap::new(),
            stuck_threshold,
            off_path_distance,
        }
    }

    pub fn assign(&mut self, agent_id: u64, goal_x: f32, goal_y: f32, expected_duration: f64, now: f64) {
        self.trackers.insert(agent_id, CourseTracker {
            agent_id, goal_x, goal_y,
            start_time: now,
            expected_duration,
            last_px: goal_x, last_py: goal_y,
            last_time: now,
            velocity_toward_goal: 0.0,
            stuck_counter: 0,
            recovery_attempts: 0,
            max_recoveries: 3,
            abandoned: false,
        });
    }

    /// Check one agent. Returns status code: 0=on_course, 1=arrived, 2=stuck, 3=off_path, 4=timeout, 5=abandoned
    pub fn check(&mut self, agent_id: u64, px: f32, py: f32, now: f64,
                 out_distance: *mut f32, out_progress: *mut f32, out_recovery: *mut i32) -> i32 {
        let tracker = match self.trackers.get_mut(&agent_id) {
            Some(t) => t,
            None => return -1,
        };
        if tracker.abandoned { return 5; }

        let dx = px - tracker.goal_x;
        let dy = py - tracker.goal_y;
        let dist = vec2_len(dx, dy);

        unsafe { if !out_distance.is_null() { *out_distance = dist; } }

        // Arrived?
        if dist < 0.5 {
            self.trackers.remove(&agent_id);
            return 1;
        }

        // Progress rate
        let dt = now - tracker.last_time;
        if dt > 0.1 {
            let d1 = vec2_len(tracker.last_px - tracker.goal_x, tracker.last_py - tracker.goal_y);
            let d2 = dist;
            let rate = (d1 - d2) / dt as f32;
            tracker.velocity_toward_goal = rate;
            tracker.last_px = px;
            tracker.last_py = py;
            tracker.last_time = now;

            unsafe { if !out_progress.is_null() { *out_progress = rate; } }

            // Stuck?
            if rate.abs() < self.stuck_threshold {
                tracker.stuck_counter += 1;
                if tracker.stuck_counter > 50 { // ~5 seconds at 10Hz
                    if tracker.recovery_attempts >= tracker.max_recoveries {
                        tracker.abandoned = true;
                        return 5;
                    }
                    tracker.recovery_attempts += 1;
                    tracker.stuck_counter = 0;
                    unsafe { if !out_recovery.is_null() { *out_recovery = tracker.recovery_attempts; } }
                    return 2;
                }
            } else {
                tracker.stuck_counter = (tracker.stuck_counter - 1).max(0);
            }
        }

        // Off path?
        if dist > self.off_path_distance {
            return 3;
        }

        // Timeout?
        let elapsed = now - tracker.start_time;
        if elapsed > tracker.expected_duration * 2.0 {
            if tracker.recovery_attempts >= tracker.max_recoveries {
                tracker.abandoned = true;
                return 5;
            }
            tracker.recovery_attempts += 1;
            unsafe { if !out_recovery.is_null() { *out_recovery = tracker.recovery_attempts; } }
            return 4;
        }

        0 // on_course
    }

    pub fn remove(&mut self, agent_id: u64) {
        self.trackers.remove(&agent_id);
    }

    pub fn active_count(&self) -> usize {
        self.trackers.values().filter(|t| !t.abandoned).count()
    }
}

// ──────────────────────────────────────────────────────────────
// TEST-TIME SCALING (Rust — per-frame budget allocation)
// ──────────────────────────────────────────────────────────────

pub struct BudgetSubsystem {
    pub name: String,
    pub base_budget_ms: f64,
    pub actual_budget_ms: f64,
    pub priority: i32,
    pub actual_time_ms: f64,
    pub over_budget_count: i32,
}

pub struct TestTimeScaling {
    pub target_frame_ms: f64,
    pub subsystems: Vec<BudgetSubsystem>,
    pub budget_scale: f64,
    pub frame_history: Vec<f64>,
    pub pressure: f64,
}

impl TestTimeScaling {
    pub fn new(target_fps: f64) -> Self {
        TestTimeScaling {
            target_frame_ms: 1000.0 / target_fps,
            subsystems: Vec::with_capacity(16),
            budget_scale: 1.0,
            frame_history: Vec::with_capacity(120),
            pressure: 0.0,
        }
    }

    pub fn register(&mut self, name: &str, base_ms: f64, priority: i32) {
        self.subsystems.push(BudgetSubsystem {
            name: name.to_string(),
            base_budget_ms: base_ms,
            actual_budget_ms: base_ms,
            priority,
            actual_time_ms: 0.0,
            over_budget_count: 0,
        });
    }

    /// Compute budget scale from recent frame times. Call each frame.
    pub fn update_pressure(&mut self, frame_ms: f64) -> f64 {
        self.frame_history.push(frame_ms);
        if self.frame_history.len() > 120 {
            let drain_to = self.frame_history.len() - 120;
            self.frame_history.drain(..drain_to);
        }

        if self.frame_history.len() >= 30 {
            let recent = &self.frame_history[self.frame_history.len()-30..];
            let avg: f64 = recent.iter().sum::<f64>() / recent.len() as f64;
            let ratio = avg / self.target_frame_ms;
            let target = (ratio - 1.0).max(0.0) * 2.0;
            self.pressure = self.pressure * 0.9 + target * 0.1;
        }

        if self.pressure > 0.5 {
            self.budget_scale = (self.budget_scale - 0.05).max(0.1);
        } else if self.pressure < 0.1 {
            self.budget_scale = (self.budget_scale + 0.02).min(1.0);
        }

        // Update subsystem budgets
        for sub in &mut self.subsystems {
            sub.actual_budget_ms = sub.base_budget_ms * self.budget_scale;
        }

        self.budget_scale
    }

    /// Check if a subsystem can afford work of estimated cost.
    pub fn can_afford(&self, subsystem_idx: usize, estimated_ms: f64) -> bool {
        if subsystem_idx >= self.subsystems.len() { return true; }
        let sub = &self.subsystems[subsystem_idx];
        estimated_ms <= sub.actual_budget_ms * 0.8
    }

    /// Record actual time for a subsystem.
    pub fn record_time(&mut self, subsystem_idx: usize, actual_ms: f64) {
        if subsystem_idx < self.subsystems.len() {
            let sub = &mut self.subsystems[subsystem_idx];
            sub.actual_time_ms = sub.actual_time_ms * 0.9 + actual_ms * 0.1;
            if actual_ms > sub.actual_budget_ms {
                sub.over_budget_count += 1;
            } else {
                sub.over_budget_count = (sub.over_budget_count - 1).max(0);
            }
        }
    }

    pub fn get_pressure(&self) -> f64 { self.pressure }
    pub fn get_scale(&self) -> f64 { self.budget_scale }
}

// ──────────────────────────────────────────────────────────────
// FFI INTERFACE
// ──────────────────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn manta_nav_new(max_speed: f32) -> *mut NavigationSystem {
    Box::into_raw(Box::new(NavigationSystem::new(max_speed)))
}

#[no_mangle]
pub extern "C" fn manta_nav_free(nav: *mut NavigationSystem) {
    if !nav.is_null() { unsafe { drop(Box::from_raw(nav)); } }
}

#[no_mangle]
pub extern "C" fn manta_nav_add_agent(
    nav: *mut NavigationSystem,
    id: u64, px: f32, py: f32, rot: f32,
    gx: f32, gy: f32, behavior: u32,
) {
    if nav.is_null() { return; }
    unsafe { (*nav).add_agent(id, px, py, rot, gx, gy, behavior); }
}

#[no_mangle]
pub extern "C" fn manta_nav_update_batch(
    nav: *mut NavigationSystem,
    dt: f32,
    obs_x: *const f32, obs_y: *const f32, obs_count: usize,
) {
    if nav.is_null() { return; }
    unsafe { (*nav).update_batch(dt, obs_x, obs_y, obs_count); }
}

#[no_mangle]
pub extern "C" fn manta_nav_get_positions(
    nav: *const NavigationSystem,
    out_ids: *mut u64, out_x: *mut f32, out_y: *mut f32, out_count: *mut usize,
) {
    if nav.is_null() { return; }
    unsafe { (*nav).get_positions(out_ids, out_x, out_y, out_count); }
}

// ── Course Correction FFI ──

#[no_mangle]
pub extern "C" fn manta_cc_new(stuck_threshold: f32, off_path_dist: f32) -> *mut CourseCorrectionSystem {
    Box::into_raw(Box::new(CourseCorrectionSystem::new(stuck_threshold, off_path_dist)))
}

#[no_mangle]
pub extern "C" fn manta_cc_free(cc: *mut CourseCorrectionSystem) {
    if !cc.is_null() { unsafe { drop(Box::from_raw(cc)); } }
}

#[no_mangle]
pub extern "C" fn manta_cc_assign(
    cc: *mut CourseCorrectionSystem,
    agent_id: u64, gx: f32, gy: f32, expected_dur: f64, now: f64,
) {
    if cc.is_null() { return; }
    unsafe { (*cc).assign(agent_id, gx, gy, expected_dur, now); }
}

#[no_mangle]
pub extern "C" fn manta_cc_check(
    cc: *mut CourseCorrectionSystem,
    agent_id: u64, px: f32, py: f32, now: f64,
    out_dist: *mut f32, out_progress: *mut f32, out_recovery: *mut i32,
) -> i32 {
    if cc.is_null() { return -1; }
    unsafe { (*cc).check(agent_id, px, py, now, out_dist, out_progress, out_recovery) }
}

// ── Test-Time Scaling FFI ──

#[no_mangle]
pub extern "C" fn manta_tts_new(target_fps: f64) -> *mut TestTimeScaling {
    Box::into_raw(Box::new(TestTimeScaling::new(target_fps)))
}

#[no_mangle]
pub extern "C" fn manta_tts_free(tts: *mut TestTimeScaling) {
    if !tts.is_null() { unsafe { drop(Box::from_raw(tts)); } }
}

#[no_mangle]
pub extern "C" fn manta_tts_register(
    tts: *mut TestTimeScaling,
    name: *const libc::c_char, base_ms: f64, priority: i32,
) {
    if tts.is_null() || name.is_null() { return; }
    let name = unsafe { std::ffi::CStr::from_ptr(name).to_string_lossy().into_owned() };
    unsafe { (*tts).register(&name, base_ms, priority); }
}

#[no_mangle]
pub extern "C" fn manta_tts_update_pressure(
    tts: *mut TestTimeScaling,
    frame_ms: f64,
) -> f64 {
    if tts.is_null() { return 1.0; }
    unsafe { (*tts).update_pressure(frame_ms) }
}

#[no_mangle]
pub extern "C" fn manta_tts_get_scale(
    tts: *const TestTimeScaling,
) -> f64 {
    if tts.is_null() { return 1.0; }
    unsafe { (*tts).get_scale() }
}

#[no_mangle]
pub extern "C" fn manta_tts_get_pressure(
    tts: *const TestTimeScaling,
) -> f64 {
    if tts.is_null() { return 0.0; }
    unsafe { (*tts).get_pressure() }
}
