// MANTA RAY — Load Distributor & Data Propagation Pipeline (Rust)
//
// Unified pipeline: Render → Perceive → Reason → Act → Learn
// Each stage scales compute depth via TTS.
// Data propagates between stages (zero-copy where possible).
// Load distributor routes work based on bottleneck detection.
//
// FFI interface for Python via ctypes.

use std::os::raw::{c_double, c_float, c_int, c_uint, c_ulonglong, c_void};

// Reuse our existing systems
// (navigation, course_correction, test_time_scaling are modules in lib.rs)
use crate::navigation::{NavigationSystem, CourseCorrectionSystem, TestTimeScaling};

// ──────────────────────────────────────────────────────────────
// PIPELINE STAGE
// ──────────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
pub struct StageBudget {
    pub allocated_ms: f64,
    pub depth: f64,        // 0.0-1.0 compute depth
    pub urgency: f64,      // 0.0-1.0 how critical this stage is
}

// ──────────────────────────────────────────────────────────────
// DATA PROPAGATION — zero-copy buffers between stages
// ──────────────────────────────────────────────────────────────

pub const MAX_ENTITIES: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EntityState {
    pub id: u64,
    pub px: f32, py: f32, pz: f32,
    pub vx: f32, vy: f32, vz: f32,
    pub rotation: f32,
    pub behavior: u32,    // 0=idle, 1=seek, 2=flee, 3=patrol, 4=wander
    pub active: bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PerceptionData {
    pub entity_id: u64,
    pub visible_count: u32,
    pub nearest_dist: f32,
    pub motion_energy: f32,
    pub congestion: f32,
    pub event_count: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ReasoningOutput {
    pub entity_id: u64,
    pub goal_x: f32,
    pub goal_y: f32,
    pub confidence: f32,
    pub action: u32,  // 0=none, 1=move, 2=avoid, 3=wait
}

// ──────────────────────────────────────────────────────────────
// LOAD DISTRIBUTOR
// ──────────────────────────────────────────────────────────────

pub struct LoadDistributor {
    pub nav: NavigationSystem,
    pub cc: CourseCorrectionSystem,
    pub tts: TestTimeScaling,
    pub entity_states: Vec<EntityState>,
    pub perceptions: Vec<PerceptionData>,
    pub reasoning: Vec<ReasoningOutput>,
    pub stage_depths: [StageBudget; 5],  // Render, Perceive, Reason, Act, Learn
    pub now: f64,
}

impl LoadDistributor {
    pub fn new(max_agents: u32, target_fps: f64) -> Self {
        let mut nav = NavigationSystem::new(5.0);
        nav.agents.reserve(max_agents as usize);

        let mut tts = TestTimeScaling::new(target_fps);
        // Register pipeline stages with budgets
        tts.register("render", 15.0, 0);    // Highest priority
        tts.register("physics", 8.0, 1);
        tts.register("navigation", 5.0, 2);
        tts.register("perception", 3.0, 3);
        tts.register("reasoning", 2.0, 4);

        let mut stages = [StageBudget { allocated_ms: 0.0, depth: 1.0, urgency: 0.0 }; 5];
        stages[0] = StageBudget { allocated_ms: 15.0, depth: 1.0, urgency: 1.0 };
        stages[1] = StageBudget { allocated_ms: 8.0, depth: 1.0, urgency: 0.8 };
        stages[2] = StageBudget { allocated_ms: 5.0, depth: 1.0, urgency: 0.6 };
        stages[3] = StageBudget { allocated_ms: 3.0, depth: 1.0, urgency: 0.4 };
        stages[4] = StageBudget { allocated_ms: 2.0, depth: 1.0, urgency: 0.2 };

        LoadDistributor {
            nav,
            cc: CourseCorrectionSystem::new(0.05, 5.0),
            tts,
            entity_states: Vec::with_capacity(MAX_ENTITIES),
            perceptions: Vec::with_capacity(MAX_ENTITIES),
            reasoning: Vec::with_capacity(MAX_ENTITIES),
            stage_depths: stages,
            now: 0.0,
        }
    }

    // ── STAGE 1: RENDER → PERCEIVE ──
    // Input: entity positions from renderer/navigation
    // Output: perception data with TTS-scaled resolution
    pub fn stage_perceive(&mut self, frame_time_ms: f64) {
        self.now += 0.016; // ~60Hz tick
        self.tts.update_pressure(frame_time_ms);

        // Scale perception depth based on budget
        let depth = self.tts.get_scale();

        // Get entity positions from nav
        let mut count: usize = 0;
        // Safety: using Vec-backed storage, no dangling pointers
        let mut ids = vec![0u64; MAX_ENTITIES];
        let mut pxs = vec![0.0f32; MAX_ENTITIES];
        let mut pys = vec![0.0f32; MAX_ENTITIES];

        // For perception, we analyze what's visible
        // Depth scaling: at low depth, only check nearby entities
        let perception_range = (2.0 + depth * 8.0) as f32; // 2.0 to 10.0 units

        self.perceptions.clear();
        for state in &self.entity_states {
            if !state.active { continue; }

            // Count nearby (TTS-scaled range)
            let mut visible = 0u32;
            let mut nearest = perception_range;
            for other in &self.entity_states {
                if !other.active || other.id == state.id { continue; }
                let dx = state.px - other.px;
                let dy = state.py - other.py;
                let dist = (dx*dx + dy*dy).sqrt();
                if dist < perception_range {
                    visible += 1;
                    if dist < nearest { nearest = dist; }
                }
            }

            // Motion energy (simplified: based on velocity)
            let speed = (state.vx*state.vx + state.vy*state.vy).sqrt();
            let motion = (speed / 5.0).min(1.0);

            self.perceptions.push(PerceptionData {
                entity_id: state.id,
                visible_count: visible,
                nearest_dist: nearest,
                motion_energy: motion,
                congestion: visible as f32 / 10.0, // Normalize
                event_count: if motion > 0.7 { 1u32 } else { 0u32 },
            });

            // Course correction
            self.cc.check(state.id, state.px, state.py, self.now,
                std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
        }
    }

    // ── STAGE 2: PERCEIVE → REASON ──
    // Input: perception data
    // Output: reasoning (goals, actions) scaled by TTS
    pub fn stage_reason(&mut self) {
        let depth = self.tts.get_scale();

        // Search depth for goal selection scales with budget
        let search_radius = 5.0 + depth * 20.0;

        self.reasoning.clear();
        for p in &self.perceptions {
            // Determine best action based on perception
            let mut action = 0u32; // none
            let mut confidence = 0.5f32;

            if p.congestion > 0.7 {
                action = 2; // avoid
                confidence = 0.8;
            } else if p.motion_energy > 0.6 {
                action = 1; // move (chase/follow)
                confidence = 0.6;
            } else if p.visible_count == 0 {
                action = 3; // wait (no info)
                confidence = 0.3;
            }

            // Goal selection — at low depth, use simple heuristic
            // At high depth, could do complex planning
            let goal_x = p.entity_id as f32 * 0.1 * (search_radius as f32);
            let goal_y = (p.entity_id as u32 / 10) as f32 * 0.1 * (search_radius as f32);

            self.reasoning.push(ReasoningOutput {
                entity_id: p.entity_id,
                goal_x,
                goal_y,
                confidence,
                action,
            });
        }
    }

    // ── STAGE 3: REASON → ACT ──
    // Input: reasoning output
    // Output: navigation updates (steering, course correction)
    pub fn stage_act(&mut self, dt: f32) {
        // Update navigation based on reasoning
        let mut obstacle_x: Vec<f32> = Vec::new();
        let mut obstacle_y: Vec<f32> = Vec::new();

        // Static obstacles from entity states
        for state in &self.entity_states {
            if state.behavior == 0 { // idle entities are obstacles
                obstacle_x.push(state.px);
                obstacle_y.push(state.py);
            }
        }

        // Update nav agents with reasoning-derived goals
        for r in &self.reasoning {
            // Find matching agent in nav and update goal
            if let Some(agent) = self.nav.agents.iter_mut().find(|a| a.id == r.entity_id) {
                match r.action {
                    1 => { // move to goal
                        agent.goal_x = r.goal_x;
                        agent.goal_y = r.goal_y;
                        agent.behavior = 1; // seek
                    }
                    2 => { // avoid — wander
                        agent.behavior = 4; // wander
                    }
                    3 => { // wait — idle
                        agent.behavior = 0;
                    }
                    _ => {}
                }
            }
        }

        // Run navigation batch update
        let obs_ptr_x = if obstacle_x.is_empty() { std::ptr::null() } else { obstacle_x.as_ptr() };
        let obs_ptr_y = if obstacle_y.is_empty() { std::ptr::null() } else { obstacle_y.as_ptr() };
        self.nav.update_batch(dt, obs_ptr_x, obs_ptr_y, obstacle_x.len());
    }

    // ── STAGE 4: ACT → LEARN ──
    // Input: final entity states
    // Output: NCC facts (returned as count for FFI)
    pub fn stage_learn(&self) -> u32 {
        let mut fact_count = 0u32;

        // Generate facts from entity outcomes
        for state in &self.entity_states {
            if !state.active { continue; }
            fact_count += 1; // position fact
            let speed = (state.vx*state.vx + state.vy*state.vy).sqrt();
            if speed > 1.0 {
                fact_count += 1; // motion fact
            }
        }

        fact_count
    }

    // ── FULL PIPELINE EXECUTION ──
    pub fn run_pipeline(&mut self, frame_time_ms: f64, dt: f32) -> u32 {
        self.stage_perceive(frame_time_ms);
        self.stage_reason();
        self.stage_act(dt);
        self.stage_learn()
    }

    // ── ENTITY MANAGEMENT ──
    pub fn add_entity(&mut self, id: u64, px: f32, py: f32, behavior: u32) {
        self.entity_states.push(EntityState {
            id, px, py, pz: 0.0,
            vx: 0.0, vy: 0.0, vz: 0.0,
            rotation: 0.0,
            behavior,
            active: true,
        });

        // Also add to nav system
        self.nav.add_agent(id, px, py, 0.0, px + 5.0, py + 5.0, behavior);
    }

    pub fn get_entity_positions(&self, out_ids: *mut u64, out_x: *mut f32, out_y: *mut f32, out_count: *mut usize) {
        let mut i = 0;
        for state in &self.entity_states {
            if !state.active { continue; }
            unsafe {
                *out_ids.add(i) = state.id;
                *out_x.add(i) = state.px;
                *out_y.add(i) = state.py;
            }
            i += 1;
        }
        unsafe { *out_count = i; }
    }

    pub fn get_pipeline_stats(&self) -> (f64, f64, usize, usize) {
        (
            self.tts.get_pressure(),
            self.tts.get_scale(),
            self.entity_states.iter().filter(|e| e.active).count(),
            self.perceptions.len(),
        )
    }
}

// ──────────────────────────────────────────────────────────────
// FFI INTERFACE
// ──────────────────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn manta_pipeline_new(max_agents: u32, target_fps: f64) -> *mut LoadDistributor {
    Box::into_raw(Box::new(LoadDistributor::new(max_agents, target_fps)))
}

#[no_mangle]
pub extern "C" fn manta_pipeline_free(p: *mut LoadDistributor) {
    if !p.is_null() { unsafe { drop(Box::from_raw(p)); } }
}

#[no_mangle]
pub extern "C" fn manta_pipeline_add_entity(
    p: *mut LoadDistributor,
    id: u64, px: f32, py: f32, behavior: u32,
) {
    if p.is_null() { return; }
    unsafe { (*p).add_entity(id, px, py, behavior); }
}

#[no_mangle]
pub extern "C" fn manta_pipeline_run(
    p: *mut LoadDistributor,
    frame_time_ms: f64,
    dt: f32,
) -> u32 {
    if p.is_null() { return 0; }
    unsafe { (*p).run_pipeline(frame_time_ms, dt) }
}

#[no_mangle]
pub extern "C" fn manta_pipeline_get_positions(
    p: *const LoadDistributor,
    out_ids: *mut u64,
    out_x: *mut f32,
    out_y: *mut f32,
    out_count: *mut usize,
) {
    if p.is_null() { return; }
    unsafe { (*p).get_entity_positions(out_ids, out_x, out_y, out_count); }
}

#[no_mangle]
pub extern "C" fn manta_pipeline_stats(
    p: *const LoadDistributor,
    out_pressure: *mut f64,
    out_scale: *mut f64,
    out_entities: *mut usize,
    out_perceptions: *mut usize,
) {
    if p.is_null() { return; }
    let (pressure, scale, entities, perceptions) = unsafe { (*p).get_pipeline_stats() };
    unsafe {
        *out_pressure = pressure;
        *out_scale = scale;
        *out_entities = entities;
        *out_perceptions = perceptions;
    }
}
