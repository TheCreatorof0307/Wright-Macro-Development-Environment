// C-FFI extern "C" entry points validate raw pointers via .is_null()/.as_ref()/.as_mut().
#![allow(clippy::not_unsafe_ptr_arg_deref)]

/// MANTA ECS — Archetype-based Entity Component System
///
/// High-performance ECS written in Rust. Provides:
/// - Archetype storage for cache-friendly iteration
/// - SIMD-optimized queries over contiguous component arrays
/// - C-FFI for Python/Julia/Go bridges
/// - Entity generation counters for safety
/// - Spatial hash grid for neighbor queries
pub mod archetype;
pub mod rasterizer;
pub mod raytracer;
pub mod navigation;
pub mod pipeline;

use std::os::raw::{c_double, c_int, c_ulonglong};
pub use archetype::{SparseWorld, Archetype, ArchetypeRegistry, EntityLocation, EntityId};

// ──────────────────────────────────────────────────────────────
// Component Bit Flags (up to 64 component types)
// ──────────────────────────────────────────────────────────────

pub const BIT_TRANSFORM: u64      = 1 << 0;
pub const BIT_VELOCITY: u64       = 1 << 1;
pub const BIT_ACCELERATION: u64   = 1 << 2;
pub const BIT_SPRITE: u64         = 1 << 3;
pub const BIT_COLLIDER: u64       = 1 << 4;
pub const BIT_RIGIDBODY: u64      = 1 << 5;
pub const BIT_AGENT: u64          = 1 << 6;
pub const BIT_PERCEPTION: u64     = 1 << 7;
pub const BIT_BEHAVIOR_STATE: u64 = 1 << 8;
pub const BIT_COGNITIVE_ACTION: u64 = 1 << 9;
pub const BIT_HEALTH: u64         = 1 << 10;
pub const BIT_INVENTORY: u64      = 1 << 11;
pub const BIT_TAG: u64            = 1 << 12;
pub const BIT_TIMER: u64          = 1 << 13;

// ──────────────────────────────────────────────────────────────
// C FFI — Python/Julia/Go bridge
// ──────────────────────────────────────────────────────────────

pub struct MantaHandle {
    pub world: SparseWorld,
}

/// Return error code instead of panicking. 0 = success, negative = error.
pub const E_OK: c_int = 0;
pub const E_NULL_PTR: c_int = -1;
pub const E_NOT_FOUND: c_int = -2;
pub const E_OUT_OF_BOUNDS: c_int = -3;

#[no_mangle]
pub extern "C" fn manta_world_new(cell_size: c_double, grid_size: c_int) -> *mut MantaHandle {
    Box::into_raw(Box::new(MantaHandle {
        world: SparseWorld::new(cell_size, grid_size),
    }))
}

#[no_mangle]
pub extern "C" fn manta_world_free(handle: *mut MantaHandle) {
    if !handle.is_null() {
        unsafe { drop(Box::from_raw(handle)) };
    }
}

#[no_mangle]
pub extern "C" fn manta_create_entity(handle: *mut MantaHandle, bits: c_ulonglong, tag_hash: c_ulonglong) -> c_ulonglong {
    let h = match unsafe { handle.as_mut() } {
        Some(h) => h,
        None => return u64::MAX, // sentinel for null handle
    };
    h.world.create_entity(bits, tag_hash)
}

#[no_mangle]
pub extern "C" fn manta_remove_entity(handle: *mut MantaHandle, id: c_ulonglong) -> c_int {
    let h = match unsafe { handle.as_mut() } {
        Some(h) => h,
        None => return E_NULL_PTR,
    };
    if h.world.remove_entity(id) {
        E_OK
    } else {
        E_NOT_FOUND
    }
}

#[no_mangle]
pub extern "C" fn manta_entity_count(handle: *mut MantaHandle) -> c_int {
    let h = match unsafe { handle.as_ref() } {
        Some(h) => h,
        None => return 0,
    };
    h.world.entity_count() as c_int
}

#[no_mangle]
pub extern "C" fn manta_integrate(handle: *mut MantaHandle, delta: c_double) {
    let h = match unsafe { handle.as_mut() } {
        Some(h) => h,
        None => return,
    };
    h.world.integrate(delta);
}

#[no_mangle]
pub extern "C" fn manta_archetype_count(handle: *mut MantaHandle) -> c_int {
    let h = match unsafe { handle.as_ref() } {
        Some(h) => h,
        None => return 0,
    };
    h.world.registry.archetype_count() as c_int
}

#[no_mangle]
pub extern "C" fn manta_query_nearby(
    handle: *mut MantaHandle,
    x: c_double, y: c_double, radius: c_double,
    bits: c_ulonglong,
    out_ids: *mut c_ulonglong,
    out_x: *mut c_double,
    out_y: *mut c_double,
    max_results: c_int,
) -> c_int {
    let h = match unsafe { handle.as_ref() } {
        Some(h) => h,
        None => return E_NULL_PTR,
    };
    // Null output pointer check
    if out_ids.is_null() || out_x.is_null() || out_y.is_null() {
        return E_NULL_PTR;
    }
    if max_results <= 0 {
        return E_OUT_OF_BOUNDS;
    }
    let results = h.world.query_nearby(x, y, radius, bits);
    let count = (results.len() as c_int).min(max_results);
    for (i, &(eid, ex, ey)) in results.iter().take(count as usize).enumerate() {
        unsafe {
            *out_ids.add(i) = eid as c_ulonglong;
            *out_x.add(i) = ex;
            *out_y.add(i) = ey;
        }
    }
    count
}
