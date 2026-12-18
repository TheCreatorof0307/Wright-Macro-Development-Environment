/// MANTA ECS — Archetype Storage Layer
///
/// Proper archetype-based entity storage:
/// - Each unique component combination = one archetype
/// - Components stored in contiguous Vecs per archetype
/// - SIMD-friendly iteration over archetype rows
/// - Entity → archetype → row index mapping for O(1) access
/// - Sparse set for fast entity lookups

use std::collections::HashMap;

#[inline]
fn swap_remove_at<T>(vec: &mut Vec<T>, idx: usize) {
    if idx < vec.len() {
        vec.swap_remove(idx);
    }
}

// ──────────────────────────────────────────────────────────────
// Entity ID with generation counter (prevents use-after-free)
// ──────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct EntityId {
    id: u32,
    generation: u32,
}

impl EntityId {
    pub fn new(id: u32) -> Self {
        Self { id, generation: 0 }
    }
    pub fn index(&self) -> u32 { self.id }
    pub fn generation(&self) -> u32 { self.generation }
}

// ──────────────────────────────────────────────────────────────
// Component storage — contiguous arrays per archetype
// ──────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default)]
pub struct TransformData {
    pub x: Vec<f64>, pub y: Vec<f64>, pub z: Vec<f64>,
    pub rotation: Vec<f64>, pub scale_x: Vec<f64>, pub scale_y: Vec<f64>,
}

#[derive(Clone, Debug, Default)]
pub struct VelocityData {
    pub vx: Vec<f64>, pub vy: Vec<f64>, pub vz: Vec<f64>, pub angular: Vec<f64>,
}

#[derive(Clone, Debug, Default)]
pub struct SpriteData {
    pub character: Vec<u32>, pub color_index: Vec<u8>,
    pub layer: Vec<u8>, pub visible: Vec<bool>,
}

#[derive(Clone, Debug, Default)]
pub struct ColliderData {
    pub shape: Vec<u8>, pub width: Vec<f64>, pub height: Vec<f64>,
    pub radius: Vec<f64>, pub offset_x: Vec<f64>, pub offset_y: Vec<f64>,
    pub solid: Vec<bool>, pub trigger: Vec<bool>, pub layer: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct RigidBodyData {
    pub mass: Vec<f64>, pub drag: Vec<f64>,
    pub gravity_scale: Vec<f64>, pub bounce: Vec<f64>,
}

#[derive(Clone, Debug, Default)]
pub struct AgentData {
    pub identity_hash: Vec<u64>, pub mood: Vec<f64>,
    pub awareness: Vec<f64>, pub intelligence: Vec<f64>,
}

// ──────────────────────────────────────────────────────────────
// Archetype — one per unique component combination
// ──────────────────────────────────────────────────────────────

pub struct Archetype {
    pub bits: u64,
    pub entities: Vec<u64>,
    pub transforms: TransformData,
    pub velocities: VelocityData,
    pub sprites: SpriteData,
    pub colliders: ColliderData,
    pub rigidbodies: RigidBodyData,
    pub agents: AgentData,
}

impl Archetype {
    pub fn new(bits: u64) -> Self {
        Self {
            bits,
            entities: Vec::new(),
            transforms: TransformData::default(),
            velocities: VelocityData::default(),
            sprites: SpriteData::default(),
            colliders: ColliderData::default(),
            rigidbodies: RigidBodyData::default(),
            agents: AgentData::default(),
        }
    }

    pub fn len(&self) -> usize { self.entities.len() }
    pub fn is_empty(&self) -> bool { self.entities.is_empty() }

    pub fn add_entity(&mut self, entity_id: u64) -> usize {
        let idx = self.entities.len();
        self.entities.push(entity_id);
        // Allocate space for each component type
        if self.has_transform() {
            self.transforms.x.push(0.0);
            self.transforms.y.push(0.0);
            self.transforms.z.push(0.0);
            self.transforms.rotation.push(0.0);
            self.transforms.scale_x.push(1.0);
            self.transforms.scale_y.push(1.0);
        }
        if self.has_velocity() {
            self.velocities.vx.push(0.0);
            self.velocities.vy.push(0.0);
            self.velocities.vz.push(0.0);
            self.velocities.angular.push(0.0);
        }
        if self.has_sprite() {
            self.sprites.character.push(0);
            self.sprites.color_index.push(0);
            self.sprites.layer.push(0);
            self.sprites.visible.push(true);
        }
        if self.has_collider() {
            self.colliders.shape.push(0);
            self.colliders.width.push(1.0);
            self.colliders.height.push(1.0);
            self.colliders.radius.push(0.5);
            self.colliders.offset_x.push(0.0);
            self.colliders.offset_y.push(0.0);
            self.colliders.solid.push(true);
            self.colliders.trigger.push(false);
            self.colliders.layer.push(0);
        }
        if self.has_rigidbody() {
            self.rigidbodies.mass.push(1.0);
            self.rigidbodies.drag.push(0.0);
            self.rigidbodies.gravity_scale.push(1.0);
            self.rigidbodies.bounce.push(0.0);
        }
        if self.has_agent() {
            self.agents.identity_hash.push(0);
            self.agents.mood.push(0.5);
            self.agents.awareness.push(0.0);
            self.agents.intelligence.push(0.5);
        }
        idx
    }

    pub fn remove_entity(&mut self, idx: usize) -> Option<u64> {
        if idx >= self.entities.len() {
            return None;
        }
        let entity = self.entities.swap_remove(idx);
        // Swap-remove for O(1) removal on all component arrays so indices stay aligned with entities
        if self.has_transform() {
            swap_remove_at(&mut self.transforms.x, idx);
            swap_remove_at(&mut self.transforms.y, idx);
            swap_remove_at(&mut self.transforms.z, idx);
            swap_remove_at(&mut self.transforms.rotation, idx);
            swap_remove_at(&mut self.transforms.scale_x, idx);
            swap_remove_at(&mut self.transforms.scale_y, idx);
        }
        if self.has_velocity() {
            swap_remove_at(&mut self.velocities.vx, idx);
            swap_remove_at(&mut self.velocities.vy, idx);
            swap_remove_at(&mut self.velocities.vz, idx);
            swap_remove_at(&mut self.velocities.angular, idx);
        }
        if self.has_sprite() {
            swap_remove_at(&mut self.sprites.character, idx);
            swap_remove_at(&mut self.sprites.color_index, idx);
            swap_remove_at(&mut self.sprites.layer, idx);
            swap_remove_at(&mut self.sprites.visible, idx);
        }
        if self.has_collider() {
            swap_remove_at(&mut self.colliders.shape, idx);
            swap_remove_at(&mut self.colliders.width, idx);
            swap_remove_at(&mut self.colliders.height, idx);
            swap_remove_at(&mut self.colliders.radius, idx);
            swap_remove_at(&mut self.colliders.offset_x, idx);
            swap_remove_at(&mut self.colliders.offset_y, idx);
            swap_remove_at(&mut self.colliders.solid, idx);
            swap_remove_at(&mut self.colliders.trigger, idx);
            swap_remove_at(&mut self.colliders.layer, idx);
        }
        if self.has_rigidbody() {
            swap_remove_at(&mut self.rigidbodies.mass, idx);
            swap_remove_at(&mut self.rigidbodies.drag, idx);
            swap_remove_at(&mut self.rigidbodies.gravity_scale, idx);
            swap_remove_at(&mut self.rigidbodies.bounce, idx);
        }
        if self.has_agent() {
            swap_remove_at(&mut self.agents.mood, idx);
            swap_remove_at(&mut self.agents.awareness, idx);
            swap_remove_at(&mut self.agents.intelligence, idx);
            swap_remove_at(&mut self.agents.identity_hash, idx);
        }
        Some(entity)
    }

    // Bit flag checks
    pub fn has_transform(&self) -> bool { self.bits & (1 << 0) != 0 }
    pub fn has_velocity(&self) -> bool { self.bits & (1 << 1) != 0 }
    pub fn has_sprite(&self) -> bool { self.bits & (1 << 3) != 0 }
    pub fn has_collider(&self) -> bool { self.bits & (1 << 4) != 0 }
    pub fn has_rigidbody(&self) -> bool { self.bits & (1 << 5) != 0 }
    pub fn has_agent(&self) -> bool { self.bits & (1 << 6) != 0 }

    pub fn matches(&self, required: u64) -> bool {
        self.bits & required == required
    }
}

// ──────────────────────────────────────────────────────────────
// Archetype Registry — manages archetype creation and lookup
// ──────────────────────────────────────────────────────────────

pub struct ArchetypeRegistry {
    archetypes: Vec<Archetype>,
    archetype_map: HashMap<u64, usize>, // bits → archetype index
}

impl ArchetypeRegistry {
    pub fn new() -> Self {
        Self {
            archetypes: Vec::new(),
            archetype_map: HashMap::new(),
        }
    }

    pub fn get_or_create(&mut self, bits: u64) -> &mut Archetype {
        if let Some(&idx) = self.archetype_map.get(&bits) {
            &mut self.archetypes[idx]
        } else {
            let idx = self.archetypes.len();
            self.archetype_map.insert(bits, idx);
            self.archetypes.push(Archetype::new(bits));
            &mut self.archetypes[idx]
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &Archetype> {
        self.archetypes.iter()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Archetype> {
        self.archetypes.iter_mut()
    }

    pub fn query(&self, required_bits: u64) -> impl Iterator<Item = &Archetype> {
        self.archetypes.iter().filter(move |a| a.matches(required_bits))
    }

    pub fn total_entities(&self) -> usize {
        self.archetypes.iter().map(|a| a.len()).sum()
    }

    pub fn find_archetype(&self, bits: u64) -> Option<&Archetype> {
        self.archetype_map.get(&bits).map(|&i| &self.archetypes[i])
    }

    pub fn archetype_count(&self) -> usize {
        self.archetypes.len()
    }
}

// ──────────────────────────────────────────────────────────────
// Entity Location — tracks which archetype and row index
// ──────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug)]
pub struct EntityLocation {
    pub archetype_idx: usize,
    pub row: usize,
    pub generation: u32,
}

// ──────────────────────────────────────────────────────────────
// Sparse World — archetype storage + entity location map
// ──────────────────────────────────────────────────────────────

pub struct SparseWorld {
    pub registry: ArchetypeRegistry,
    pub locations: HashMap<u64, EntityLocation>,
    pub generations: Vec<u32>,
    pub next_id: u64,
    spatial: HashMap<(i32, i32), Vec<u64>>,
    pub cell_size: f64,
    pub grid_size: i32,
    pub spatial_dirty: bool,
    pub integrate_count: usize,
}

impl SparseWorld {
    pub fn new(cell_size: f64, grid_size: i32) -> Self {
        Self {
            registry: ArchetypeRegistry::new(),
            locations: HashMap::new(),
            generations: Vec::new(),
            next_id: 0,
            spatial: HashMap::new(),
            cell_size,
            grid_size,
            spatial_dirty: true,
            integrate_count: 0,
        }
    }

    pub fn create_entity(&mut self, bits: u64, tag_hash: u64) -> u64 {
        let _tag = tag_hash; // reserved for future use
        let id = self.next_id;
        self.next_id += 1;

        // Find or create archetype
        let arch_idx = {
            let idx = self.registry.archetypes.iter().position(|a| a.bits == bits);
            match idx {
                Some(i) => i,
                None => {
                    let i = self.registry.archetypes.len();
                    self.registry.archetype_map.insert(bits, i);
                    self.registry.archetypes.push(Archetype::new(bits));
                    i
                }
            }
        };

        let arch = &mut self.registry.archetypes[arch_idx];
        let row = arch.add_entity(id);

        self.locations.insert(id, EntityLocation {
            archetype_idx: arch_idx, row, generation: 0,
        });
        if id as usize >= self.generations.len() {
            self.generations.push(0);
        }
        self.spatial_dirty = true;  // Mark spatial dirty on new entity
        id
    }

    #[inline]
    fn effective_cell_size(&self) -> f64 {
        if self.cell_size > 0.0 && self.cell_size.is_finite() {
            self.cell_size
        } else {
            1.0
        }
    }

    #[inline]
    fn effective_grid_size(&self) -> i32 {
        if self.grid_size > 0 {
            self.grid_size
        } else {
            1
        }
    }

    #[inline]
    fn cell_coord(&self, x: f64, y: f64) -> (i32, i32) {
        if !x.is_finite() || !y.is_finite() {
            return (0, 0);
        }
        let cs = self.effective_cell_size();
        let gs = self.effective_grid_size();
        let cx = ((x / cs).floor() as i32).rem_euclid(gs);
        let cy = ((y / cs).floor() as i32).rem_euclid(gs);
        (cx, cy)
    }

    pub fn remove_entity(&mut self, id: u64) -> bool {
        let loc = match self.locations.get(&id) {
            Some(&l) => l,
            None => return false,
        };

        let arch_idx = loc.archetype_idx;
        let row = loc.row;
        if arch_idx >= self.registry.archetypes.len() {
            self.locations.remove(&id);
            return false;
        }

        let arch_len = self.registry.archetypes[arch_idx].len();
        if row >= arch_len {
            self.locations.remove(&id);
            return false;
        }

        let has_transform = self.registry.archetypes[arch_idx].has_transform();

        // Remove the target entity from its spatial cell before mutating the archetype.
        if has_transform && row < self.registry.archetypes[arch_idx].transforms.x.len() {
            let x = self.registry.archetypes[arch_idx].transforms.x[row];
            let y = self.registry.archetypes[arch_idx].transforms.y[row];
            let cell_key = self.cell_coord(x, y);
            if let Some(cell) = self.spatial.get_mut(&cell_key) {
                cell.retain(|&eid| eid != id);
            }
        }

        // Capture the entity that will be swapped into `row` and its spatial cell BEFORE swap.
        let last_row = arch_len - 1;
        let swapped_info = if row != last_row && last_row < self.registry.archetypes[arch_idx].entities.len() {
            let arch = &self.registry.archetypes[arch_idx];
            let sid = arch.entities[last_row];
            let old_cell = if has_transform && last_row < arch.transforms.x.len() {
                Some(self.cell_coord(arch.transforms.x[last_row], arch.transforms.y[last_row]))
            } else {
                None
            };
            Some((sid, old_cell))
        } else {
            None
        };

        // Remove from archetype (swap_remove moves last_row -> row).
        self.registry.archetypes[arch_idx].remove_entity(row);

        // Update swapped entity's location and spatial index without duplicating entries.
        if let Some((swapped_id, old_cell)) = swapped_info {
            if let Some(swapped_loc) = self.locations.get_mut(&swapped_id) {
                swapped_loc.row = row;
            }
            if has_transform && row < self.registry.archetypes[arch_idx].transforms.x.len() {
                let new_x = self.registry.archetypes[arch_idx].transforms.x[row];
                let new_y = self.registry.archetypes[arch_idx].transforms.y[row];
                let new_cell = self.cell_coord(new_x, new_y);
                if let Some(prev_cell) = old_cell {
                    if prev_cell != new_cell {
                        if let Some(cell) = self.spatial.get_mut(&prev_cell) {
                            cell.retain(|&eid| eid != swapped_id);
                        }
                    }
                }
                let cell = self.spatial.entry(new_cell).or_default();
                if !cell.contains(&swapped_id) {
                    cell.push(swapped_id);
                }
            }
        }

        // Increment generation to invalidate stale references.
        if (id as usize) < self.generations.len() {
            self.generations[id as usize] += 1;
        }

        self.locations.remove(&id);
        true
    }

    pub fn entity_count(&self) -> usize {
        self.registry.total_entities()
    }

    // SIMD-style iteration over all entities with required components
    pub fn integrate(&mut self, delta: f64) {
        self.integrate_count += 1;
        for arch in self.registry.iter_mut() {
            if arch.has_transform() && arch.has_velocity() {
                let count = arch.len();
                for i in 0..count {
                    // Position integration
                    arch.transforms.x[i] += arch.velocities.vx[i] * delta;
                    arch.transforms.y[i] += arch.velocities.vy[i] * delta;
                    arch.transforms.z[i] += arch.velocities.vz[i] * delta;
                    arch.transforms.rotation[i] += arch.velocities.angular[i] * delta;

                    // Drag application
                    if arch.has_rigidbody() {
                        let drag = 1.0 - arch.rigidbodies.drag[i] * delta;
                        arch.velocities.vx[i] *= drag;
                        arch.velocities.vy[i] *= drag;
                        arch.velocities.angular[i] *= drag;
                    }
                }
            }
        }
        // Rebuild spatial every 10 frames instead of every frame
        if self.integrate_count % 10 == 0 || self.spatial_dirty {
            self.rebuild_spatial();
            self.spatial_dirty = false;
        }
    }

    pub fn update_spatial(&mut self) {
        // Rebuild every frame for correctness. For large worlds,
        // caller should rebuild less frequently or use incremental updates.
        self.rebuild_spatial();
    }

    pub fn rebuild_spatial(&mut self) {
        self.spatial.clear();
        let cs = self.effective_cell_size();
        let gs = self.effective_grid_size();
        for arch in self.registry.iter() {
            if !arch.has_transform() {
                continue;
            }
            let count = arch.len().min(arch.transforms.x.len()).min(arch.transforms.y.len());
            for i in 0..count {
                let x = arch.transforms.x[i];
                let y = arch.transforms.y[i];
                if !x.is_finite() || !y.is_finite() {
                    continue;
                }
                let cx = ((x / cs).floor() as i32).rem_euclid(gs);
                let cy = ((y / cs).floor() as i32).rem_euclid(gs);
                self.spatial.entry((cx, cy)).or_default().push(arch.entities[i]);
            }
        }
    }

    pub fn query_nearby(&self, x: f64, y: f64, radius: f64, bits: u64) -> Vec<(u64, f64, f64)> {
        if !x.is_finite() || !y.is_finite() || !radius.is_finite() || radius < 0.0 {
            return Vec::new();
        }
        let cs = self.effective_cell_size();
        let gs = self.effective_grid_size();
        let cell_r = ((radius / cs).ceil() as i32).max(1);
        let (cx, cy) = self.cell_coord(x, y);
        let mut results = Vec::new();
        let radius_sq = radius * radius;

        let span = 2 * cell_r + 1;
        let dx_range: std::ops::RangeInclusive<i32> = if span >= gs { 0..=(gs - 1) } else { -cell_r..=cell_r };
        let dy_range: std::ops::RangeInclusive<i32> = if span >= gs { 0..=(gs - 1) } else { -cell_r..=cell_r };

        for dx in dx_range {
            let ncx = if span >= gs { dx } else { (cx + dx).rem_euclid(gs) };
            for dy in dy_range.clone() {
                let ncy = if span >= gs { dy } else { (cy + dy).rem_euclid(gs) };
                if let Some(ids) = self.spatial.get(&(ncx, ncy)) {
                    for &id in ids {
                        if let Some(loc) = self.locations.get(&id) {
                            if loc.archetype_idx >= self.registry.archetypes.len() {
                                continue;
                            }
                            let arch = &self.registry.archetypes[loc.archetype_idx];
                            if arch.matches(bits)
                                && arch.has_transform()
                                && loc.row < arch.transforms.x.len()
                                && loc.row < arch.transforms.y.len()
                            {
                                let ex = arch.transforms.x[loc.row];
                                let ey = arch.transforms.y[loc.row];
                                let dist_sq = (ex - x).powi(2) + (ey - y).powi(2);
                                if dist_sq <= radius_sq {
                                    results.push((id, ex, ey));
                                }
                            }
                        }
                    }
                }
            }
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_TRANSFORM: u64 = 1 << 0;
    const TEST_VELOCITY: u64 = 1 << 1;
    const TEST_SPRITE: u64 = 1 << 3;
    const TEST_COLLIDER: u64 = 1 << 4;
    const TEST_RIGIDBODY: u64 = 1 << 5;
    const TEST_AGENT: u64 = 1 << 6;

    #[test]
    fn remove_entity_with_transforms_preserves_alignment_and_spatial_uniqueness() {
        let mut world = SparseWorld::new(0.1, 32);
        let bits = TEST_TRANSFORM | TEST_VELOCITY | TEST_SPRITE | TEST_COLLIDER | TEST_RIGIDBODY | TEST_AGENT;
        let e0 = world.create_entity(bits, 10);
        let e1 = world.create_entity(bits, 20);
        let e2 = world.create_entity(bits, 30);

        {
            let arch = &mut world.registry.archetypes[0];
            arch.transforms.x = vec![0.15, 0.25, 0.35];
            arch.transforms.y = vec![0.15, 0.25, 0.35];
            arch.velocities.vx = vec![1.0, 2.0, 3.0];
            arch.sprites.character = vec![65, 66, 67];
            arch.colliders.radius = vec![0.1, 0.2, 0.3];
            arch.rigidbodies.mass = vec![10.0, 20.0, 30.0];
            arch.agents.identity_hash = vec![100, 200, 300];
        }
        world.rebuild_spatial();

        assert!(world.remove_entity(e0));
        assert_eq!(world.entity_count(), 2);
        assert!(!world.remove_entity(e0));

        let loc2 = world.locations.get(&e2).expect("e2 location missing");
        assert_eq!(loc2.row, 0);
        let loc1 = world.locations.get(&e1).expect("e1 location missing");
        assert_eq!(loc1.row, 1);

        let arch = &world.registry.archetypes[0];
        assert_eq!(arch.entities, vec![e2, e1]);
        assert_eq!(arch.transforms.x, vec![0.35, 0.25]);
        assert_eq!(arch.velocities.vx, vec![3.0, 2.0]);
        assert_eq!(arch.sprites.character, vec![67, 66]);
        assert_eq!(arch.colliders.radius, vec![0.3, 0.2]);
        assert_eq!(arch.rigidbodies.mass, vec![30.0, 20.0]);
        assert_eq!(arch.agents.identity_hash, vec![300, 200]);

        let cell_e2 = world.spatial.get(&(3, 3)).expect("e2 spatial cell missing");
        assert_eq!(cell_e2.iter().filter(|&&id| id == e2).count(), 1);
        assert!(world.spatial.get(&(1, 1)).map_or(true, |c| !c.contains(&e0)));

        let nearby = world.query_nearby(0.3, 0.3, 0.5, TEST_TRANSFORM);
        let ids: Vec<u64> = nearby.iter().map(|r| r.0).collect();
        assert_eq!(ids.iter().filter(|&&id| id == e2).count(), 1);
        assert_eq!(ids.iter().filter(|&&id| id == e1).count(), 1);
        assert!(!ids.contains(&e0));
    }

    #[test]
    fn remove_entity_without_transforms_does_not_panic_and_preserves_components() {
        let mut world = SparseWorld::new(0.1, 32);
        let bits = TEST_VELOCITY | TEST_SPRITE | TEST_COLLIDER | TEST_RIGIDBODY | TEST_AGENT;
        let e0 = world.create_entity(bits, 1);
        let e1 = world.create_entity(bits, 2);
        let e2 = world.create_entity(bits, 3);

        {
            let arch = &mut world.registry.archetypes[0];
            arch.velocities.vx = vec![1.0, 2.0, 3.0];
            arch.sprites.character = vec![10, 20, 30];
            arch.colliders.width = vec![1.5, 2.5, 3.5];
            arch.rigidbodies.mass = vec![5.0, 6.0, 7.0];
            arch.agents.mood = vec![0.1, 0.2, 0.3];
        }

        assert!(world.remove_entity(e1));
        assert_eq!(world.entity_count(), 2);

        let arch = &world.registry.archetypes[0];
        assert_eq!(arch.entities, vec![e0, e2]);
        assert_eq!(arch.velocities.vx, vec![1.0, 3.0]);
        assert_eq!(arch.sprites.character, vec![10, 30]);
        assert_eq!(arch.colliders.width, vec![1.5, 3.5]);
        assert_eq!(arch.rigidbodies.mass, vec![5.0, 7.0]);
        assert_eq!(arch.agents.mood, vec![0.1, 0.3]);

        assert!(world.remove_entity(e0));
        assert!(world.remove_entity(e2));
        assert_eq!(world.entity_count(), 0);
        assert!(world.registry.archetypes[0].is_empty());
        assert!(world.registry.archetypes[0].agents.mood.is_empty());
    }

    #[test]
    fn remove_entity_same_cell_swap_never_duplicates_spatial_entry() {
        let mut world = SparseWorld::new(1.0, 16);
        let e0 = world.create_entity(TEST_TRANSFORM, 0);
        let e1 = world.create_entity(TEST_TRANSFORM, 0);
        {
            let arch = &mut world.registry.archetypes[0];
            arch.transforms.x = vec![0.2, 0.4];
            arch.transforms.y = vec![0.2, 0.4];
        }
        world.rebuild_spatial();

        assert!(world.remove_entity(e0));
        let cell = world.spatial.get(&(0, 0)).expect("cell (0,0) missing");
        assert_eq!(cell, &vec![e1]);
    }
}
