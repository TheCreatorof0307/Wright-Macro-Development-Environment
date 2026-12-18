use crate::core::entity::{Entity, EntityId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type Timestamp = u64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpatialIndexConfig {
    pub bucket_size_ns: u64,
}

impl Default for SpatialIndexConfig {
    fn default() -> Self {
        Self {
            bucket_size_ns: 1_000_000_000,
        }
    }
}

struct SpatialPoint {
    entity_id: EntityId,
    coords: [f32; 3],
}

pub struct SpatialIndex {
    points: Vec<SpatialPoint>,
}

impl SpatialIndex {
    pub fn new() -> Self {
        Self { points: Vec::new() }
    }

    pub fn insert(&mut self, entity: &Entity) {
        let point = SpatialPoint {
            entity_id: entity.id,
            coords: entity.position,
        };
        self.points.push(point);
    }

    pub fn remove(&mut self, entity_id: &EntityId) {
        self.points.retain(|p| p.entity_id != *entity_id);
    }

    pub fn within_radius(&self, center: [f32; 3], radius: f32) -> Vec<EntityId> {
        self.points
            .iter()
            .filter(|p| {
                let dx = p.coords[0] - center[0];
                let dy = p.coords[1] - center[1];
                let dz = p.coords[2] - center[2];
                (dx * dx + dy * dy + dz * dz).sqrt() <= radius
            })
            .map(|p| p.entity_id)
            .collect()
    }

    pub fn nearest(&self, query: [f32; 3], top_k: usize) -> Vec<(EntityId, f32)> {
        let mut with_dist: Vec<_> = self
            .points
            .iter()
            .map(|p| {
                let dx = p.coords[0] - query[0];
                let dy = p.coords[1] - query[1];
                let dz = p.coords[2] - query[2];
                let dist = (dx * dx + dy * dy + dz * dz).sqrt();
                (p.entity_id, dist)
            })
            .collect();

        with_dist.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
        with_dist.truncate(top_k);
        with_dist
    }

    pub fn count(&self) -> usize {
        self.points.len()
    }
}

impl Default for SpatialIndex {
    fn default() -> Self {
        Self::new()
    }
}

pub struct TemporalIndex {
    events: BTreeMap<(EntityId, Timestamp), Timestamp>,
    time_buckets: BTreeMap<Timestamp, Vec<EntityId>>,
    bucket_size_ns: u64,
}

impl TemporalIndex {
    pub fn new(bucket_size_ns: u64) -> Self {
        Self {
            events: BTreeMap::new(),
            time_buckets: BTreeMap::new(),
            bucket_size_ns,
        }
    }

    pub fn insert(&mut self, entity_id: EntityId, timestamp: Timestamp) {
        self.events.insert((entity_id, timestamp), timestamp);

        let bucket = (timestamp / self.bucket_size_ns) * self.bucket_size_ns;
        self.time_buckets
            .entry(bucket)
            .or_insert_with(Vec::new)
            .push(entity_id);
    }

    pub fn remove(&mut self, entity_id: &EntityId) {
        self.events.retain(|(eid, _), _| eid != entity_id);
        for bucket in self.time_buckets.values_mut() {
            bucket.retain(|eid| eid != entity_id);
        }
    }

    pub fn get_state_at(&self, entity_id: &EntityId, timestamp: Timestamp) -> Option<Timestamp> {
        self.events
            .range((*entity_id, 0)..=(*entity_id, timestamp))
            .last()
            .map(|(_, ts)| *ts)
    }

    pub fn query_time_range(&self, start: Timestamp, end: Timestamp) -> Vec<EntityId> {
        let start_bucket = (start / self.bucket_size_ns) * self.bucket_size_ns;
        let end_bucket = (end / self.bucket_size_ns) * self.bucket_size_ns;

        let mut results: Vec<EntityId> = Vec::new();
        let mut seen: std::collections::HashSet<EntityId> = std::collections::HashSet::new();

        for bucket in self.time_buckets.range(start_bucket..=end_bucket) {
            for entity_id in bucket.1 {
                if seen.insert(*entity_id) {
                    results.push(*entity_id);
                }
            }
        }

        results
    }

    pub fn count(&self) -> usize {
        self.events.len()
    }
}

impl Default for TemporalIndex {
    fn default() -> Self {
        Self::new(1_000_000_000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_spatial_nearest() {
        let mut index = SpatialIndex::new();

        let entity1 = Entity::new(vec![], vec![], [0.0, 0.0, 0.0], 0.9, vec![]);
        let entity2 = Entity::new(vec![], vec![], [1.0, 0.0, 0.0], 0.8, vec![]);
        let entity3 = Entity::new(vec![], vec![], [0.0, 1.0, 0.0], 0.7, vec![]);

        index.insert(&entity1);
        index.insert(&entity2);
        index.insert(&entity3);

        let nearest = index.nearest([0.1, 0.0, 0.0], 2);
        assert_eq!(nearest.len(), 2);
    }

    #[test]
    fn test_temporal_query() {
        let mut index = TemporalIndex::default();

        let entity1 = EntityId::new();
        let entity2 = EntityId::new();

        index.insert(entity1, 1000);
        index.insert(entity1, 2000);
        index.insert(entity2, 1500);

        let results = index.query_time_range(500, 2500);
        assert_eq!(results.len(), 2);
    }
}
