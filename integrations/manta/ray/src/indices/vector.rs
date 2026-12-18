use crate::core::entity::{Entity, EntityId};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }

    let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    let mag_a: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let mag_b: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();

    if mag_a == 0.0 || mag_b == 0.0 {
        return 0.0;
    }

    dot / (mag_a * mag_b)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VectorIndexConfig {
    pub max_elements: usize,
    pub m: usize,
    pub ef_construction: usize,
    pub dim: usize,
    pub ef_search: usize,
}

impl Default for VectorIndexConfig {
    fn default() -> Self {
        Self {
            max_elements: 100000,
            m: 16,
            ef_construction: 200,
            dim: 512,
            ef_search: 50,
        }
    }
}

pub struct VectorIndex {
    config: VectorIndexConfig,
    embeddings: HashMap<EntityId, Vec<f32>>,
    id_to_idx: HashMap<EntityId, usize>,
    idx_to_id: HashMap<usize, EntityId>,
    next_idx: usize,
    search_count: AtomicU64,
    avg_search_time_us: AtomicU64,
}

impl VectorIndex {
    pub fn new(config: VectorIndexConfig) -> Self {
        Self {
            config,
            embeddings: HashMap::new(),
            id_to_idx: HashMap::new(),
            idx_to_id: HashMap::new(),
            next_idx: 0,
            search_count: AtomicU64::new(0),
            avg_search_time_us: AtomicU64::new(0),
        }
    }

    pub fn new_default() -> Self {
        Self::new(VectorIndexConfig::default())
    }

    pub fn insert(&mut self, entity: &Entity) {
        if self.embeddings.len() >= self.config.max_elements {
            return;
        }

        let embedding = entity.semantic_embedding.clone();
        if embedding.is_empty() {
            return;
        }

        // Adopt the dimension of the first ingested embedding instead of
        // silently dropping every vector that isn't the compiled default.
        // (The default 512 made vector search return [] for all real callers.)
        if self.embeddings.is_empty() {
            self.config.dim = embedding.len();
        }

        if embedding.len() != self.config.dim {
            return;
        }

        let idx = self.next_idx;
        self.embeddings.insert(entity.id, embedding);
        self.id_to_idx.insert(entity.id, idx);
        self.idx_to_id.insert(idx, entity.id);
        self.next_idx += 1;
    }

    pub fn insert_with_vector(&mut self, entity: &Entity, vector: Vec<f32>) {
        if self.embeddings.len() >= self.config.max_elements {
            return;
        }

        // Dim-adoption (same as insert): the first ingested vector sets
        // the index dimension; later mismatches are still rejected.
        if self.embeddings.is_empty() && !vector.is_empty() {
            self.config.dim = vector.len();
        }

        if vector.len() != self.config.dim {
            return;
        }

        let idx = self.next_idx;
        self.embeddings.insert(entity.id, vector);
        self.id_to_idx.insert(entity.id, idx);
        self.idx_to_id.insert(idx, entity.id);
        self.next_idx += 1;
    }

    pub fn remove(&mut self, entity_id: &EntityId) {
        if let Some(idx) = self.id_to_idx.remove(entity_id) {
            self.idx_to_id.remove(&idx);
            self.embeddings.remove(entity_id);
        }
    }

    pub fn search(&self, query_vec: &[f32], top_k: usize) -> Vec<(EntityId, f32)> {
        if query_vec.is_empty() || self.embeddings.is_empty() {
            return vec![];
        }

        let start = std::time::Instant::now();

        let mut results: Vec<(EntityId, f32)> = self
            .embeddings
            .iter()
            .map(|(id, emb)| {
                let sim = cosine_similarity(query_vec, emb);
                (*id, sim)
            })
            .collect();

        results.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        results.truncate(top_k);

        let elapsed = start.elapsed().as_micros() as f64;
        // Lock-free metrics: parking_lot guards here deadlocked under
        // concurrent resolver reads; atomics are sufficient for stats.
        self.search_count.fetch_add(1, Ordering::Relaxed);
        let count = self.search_count.load(Ordering::Relaxed) as f64;
        let prev = f64::from_bits(self.avg_search_time_us.load(Ordering::Relaxed));
        self.avg_search_time_us.store(
            ((prev * (count - 1.0) + elapsed) / count).to_bits(),
            Ordering::Relaxed,
        );

        results
    }

    pub fn batch_search(&self, queries: &[Vec<f32>], top_k: usize) -> Vec<Vec<(EntityId, f32)>> {
        queries.iter().map(|q| self.search(q, top_k)).collect()
    }

    pub fn modulate_by_cognition(&mut self, chaos_level: f32, _wonder_score: f32) {
        let base_ef = 50;
        let chaos_factor = (chaos_level * 2.0).clamp(0.5, 3.0);
        self.config.ef_search = (base_ef as f32 * chaos_factor) as usize;
    }

    pub fn count(&self) -> usize {
        self.embeddings.len()
    }

    pub fn dim(&self) -> usize {
        self.config.dim
    }

    pub fn get_stats(&self) -> VectorIndexStats {
        VectorIndexStats {
            count: self.count(),
            dim: self.config.dim,
            search_count: self.search_count.load(Ordering::Relaxed),
            avg_search_time_us: f64::from_bits(self.avg_search_time_us.load(Ordering::Relaxed)),
        }
    }

    pub fn vector_count(&self) -> usize {
        self.embeddings.len()
    }

    pub fn clear(&mut self) {
        self.embeddings.clear();
        self.id_to_idx.clear();
        self.idx_to_id.clear();
        self.next_idx = 0;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VectorIndexStats {
    pub count: usize,
    pub dim: usize,
    pub search_count: u64,
    pub avg_search_time_us: f64,
}

impl Default for VectorIndex {
    fn default() -> Self {
        Self::new(VectorIndexConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vector_search() {
        let mut index = VectorIndex::new(VectorIndexConfig {
            dim: 3,
            ..Default::default()
        });

        let entity1 = Entity::new(
            vec![1.0, 0.0, 0.0],
            vec!["test".to_string()],
            [0.0, 0.0, 0.0],
            0.9,
            vec![],
        );

        let entity2 = Entity::new(
            vec![0.0, 1.0, 0.0],
            vec!["test".to_string()],
            [0.0, 0.0, 0.0],
            0.8,
            vec![],
        );

        index.insert(&entity1);
        index.insert(&entity2);

        let results = index.search(&[1.0, 0.0, 0.0], 2);
        assert_eq!(results.len(), 2);
        assert!(results[0].1 >= results[1].1);
    }

    #[test]
    fn test_cosine_similarity() {
        let a = vec![1.0, 0.0, 0.0];
        let b = vec![1.0, 0.0, 0.0];
        let c = vec![0.0, 1.0, 0.0];

        assert!((cosine_similarity(&a, &b) - 1.0).abs() < 0.001);
        assert!(cosine_similarity(&a, &c).abs() < 0.001);
    }

    #[test]
    fn test_batch_search() {
        let mut index = VectorIndex::new(VectorIndexConfig {
            dim: 3,
            ..Default::default()
        });

        index.insert(&Entity::new(
            vec![1.0, 0.0, 0.0],
            vec![],
            [0.0, 0.0, 0.0],
            0.9,
            vec![],
        ));

        let queries = vec![vec![1.0, 0.0, 0.0], vec![0.0, 1.0, 0.0]];

        let results = index.batch_search(&queries, 1);
        assert_eq!(results.len(), 2);
    }
}
