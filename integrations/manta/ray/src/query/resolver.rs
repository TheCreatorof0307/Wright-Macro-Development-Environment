use crate::core::entity::{Entity, EntityId};
use crate::indices::{InvertedIndex, SpatialIndex, TemporalIndex, TopologicalIndex, VectorIndex};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SpatialConstraint {
    pub center: [f32; 3],
    pub radius: f32,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ModalityWeights {
    pub semantic: f32,
    pub lexical: f32,
    pub spatial: f32,
    pub temporal: f32,
    pub topological: f32,
}

impl Default for ModalityWeights {
    fn default() -> Self {
        Self {
            semantic: 0.35,
            lexical: 0.25,
            spatial: 0.15,
            temporal: 0.1,
            topological: 0.15,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitiveQuery {
    pub semantic_vector: Option<Vec<f32>>,
    pub text_query: Option<String>,
    pub spatial_constraint: Option<SpatialConstraint>,
    pub temporal_range: Option<(u64, u64)>,
    pub topological_query: Option<TopologicalQuery>,
    pub cognitive_weights: ModalityWeights,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologicalQuery {
    pub start_node: Option<String>,
    pub end_node: Option<String>,
    pub pattern: Option<Vec<String>>,
    pub center_node: Option<String>,
    pub radius: Option<usize>,
}

impl Default for CognitiveQuery {
    fn default() -> Self {
        Self {
            semantic_vector: None,
            text_query: None,
            spatial_constraint: None,
            temporal_range: None,
            topological_query: None,
            cognitive_weights: ModalityWeights::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ModalityScores {
    lexical: f32,
    semantic: f32,
    spatial: f32,
    temporal: f32,
    topological: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResult {
    pub entity_id: EntityId,
    pub score: f32,
    pub scores: ModalityScores,
}

pub struct QueryResolver {
    inverted: InvertedIndex,
    vector: VectorIndex,
    spatial: SpatialIndex,
    temporal: TemporalIndex,
    topological: TopologicalIndex,
    entity_store: HashMap<EntityId, Entity>,
    weights: ModalityWeights,
}

impl QueryResolver {
    pub fn new() -> Self {
        Self {
            inverted: InvertedIndex::new(crate::indices::InvertedIndexConfig::default()),
            vector: VectorIndex::new(crate::indices::VectorIndexConfig::default()),
            spatial: SpatialIndex::new(),
            temporal: TemporalIndex::default(),
            topological: TopologicalIndex::new(),
            entity_store: HashMap::new(),
            weights: ModalityWeights::default(),
        }
    }

    pub fn set_weights(&mut self, weights: ModalityWeights) {
        self.weights = weights;
    }

    pub fn get_weights(&self) -> ModalityWeights {
        self.weights
    }

    pub fn add_topological_edge(
        &mut self,
        from: String,
        to: String,
        weight: f32,
        relation: String,
    ) {
        self.topological.add_edge(from, to, weight, relation);
    }

    pub fn find_topological_path(
        &self,
        start: &str,
        end: &str,
        max_depth: usize,
    ) -> Option<Vec<String>> {
        self.topological.find_path(start, end, max_depth)
    }

    pub fn get_subgraph(&self, center: &str, radius: usize) -> Vec<String> {
        self.topological
            .get_subgraph(center, radius)
            .into_iter()
            .collect()
    }

    pub fn get_node_centrality(&self, node_id: &str) -> f32 {
        self.topological.get_centrality(node_id)
    }

    pub fn index_entity(&mut self, entity: Entity) {
        let entity_id = entity.id;

        self.inverted.insert(&entity);
        self.vector.insert(&entity);
        self.spatial.insert(&entity);
        self.temporal.insert(entity_id, entity.metadata.created_at);

        self.entity_store.insert(entity_id, entity);
    }

    pub fn remove_entity(&mut self, entity_id: &EntityId) {
        self.inverted.remove(entity_id);
        self.vector.remove(entity_id);
        self.spatial.remove(entity_id);
        self.temporal.remove(entity_id);
        self.entity_store.remove(entity_id);
    }

    pub fn resolve(&self, query: CognitiveQuery, top_k: usize) -> Vec<SearchResult> {
        let mut candidates: HashMap<EntityId, ModalityScores> = HashMap::new();

        if let Some(ref text) = query.text_query {
            let lexical_results = self.inverted.search(text, top_k * 2);
            for (eid, score) in lexical_results {
                candidates.entry(eid).or_default().lexical = score;
            }
        }

        if let Some(ref vec) = query.semantic_vector {
            let semantic_results = self.vector.search(vec, top_k * 2);
            for (eid, score) in semantic_results {
                candidates.entry(eid).or_default().semantic = score;
            }
        }

        if let Some(ref spatial) = query.spatial_constraint {
            let spatial_results = self.spatial.within_radius(spatial.center, spatial.radius);
            for eid in spatial_results {
                if let Some(entity) = self.entity_store.get(&eid) {
                    let dx = entity.position[0] - spatial.center[0];
                    let dy = entity.position[1] - spatial.center[1];
                    let dz = entity.position[2] - spatial.center[2];
                    let dist = (dx * dx + dy * dy + dz * dz).sqrt();
                    let score = 1.0 / (1.0 + dist);
                    candidates.entry(eid).or_default().spatial = score;
                }
            }
        }

        if let Some((start, end)) = query.temporal_range {
            let temporal_entities = self.temporal.query_time_range(start, end);
            let temp: HashSet<EntityId> = temporal_entities.into_iter().collect();
            candidates.retain(|eid, _| temp.contains(eid));
        }

        let mut results: Vec<SearchResult> = candidates
            .into_iter()
            .filter_map(|(eid, scores)| {
                let final_score = self.fuse_scores(&scores, &self.weights);
                if final_score > 0.0 {
                    Some(SearchResult {
                        entity_id: eid,
                        score: final_score,
                        scores,
                    })
                } else {
                    None
                }
            })
            .collect();

        results.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        results.truncate(top_k);
        results
    }

    fn fuse_scores(&self, scores: &ModalityScores, weights: &ModalityWeights) -> f32 {
        let mut weighted_sum = 0.0;
        let mut total_weight = 0.0;

        if scores.lexical > 0.0 {
            weighted_sum += weights.lexical * scores.lexical.tanh();
            total_weight += weights.lexical;
        }
        if scores.semantic > 0.0 {
            weighted_sum += weights.semantic * scores.semantic.tanh();
            total_weight += weights.semantic;
        }
        if scores.spatial > 0.0 {
            weighted_sum += weights.spatial * scores.spatial.tanh();
            total_weight += weights.spatial;
        }
        if scores.temporal > 0.0 {
            weighted_sum += weights.temporal * scores.temporal.tanh();
            total_weight += weights.temporal;
        }
        if scores.topological > 0.0 {
            weighted_sum += weights.topological * scores.topological.tanh();
            total_weight += weights.topological;
        }

        if total_weight == 0.0 {
            return 0.0;
        }

        let raw = weighted_sum / total_weight;
        1.0 / (1.0 + (-raw).exp())
    }

    pub fn get_entity(&self, entity_id: &EntityId) -> Option<&Entity> {
        self.entity_store.get(entity_id)
    }

    pub fn rrf_fuse(results_list: &[Vec<(EntityId, f32)>], k: f32) -> Vec<(EntityId, f32)> {
        let mut scores: HashMap<EntityId, f32> = HashMap::new();

        for results in results_list {
            for (rank, (eid, score)) in results.iter().enumerate() {
                let rrf_score = score / (k + rank as f32);
                *scores.entry(*eid).or_insert(0.0) += rrf_score;
            }
        }

        let mut fused: Vec<_> = scores.into_iter().collect();
        fused.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        fused
    }

    pub fn stats(&self) -> ResolverStats {
        ResolverStats {
            indexed_entities: self.entity_store.len(),
            inverted_stats: self.inverted.stats(),
            vector_count: self.vector.count(),
            spatial_count: self.spatial.count(),
            temporal_count: self.temporal.count(),
        }
    }
}

impl Default for QueryResolver {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolverStats {
    pub indexed_entities: usize,
    pub inverted_stats: crate::indices::IndexStats,
    pub vector_count: usize,
    pub spatial_count: usize,
    pub temporal_count: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hybrid_query() {
        let mut resolver = QueryResolver::new();

        let entity1 = Entity::new(
            vec![1.0, 0.0, 0.0],
            vec!["red".to_string(), "block".to_string()],
            [1.0, 0.0, 0.0],
            0.9,
            vec![],
        );

        let entity2 = Entity::new(
            vec![0.0, 1.0, 0.0],
            vec!["blue".to_string(), "sphere".to_string()],
            [0.0, 1.0, 0.0],
            0.8,
            vec![],
        );

        resolver.index_entity(entity1);
        resolver.index_entity(entity2);

        let query = CognitiveQuery {
            text_query: Some("red block".to_string()),
            semantic_vector: Some(vec![1.0, 0.0, 0.0]),
            ..Default::default()
        };

        let results = resolver.resolve(query, 10);
        assert!(!results.is_empty());
    }

    #[test]
    fn test_rrf_fusion() {
        let list1 = vec![(EntityId::default(), 1.0), (EntityId::default(), 0.8)];
        let list2 = vec![(EntityId::default(), 0.9), (EntityId::default(), 0.7)];

        let fused = QueryResolver::rrf_fuse(&[list1, list2], 60.0);
        assert!(!fused.is_empty());
    }
}
