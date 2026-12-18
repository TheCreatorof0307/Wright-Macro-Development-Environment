use crate::core::entity::{Entity, EntityId};
use crate::query::resolver::{CognitiveQuery, ModalityWeights, QueryResolver, SearchResult};
use parking_lot::RwLock;
use pyo3::prelude::*;
use std::sync::Arc;
use uuid::Uuid;

pub struct PyRayEngine {
    pub resolver: Arc<RwLock<QueryResolver>>,
}

impl PyRayEngine {
    pub fn new() -> Self {
        Self {
            resolver: Arc::new(RwLock::new(QueryResolver::new())),
        }
    }
}

#[pyclass]
pub struct PyRayEngineWrapper(PyRayEngine);

#[pymethods]
impl PyRayEngineWrapper {
    #[new]
    fn new() -> Self {
        PyRayEngineWrapper(PyRayEngine::new())
    }

    fn index_entity(
        &self,
        _id: String,
        text: Option<String>,
        vector: Option<Vec<f32>>,
        x: Option<f32>,
        y: Option<f32>,
        z: Option<f32>,
        _timestamp: Option<i64>,
    ) -> PyResult<()> {
        let text_tokens = text
            .map(|t| t.split_whitespace().map(String::from).collect())
            .unwrap_or_default();
        let embedding = vector.unwrap_or_default();
        let position = [x.unwrap_or(0.0), y.unwrap_or(0.0), z.unwrap_or(0.0)];

        // Honor the caller's id: real UUIDs pass through, anything else
        // becomes a deterministic v5 UUID (recomputable client-side via
        // uuid.uuid5(uuid.NAMESPACE_URL, caller_id)). Random v4s made
        // search results unmappable to what the caller indexed.
        let eid = EntityId::from_string(&_id).unwrap_or_else(|| {
            EntityId(Uuid::new_v5(&Uuid::NAMESPACE_URL, _id.as_bytes()))
        });
        let mut entity = Entity::new(embedding, text_tokens, position, 1.0, vec![]);
        entity.id = eid;

        self.0.resolver.write().index_entity(entity);
        Ok(())
    }

    fn search(&self, query: String, limit: usize) -> PyResult<Vec<PySearchResult>> {
        let cognitive_query = CognitiveQuery {
            text_query: Some(query),
            ..Default::default()
        };

        let results = self.0.resolver.read().resolve(cognitive_query, limit);
        Ok(results.into_iter().map(|r| PySearchResult(r)).collect())
    }

    fn vector_search(&self, query_vector: Vec<f32>, limit: usize) -> PyResult<Vec<(String, f32)>> {
        let cognitive_query = CognitiveQuery {
            semantic_vector: Some(query_vector),
            ..Default::default()
        };

        let results = self.0.resolver.read().resolve(cognitive_query, limit);
        Ok(results
            .into_iter()
            .map(|r| (r.entity_id.0.to_string(), r.score))
            .collect())
    }

    /// Combined lexical + semantic query — the only FFI path where
    /// soul modulation (modulate_by_soul) can move results, because
    /// score fusion normalizes over present modalities and single-
    /// modality queries are weight-invariant by construction.
    fn hybrid_search(
        &self,
        query: String,
        query_vector: Vec<f32>,
        limit: usize,
    ) -> PyResult<Vec<PySearchResult>> {
        let cognitive_query = CognitiveQuery {
            text_query: Some(query),
            semantic_vector: Some(query_vector),
            ..Default::default()
        };

        let results = self.0.resolver.read().resolve(cognitive_query, limit);
        Ok(results.into_iter().map(|r| PySearchResult(r)).collect())
    }

    fn get_stats(&self) -> PyResult<(usize, usize, usize, usize)> {
        let stats = self.0.resolver.read().stats();
        Ok((
            stats.indexed_entities,
            stats.vector_count,
            stats.spatial_count,
            stats.temporal_count,
        ))
    }

    fn clear(&self) -> PyResult<()> {
        let mut resolver = self.0.resolver.write();
        *resolver = QueryResolver::new();
        Ok(())
    }

    fn add_topological_edge(
        &self,
        from: String,
        to: String,
        weight: f32,
        relation: String,
    ) -> PyResult<()> {
        self.0
            .resolver
            .write()
            .add_topological_edge(from, to, weight, relation);
        Ok(())
    }

    fn find_path(
        &self,
        start: String,
        end: String,
        max_depth: usize,
    ) -> PyResult<Option<Vec<String>>> {
        let path = self
            .0
            .resolver
            .read()
            .find_topological_path(&start, &end, max_depth);
        Ok(path)
    }

    fn get_subgraph(&self, center: String, radius: usize) -> PyResult<Vec<String>> {
        let nodes = self.0.resolver.read().get_subgraph(&center, radius);
        Ok(nodes)
    }

    fn get_centrality(&self, node: String) -> PyResult<f32> {
        let centrality = self.0.resolver.read().get_node_centrality(&node);
        Ok(centrality)
    }

    fn modulate_by_soul(
        &self,
        wonder_level: f32,
        resonance_score: f32,
        chaos_level: f32,
    ) -> PyResult<String> {
        let mut resolver = self.0.resolver.write();

        let lexical_weight = 0.3 + (wonder_level * 0.2);
        let semantic_weight = 0.4 - (wonder_level * 0.1) + (resonance_score * 0.05);
        let spatial_weight = 0.2 * (1.0 - chaos_level * 0.5).clamp(0.1, 1.0);
        let temporal_weight = 0.1 + (wonder_level * 0.1);
        let topological_weight = 0.15;

        let weights = ModalityWeights {
            semantic: semantic_weight.clamp(0.1, 0.6),
            lexical: lexical_weight.clamp(0.1, 0.5),
            spatial: spatial_weight.clamp(0.05, 0.3),
            temporal: temporal_weight.clamp(0.05, 0.2),
            topological: topological_weight,
        };

        resolver.set_weights(weights);

        Ok(format!(
            "Modulated: lexical={:.2}, semantic={:.2}, spatial={:.2}, temporal={:.2}, topological={:.2}",
            weights.lexical, weights.semantic, weights.spatial, weights.temporal, weights.topological
        ))
    }
}

#[pyclass]
pub struct PySearchResult(SearchResult);

#[pymethods]
impl PySearchResult {
    #[getter]
    fn entity_id(&self) -> String {
        self.0.entity_id.0.to_string()
    }

    #[getter]
    fn score(&self) -> f32 {
        self.0.score
    }
}

#[pymodule]
#[pyo3(name = "ray_py")]
pub fn ray_py(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyRayEngineWrapper>()?;
    m.add_class::<PySearchResult>()?;
    Ok(())
}
