pub mod core;
pub mod indices;
pub mod query;
pub mod storage;

#[cfg(feature = "python")]
pub mod ffi;

pub use core::{Entity, EntityDelta, EntityId, EntityMetadata};
pub use query::{CognitiveQuery, ModalityWeights, QueryResolver, SearchResult};

pub struct RayEngine {
    resolver: QueryResolver,
}

impl RayEngine {
    pub fn new() -> Self {
        Self {
            resolver: QueryResolver::new(),
        }
    }

    pub fn index_entity(&mut self, entity: Entity) {
        self.resolver.index_entity(entity);
    }

    pub fn search(&self, query: CognitiveQuery, top_k: usize) -> Vec<SearchResult> {
        self.resolver.resolve(query, top_k)
    }

    pub fn remove(&mut self, entity_id: &EntityId) {
        self.resolver.remove_entity(entity_id);
    }

    pub fn get_entity(&self, entity_id: &EntityId) -> Option<&Entity> {
        self.resolver.get_entity(entity_id)
    }

    pub fn stats(&self) -> query::ResolverStats {
        self.resolver.stats()
    }

    pub fn update_cognitive_weights(&mut self, _weights: ModalityWeights) {
        self.resolver = QueryResolver::new();
    }
}

impl Default for RayEngine {
    fn default() -> Self {
        Self::new()
    }
}
