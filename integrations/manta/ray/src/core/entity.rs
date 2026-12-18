use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EntityId(pub Uuid);

impl Ord for EntityId {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for EntityId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl EntityId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    pub fn from_string(s: &str) -> Option<Self> {
        Uuid::parse_str(s).ok().map(EntityId)
    }
}

impl Default for EntityId {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entity {
    pub id: EntityId,
    pub semantic_embedding: Vec<f32>,
    pub text_tokens: Vec<String>,
    pub position: [f32; 3],
    pub metadata: EntityMetadata,
}

impl Entity {
    pub fn new(
        semantic_embedding: Vec<f32>,
        text_tokens: Vec<String>,
        position: [f32; 3],
        confidence: f32,
        tags: Vec<String>,
    ) -> Self {
        let now = chrono::Utc::now().timestamp() as u64;
        Self {
            id: EntityId::new(),
            semantic_embedding,
            text_tokens,
            position,
            metadata: EntityMetadata {
                created_at: now,
                updated_at: now,
                access_count: 0,
                confidence: confidence.clamp(0.0, 1.0),
                tags,
            },
        }
    }

    pub fn doc_length(&self) -> u32 {
        self.text_tokens.len() as u32
    }

    pub fn update_embedding(&mut self, embedding: Vec<f32>) {
        self.semantic_embedding = embedding;
        self.metadata.updated_at = chrono::Utc::now().timestamp() as u64;
    }

    pub fn add_tokens(&mut self, tokens: Vec<String>) {
        self.text_tokens.extend(tokens);
        self.metadata.updated_at = chrono::Utc::now().timestamp() as u64;
    }

    pub fn increment_access(&mut self) {
        self.metadata.access_count += 1;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityMetadata {
    pub created_at: u64,
    pub updated_at: u64,
    pub access_count: u32,
    pub confidence: f32,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityDelta {
    pub embedding_delta: Option<Vec<f32>>,
    pub token_additions: Vec<String>,
    pub token_removals: Vec<String>,
    pub position_delta: Option<[f32; 3]>,
    pub metadata_updates: Option<EntityMetadata>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entity_creation() {
        let entity = Entity::new(
            vec![0.1; 512],
            vec!["block".to_string(), "red".to_string()],
            [1.0, 2.0, 0.0],
            0.95,
            vec!["game".to_string()],
        );
        assert_eq!(entity.doc_length(), 2);
        assert_eq!(entity.metadata.confidence, 0.95);
    }

    #[test]
    fn test_entity_id() {
        let id1 = EntityId::new();
        let id2 = EntityId::new();
        assert_ne!(id1, id2);
    }
}
