use crate::core::entity::{EntityDelta, EntityId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventSource {
    SimulationTick,
    CognitiveQuery,
    UserCommand,
    BackgroundCompaction,
    NpcBehavior,
    ExternalInput,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IndexOperation {
    Insert,
    Update { delta: EntityDelta },
    Delete,
    Tombstone,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexedEvent {
    pub event_id: u64,
    pub timestamp: u64,
    pub wall_time: DateTime<Utc>,
    pub entity_id: EntityId,
    pub operation: IndexOperation,
    pub source: EventSource,
    pub checksum: u64,
}

impl IndexedEvent {
    pub fn new(entity_id: EntityId, operation: IndexOperation, source: EventSource) -> Self {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;

        Self {
            event_id: 0,
            timestamp,
            wall_time: Utc::now(),
            entity_id,
            operation,
            source,
            checksum: 0,
        }
    }

    pub fn compute_checksum(&mut self) {
        use crc32fast::Hasher;
        let mut hasher = Hasher::new();
        hasher.update(&self.timestamp.to_le_bytes());
        hasher.update(self.entity_id.0.to_string().as_bytes());
        match &self.operation {
            IndexOperation::Insert => hasher.update(b"insert"),
            IndexOperation::Update { delta } => {
                hasher.update(serde_json::to_string(delta).unwrap_or_default().as_bytes());
            }
            IndexOperation::Delete => hasher.update(b"delete"),
            IndexOperation::Tombstone => hasher.update(b"tombstone"),
        }
        self.checksum = hasher.finalize() as u64;
    }

    pub fn verify_checksum(&self) -> bool {
        let mut event = Self {
            event_id: self.event_id,
            timestamp: self.timestamp,
            wall_time: self.wall_time,
            entity_id: self.entity_id,
            operation: self.operation.clone(),
            source: self.source,
            checksum: 0,
        };
        event.compute_checksum();
        event.checksum == self.checksum
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventBatch {
    pub events: Vec<IndexedEvent>,
    pub sequence_start: u64,
}

impl EventBatch {
    pub fn new() -> Self {
        Self {
            events: Vec::new(),
            sequence_start: 0,
        }
    }

    pub fn add(&mut self, mut event: IndexedEvent) {
        event.event_id = self.sequence_start + self.events.len() as u64;
        event.compute_checksum();
        self.events.push(event);
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

impl Default for EventBatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_event_creation() {
        let mut event = IndexedEvent::new(
            EntityId::new(),
            IndexOperation::Insert,
            EventSource::SimulationTick,
        );
        event.compute_checksum();
        assert!(event.checksum != 0);
    }

    #[test]
    fn test_checksum_verification() {
        let mut event = IndexedEvent::new(
            EntityId::new(),
            IndexOperation::Insert,
            EventSource::SimulationTick,
        );
        event.compute_checksum();
        assert!(event.verify_checksum());
    }
}
