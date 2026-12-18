use crate::core::entity::{Entity, EntityId};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct Posting {
    pub entity_id: EntityId,
    pub term_freq: u32,
    pub positions: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvertedIndexConfig {
    pub k1: f32,
    pub b: f32,
    pub language: String,
}

impl Default for InvertedIndexConfig {
    fn default() -> Self {
        Self {
            k1: 1.5,
            b: 0.75,
            language: "en".to_string(),
        }
    }
}

pub struct InvertedIndex {
    postings: HashMap<String, Vec<Posting>>,
    doc_stats: HashMap<EntityId, DocStats>,
    avg_doc_len: f32,
    total_docs: u64,
    config: InvertedIndexConfig,
    stemmer: SimpleStemmer,
}

#[derive(Debug, Clone)]
struct DocStats {
    length: u32,
    unique_terms: u32,
}

struct SimpleStemmer;

impl SimpleStemmer {
    fn stem(&self, word: &str) -> String {
        let word = word.to_lowercase();
        if word.ends_with("ing") {
            word[..word.len() - 3].to_string()
        } else if word.ends_with("ed") {
            word[..word.len() - 2].to_string()
        } else if word.ends_with("es") {
            word[..word.len() - 2].to_string()
        } else if word.ends_with("s") && word.len() > 2 {
            word[..word.len() - 1].to_string()
        } else {
            word
        }
    }
}

impl InvertedIndex {
    pub fn new(config: InvertedIndexConfig) -> Self {
        Self {
            postings: HashMap::new(),
            doc_stats: HashMap::new(),
            avg_doc_len: 0.0,
            total_docs: 0,
            config,
            stemmer: SimpleStemmer,
        }
    }

    pub fn new_default() -> Self {
        Self::new(InvertedIndexConfig::default())
    }

    pub fn insert(&mut self, entity: &Entity) {
        let doc_len = entity.doc_length();

        let mut term_freqs: HashMap<String, u32> = HashMap::new();
        for token in &entity.text_tokens {
            let stemmed = self.stemmer.stem(token);
            *term_freqs.entry(stemmed).or_insert(0) += 1;
        }

        for (term, tf) in &term_freqs {
            let posting = Posting {
                entity_id: entity.id,
                term_freq: *tf,
                positions: vec![],
            };
            self.postings
                .entry(term.clone())
                .or_insert_with(Vec::new)
                .push(posting);
        }

        self.doc_stats.insert(
            entity.id,
            DocStats {
                length: doc_len,
                unique_terms: term_freqs.len() as u32,
            },
        );

        self.total_docs += 1;
        if self.total_docs > 0 {
            self.avg_doc_len = (self.avg_doc_len * (self.total_docs - 1) as f32 + doc_len as f32)
                / self.total_docs as f32;
        }
    }

    pub fn remove(&mut self, entity_id: &EntityId) {
        for postings in self.postings.values_mut() {
            postings.retain(|p| p.entity_id != *entity_id);
        }
        self.doc_stats.remove(entity_id);
        self.total_docs = self.total_docs.saturating_sub(1);
    }

    pub fn bm25_score(&self, query_terms: &[String], entity_id: &EntityId) -> f32 {
        let Some(doc_stats) = self.doc_stats.get(entity_id) else {
            return 0.0;
        };

        let mut score = 0.0;

        for term in query_terms {
            let stemmed = self.stemmer.stem(term);
            if let Some(postings) = self.postings.get(&stemmed) {
                let doc_freq = postings.len() as f32;
                let idf = ((self.total_docs as f32 - doc_freq + 0.5) / (doc_freq + 0.5))
                    .ln()
                    .max(0.0);

                let tf = postings
                    .iter()
                    .find(|p| p.entity_id == *entity_id)
                    .map(|p| p.term_freq as f32)
                    .unwrap_or(0.0);

                let numerator = tf * (self.config.k1 + 1.0);
                let denominator = tf
                    + self.config.k1
                        * (1.0 - self.config.b
                            + self.config.b
                                * (doc_stats.length as f32 / self.avg_doc_len.max(1.0)));

                score += idf * (numerator / denominator);
            }
        }
        score
    }

    pub fn search(&self, query: &str, top_k: usize) -> Vec<(EntityId, f32)> {
        let terms: Vec<String> = query
            .split_whitespace()
            .map(|t| self.stemmer.stem(t))
            .collect();

        let mut candidates: HashSet<EntityId> = HashSet::new();
        for term in &terms {
            if let Some(postings) = self.postings.get(term) {
                for posting in postings {
                    candidates.insert(posting.entity_id);
                }
            }
        }

        let mut results: Vec<(EntityId, f32)> = candidates
            .into_iter()
            .map(|id| (id, self.bm25_score(&terms, &id)))
            .filter(|(_, score)| *score > 0.0)
            .collect();

        results.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        results.truncate(top_k);
        results
    }

    pub fn stats(&self) -> IndexStats {
        IndexStats {
            total_docs: self.total_docs,
            unique_terms: self.postings.len() as u64,
            avg_doc_len: self.avg_doc_len,
        }
    }

    pub fn total_docs(&self) -> u64 {
        self.total_docs
    }

    pub fn clear(&mut self) {
        self.postings.clear();
        self.doc_stats.clear();
        self.avg_doc_len = 0.0;
        self.total_docs = 0;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexStats {
    pub total_docs: u64,
    pub unique_terms: u64,
    pub avg_doc_len: f32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_inverted_index() {
        let mut index = InvertedIndex::new(InvertedIndexConfig::default());

        let entity1 = Entity::new(
            vec![],
            vec!["test".to_string(), "data".to_string()],
            [0.0, 0.0, 0.0],
            0.9,
            vec![],
        );

        index.insert(&entity1);

        assert_eq!(index.stats().total_docs, 1);
    }
}
