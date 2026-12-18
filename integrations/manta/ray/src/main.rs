use manta_ray::{CognitiveQuery, Entity, RayEngine};

fn main() {
    println!("RAY Engine v1.0 - the undisclosed proprietary model Sovereign Search");

    let mut engine = RayEngine::new();

    let entity1 = Entity::new(
        vec![0.9, 0.1, 0.0],
        vec![
            "red".to_string(),
            "block".to_string(),
            "minecraft".to_string(),
        ],
        [1.0, 2.0, 3.0],
        0.95,
        vec!["game".to_string(), "item".to_string()],
    );

    let entity2 = Entity::new(
        vec![0.1, 0.9, 0.0],
        vec![
            "blue".to_string(),
            "sphere".to_string(),
            "round".to_string(),
        ],
        [4.0, 5.0, 6.0],
        0.85,
        vec!["game".to_string(), "item".to_string()],
    );

    engine.index_entity(entity1);
    engine.index_entity(entity2);

    let query = CognitiveQuery {
        text_query: Some("red block".to_string()),
        semantic_vector: Some(vec![0.9, 0.1, 0.0]),
        ..Default::default()
    };

    let results = engine.search(query, 10);

    println!("\nSearch results:");
    for result in results {
        println!(
            "  Entity: {:?} Score: {:.3}",
            result.entity_id.0, result.score
        );
    }

    let stats = engine.stats();
    println!("\nIndex stats: {} entities indexed", stats.indexed_entities);
}
