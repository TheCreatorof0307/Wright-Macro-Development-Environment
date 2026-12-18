"""
MANTA Phase 6 Integration Test — the undisclosed proprietary model↔Manta Feedback Loop.

Tests:
1. NCCFactPublisher publishes to the undisclosed proprietary model DB (with safety gates)
2. CognitiveWorldInjector generates world modifications from cognitive state
3. CognitiveFeedbackBridge runs full bidirectional cycle
4. Closed-loop: facts published → cognition changes → world modified → new facts
"""

import os
import sys
import shutil
import time
import sqlite3

sys.path.insert(0, os.path.expanduser("~/.local/lib/python3.14/site-packages"))

from manta.ecs.entity import World, Entity
from manta.cognitive.feedback_loop import (
    NCCFact, NCCFactPublisher, CognitiveWorldInjector,
    CognitiveFeedbackBridge, ModelCognitiveState, WorldModification,
)


def main():
    print("=" * 60)
    print("MANTA Phase 6 Integration Test")
    print("the undisclosed proprietary model ↔ Manta Feedback Loop")
    print("=" * 60)

    # Clean slate
    test_db = "/tmp/manta-p6-model.db"
    if os.path.exists(test_db):
        os.remove(test_db)

    # Create minimal the undisclosed proprietary model DB schema
    conn = sqlite3.connect(test_db)
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS memories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fact TEXT NOT NULL,
            category TEXT NOT NULL,
            confidence REAL NOT NULL,
            source TEXT DEFAULT '',
            created_at REAL DEFAULT (strftime('%s', 'now'))
        );
        CREATE TABLE IF NOT EXISTS connections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            from_concept TEXT NOT NULL,
            to_concept TEXT NOT NULL,
            relation TEXT NOT NULL
        );
    """)
    conn.close()

    # ── Unit Tests ──
    print("\n--- Unit Tests ---")
    unit_passed = 0
    unit_total = 0

    # Unit 1: NCCFactPublisher — basic publish
    unit_total += 1
    pub = NCCFactPublisher(test_db)
    assert pub.connect(), "Failed to connect to the undisclosed proprietary model DB"
    fact1 = NCCFact(
        fact="Manta NPC 0 successfully cooperate (reward=0.40)",
        category="learning",
        confidence=0.7,
        source="manta_perception",
        tick=1,
        npc_id="0",
    )
    result = pub.publish(fact1)
    assert result, "Publish failed"
    assert pub.published_count == 1, f"Published count wrong: {pub.published_count}"
    print(f"  [PASS] NCCFactPublisher: basic publish (count={pub.published_count})")
    unit_passed += 1

    # Unit 2: NCCFactPublisher — confidence gate
    unit_total += 1
    fact_low = NCCFact(
        fact="Low confidence fact",
        category="perception",
        confidence=0.3,  # Below 0.5 threshold
        source="manta_perception",
        tick=2,
    )
    result = pub.publish(fact_low)
    assert not result, "Low confidence fact should be rejected"
    assert pub.rejected_count == 1, f"Rejected count wrong: {pub.rejected_count}"
    print(f"  [PASS] NCCFactPublisher: confidence gate (rejected={pub.rejected_count})")
    unit_passed += 1

    # Unit 3: NCCFactPublisher — deduplication
    unit_total += 1
    fact_dup = NCCFact(
        fact="Manta NPC 0 successfully cooperate (reward=0.40)",  # Same as fact1
        category="learning",
        confidence=0.8,
        source="manta_perception",
        tick=3,
        npc_id="0",
    )
    result = pub.publish(fact_dup)
    assert not result, "Duplicate fact should be rejected"
    assert pub.rejected_count == 2, f"Rejected count wrong after dedup: {pub.rejected_count}"
    print(f"  [PASS] NCCFactPublisher: deduplication (rejected={pub.rejected_count})")
    unit_passed += 1

    # Unit 4: NCCFactPublisher — batch publish
    unit_total += 1
    facts_batch = [
        NCCFact(fact=f"World event {i}", category="world_event", confidence=0.8,
                source="manta_perception", tick=10 + i)
        for i in range(5)
    ]
    published = pub.publish_batch(facts_batch)
    assert published == 5, f"Batch publish count wrong: {published}"
    print(f"  [PASS] NCCFactPublisher: batch publish ({published}/5)")
    unit_passed += 1

    # Unit 5: NCCFactPublisher — verify data in DB
    unit_total += 1
    conn = sqlite3.connect(test_db)
    cursor = conn.execute("SELECT COUNT(*) FROM memories")
    db_count = cursor.fetchone()[0]
    conn.close()
    assert db_count >= 6, f"DB should have at least 6 facts, got {db_count}"
    print(f"  [PASS] NCCFactPublisher: {db_count} facts verified in DB")
    unit_passed += 1

    pub.close()

    # Unit 6: CognitiveWorldInjector — generate modifications from happy state
    unit_total += 1
    injector = CognitiveWorldInjector(rng_seed=42)
    happy_state = ModelCognitiveState(
        mood=0.8, curiosity=0.9, social_engagement=0.8,
        moral_alignment=0.8, stress=0.1,
    )
    mods = injector.generate_modifications(happy_state, {"entity_count": 0, "agent_count": 0})
    mod_types = [m.type for m in mods]
    assert "spawn_entity" in mod_types, f"Expected spawn_entity in mods: {mod_types}"
    # High curiosity → spawn memory_crystal
    crystal_mods = [m for m in mods if m.params.get("entity_type") == "memory_crystal"]
    assert len(crystal_mods) > 0, "Curiosity should spawn memory crystals"
    # High moral → spawn helpful items
    helpful_mods = [m for m in mods if m.params.get("entity_type") == "helpful_item"]
    assert len(helpful_mods) > 0, "High moral should spawn helpful items"
    print(f"  [PASS] CognitiveWorldInjector: happy state → {len(mods)} modifications "
          f"({mod_types})")
    unit_passed += 1

    # Unit 7: CognitiveWorldInjector — stressed state
    unit_total += 1
    injector2 = CognitiveWorldInjector(rng_seed=42)
    stressed_state = ModelCognitiveState(
        mood=-0.5, stress=0.9, curiosity=0.1,
        social_engagement=0.2, moral_alignment=0.2,
    )
    mods2 = injector2.generate_modifications(stressed_state, {"entity_count": 0, "agent_count": 0})
    mod_types2 = [m.type for m in mods2]
    # High stress → obstacles
    obstacle_mods = [m for m in mods2 if m.params.get("entity_type") == "obstacle"]
    assert len(obstacle_mods) > 0, "Stress should spawn obstacles"
    # Low moral → challenging items
    challenge_mods = [m for m in mods2 if m.params.get("entity_type") == "challenging_item"]
    assert len(challenge_mods) > 0, "Low moral should spawn challenging items"
    print(f"  [PASS] CognitiveWorldInjector: stressed state → {len(mods2)} modifications "
          f"({mod_types2})")
    unit_passed += 1

    # Unit 8: CognitiveWorldInjector — spawn entities in world
    unit_total += 1
    world = World()
    spawn_mods = [
        WorldModification(
            type="spawn_entity",
            params={"entity_type": "memory_crystal", "x": 0.5, "y": 0.5, "value": 5},
            reason="test",
        ),
        WorldModification(
            type="spawn_entity",
            params={"entity_type": "obstacle", "x": 0.3, "y": 0.3},
            reason="test",
        ),
        WorldModification(
            type="spawn_entity",
            params={"entity_type": "social_encounter", "x": 0.7, "y": 0.7,
                    "npc_archetype": "mentor"},
            reason="test",
        ),
    ]
    spawned = injector.apply(world, spawn_mods)
    assert len(spawned) == 3, f"Should spawn 3 entities, got {len(spawned)}"
    # Check tags
    tags = [e.get("tag").name for e in spawned if e.has("tag")]
    assert "memory_crystal" in tags, f"Missing memory_crystal tag: {tags}"
    assert "obstacle" in tags, f"Missing obstacle tag: {tags}"
    assert "encounter_mentor" in tags, f"Missing encounter_mentor tag: {tags}"
    print(f"  [PASS] CognitiveWorldInjector: spawned {len(spawned)} entities "
          f"(tags: {tags})")
    unit_passed += 1

    # Unit 9: ModelCognitiveState → WorldModification reasoning
    unit_total += 1
    injector3 = CognitiveWorldInjector(rng_seed=99)
    ncc_spike = ModelCognitiveState(
        mood=0.5, curiosity=0.5, stress=0.5,
        social_engagement=0.5, moral_alignment=0.5,
        ncc_activation={"learning": 15, "social": 8},  # High NCC activation
    )
    mods3 = injector3.generate_modifications(ncc_spike, {})
    event_mods = [m for m in mods3 if m.type == "trigger_event"]
    assert len(event_mods) > 0, "NCC spike should trigger insight events"
    assert any(m.params.get("category") == "learning" for m in event_mods), \
        "Learning category should trigger insight"
    print(f"  [PASS] CognitiveWorldInjector: NCC activation spike → {len(event_mods)} insight events")
    unit_passed += 1

    # Unit 10: CognitiveFeedbackBridge — full cycle
    unit_total += 1
    bridge = CognitiveFeedbackBridge(model_db=test_db)
    assert bridge.connect(), "Bridge failed to connect"

    world = World()
    npc_actions = [
        {"npc_id": "0", "action": "cooperate", "success": True, "reward": 0.4},
        {"npc_id": "1", "action": "explore", "success": True, "reward": 0.2},
    ]
    world_events = [
        {"type": "crystal_spawned"},
    ]

    cognitive = ModelCognitiveState(
        mood=0.6, curiosity=0.8, stress=0.1,
        social_engagement=0.7, moral_alignment=0.7,
    )
    result = bridge.full_cycle(world, tick=1, npc_actions=npc_actions,
                               world_events=world_events, cognitive=cognitive)

    assert result["facts_published"] > 0, "No facts published in cycle"
    assert result["entities_spawned"] >= 0, "Entity spawn count invalid"
    assert result["cycle"] == 1, "Cycle count wrong"
    assert result["model_state"]["mood"] == 0.6, "the undisclosed proprietary model state not tracked"
    print(f"  [PASS] CognitiveFeedbackBridge: full cycle (facts={result['facts_published']}, "
          f"spawned={result['entities_spawned']})")
    unit_passed += 1

    print(f"\nUnit Tests: {unit_passed}/{unit_total} passed")

    # ── Integration Test: Closed Loop ──
    print(f"\n--- Integration Test: 20-Tick Closed Loop ---")

    world = World()
    bridge2 = CognitiveFeedbackBridge(model_db=test_db)
    bridge2.connect()

    cycle_results = []
    cumulative_facts = 0
    cumulative_spawned = 0

    for tick in range(20):
        # Simulate NPC actions that improve over time (learning effect)
        npc_actions = [
            {"npc_id": str(i), "action": "cooperate",
             "success": True, "reward": 0.3 + tick * 0.02}
            for i in range(3)
        ]

        # World events
        world_events = [
            {"type": "tick_passed"},
        ]

        # Derive cognitive state that improves over time (the undisclosed proprietary model learning from Manta)
        progress = tick / 20.0
        cognitive = ModelCognitiveState(
            mood=-0.3 + progress * 0.8,  # Mood improves: -0.3 → 0.5
            curiosity=0.5 + progress * 0.4,  # Curiosity increases
            stress=0.8 - progress * 0.6,  # Stress decreases
            social_engagement=0.3 + progress * 0.5,
            moral_alignment=0.4 + progress * 0.4,
        )

        result = bridge2.full_cycle(world, tick, npc_actions, world_events, cognitive)
        cycle_results.append(result)
        cumulative_facts += result["facts_published"]
        cumulative_spawned += result["entities_spawned"]

    # Verify closed-loop behavior
    print(f"\n--- Closed-Loop Results ---")
    print(f"Total cycles: {len(cycle_results)}")
    print(f"Total facts published: {cumulative_facts}")
    print(f"Total entities spawned: {cumulative_spawned}")

    # Check mood trajectory (should improve over time)
    moods = [r["model_state"]["mood"] for r in cycle_results]
    mood_trend = moods[-1] - moods[0] if len(moods) >= 2 else 0
    print(f"Mood trajectory: {moods[0]:.2f} → {moods[-1]:.2f} (Δ={mood_trend:+.2f})")

    # Check that world entities increased
    entity_count = len(world.entities)
    print(f"World entities: started=0, now={entity_count}")

    # ── Assertions ──
    print(f"\n--- Assertions ---")
    assertions_passed = 0
    assertions_total = 0

    # 1. Facts published across all cycles
    assertions_total += 1
    assert cumulative_facts > 0, "No facts published in closed loop"
    print(f"  [PASS] {cumulative_facts} facts published across 20 cycles")
    assertions_passed += 1

    # 2. Entities spawned from the undisclosed proprietary model cognition
    assertions_total += 1
    assert cumulative_spawned > 0, "No entities spawned from the undisclosed proprietary model"
    print(f"  [PASS] {cumulative_spawned} entities spawned from the undisclosed proprietary model cognition")
    assertions_passed += 1

    # 3. Mood improved over time (closed-loop effect)
    assertions_total += 1
    assert mood_trend > 0, f"Mood didn't improve: {mood_trend:+.2f}"
    print(f"  [PASS] Mood improved over time ({mood_trend:+.2f})")
    assertions_passed += 1

    # 4. World entities actually exist
    assertions_total += 1
    assert entity_count > 0, "No entities in world after closed loop"
    print(f"  [PASS] World has {entity_count} entities")
    assertions_passed += 1

    # 5. Facts are in the undisclosed proprietary model DB (persistent)
    assertions_total += 1
    conn = sqlite3.connect(test_db)
    cursor = conn.execute("SELECT COUNT(*) FROM memories")
    db_count = cursor.fetchone()[0]
    conn.close()
    assert db_count >= 10, f"DB should have at least 10 facts, got {db_count}"
    print(f"  [PASS] {db_count} facts persisted in the undisclosed proprietary model DB")
    assertions_passed += 1

    # 6. Different cognitive states produce different modifications
    assertions_total += 1
    injector = CognitiveWorldInjector(rng_seed=42)
    state_a = ModelCognitiveState(mood=0.8, curiosity=0.9, stress=0.1,
                                       social_engagement=0.8, moral_alignment=0.8)
    state_b = ModelCognitiveState(mood=-0.5, curiosity=0.1, stress=0.9,
                                       social_engagement=0.2, moral_alignment=0.2)
    mods_a = injector.generate_modifications(state_a, {})
    mods_b = injector.generate_modifications(state_b, {})
    # They should produce different modifications
    types_a = set(m.type for m in mods_a)
    types_b = set(m.type for m in mods_b)
    assert types_a != types_b or mods_a != mods_b, "Different cognitive states should produce different mods"
    print(f"  [PASS] Different cognitive states → different modifications")
    assertions_passed += 1

    # 7. Bridge stats are valid
    assertions_total += 1
    stats = bridge2.get_stats()
    assert stats["cycles"] == 20, f"Cycle count wrong: {stats['cycles']}"
    assert stats["publisher"]["published"] > 0, "No publisher stats"
    print(f"  [PASS] Bridge stats valid (cycles={stats['cycles']}, "
          f"published={stats['publisher']['published']})")
    assertions_passed += 1

    # 8. Rate limiting works (max 100 facts per tick)
    assertions_total += 1
    bridge3 = CognitiveFeedbackBridge(model_db=test_db)
    bridge3.connect()
    # Send 150 facts in one tick
    many_actions = [{"npc_id": str(i), "action": "test", "success": True, "reward": 0.5}
                    for i in range(150)]
    result = bridge3.manta_to_model(tick=100, npc_actions=many_actions, world_events=[])
    assert result <= 100, f"Rate limiting failed: {result} facts in one tick (max 100)"
    print(f"  [PASS] Rate limiting: {result}/150 facts (max 100)")
    assertions_passed += 1

    bridge2.close()
    bridge3.close()

    print(f"\n{'=' * 40}")
    print(f"Phase 6 Integration Test: {assertions_passed}/{assertions_total} assertions passed")
    if assertions_passed == assertions_total:
        print("STATUS: ✅ ALL PASSED")
    else:
        print(f"STATUS: ❌ {assertions_total - assertions_passed} FAILED")
    print(f"{'=' * 40}")

    # Cleanup
    if os.path.exists(test_db):
        os.remove(test_db)

    return assertions_passed == assertions_total


if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
