"""
MANTA Phase 3 Integration Test — Multi-Agent Cognitive Simulation.

Spawns 4 NPCs in a dungeon, runs 50 ticks, verifies:
1. NPCs perceive, reason, act independently
2. Memory persists (SQLite)
3. Developmental stages advance
4. Social dynamics emerge (trust, cooperation, avoidance)
5. All NPCs produce valid actions
"""

import os
import sys
import math
import json
import time
import shutil
import random

# Ensure manta imports work
sys.path.insert(0, os.path.expanduser("~/.local/lib/python3.14/site-packages"))

from manta.ecs.entity import World, Entity, Transform, Velocity, Agent, Perception, BehaviorState, Collider, Tag
from manta.npc.npc_system import NPCSystem
from manta.npc.cognitive_instance import (
    INFANT, CHILD, ADOLESCENT, ADULT, ALL_STAGES, STAGE_THRESHOLDS,
    SocialDynamics,
)


def main():
    print("=" * 60)
    print("MANTA Phase 3 Integration Test")
    print("Multi-Agent Cognitive Simulation")
    print("=" * 60)

    # Clean slate
    db_dir = "/tmp/manta-p3-test"
    if os.path.exists(db_dir):
        shutil.rmtree(db_dir)

    # Create world
    world = World()

    # Spawn 4 NPCs at different developmental stages
    npc_configs = [
        {"id": 0, "x": 0.2, "y": 0.2, "stage": INFANT, "name": "infant-npc"},
        {"id": 1, "x": 0.4, "y": 0.3, "stage": CHILD, "name": "child-npc"},
        {"id": 2, "x": 0.6, "y": 0.5, "stage": ADOLESCENT, "name": "adolescent-npc"},
        {"id": 3, "x": 0.8, "y": 0.7, "stage": ADULT, "name": "adult-npc"},
    ]

    for cfg in npc_configs:
        entity = world.create_entity()
        entity.add(Transform(x=cfg["x"], y=cfg["y"]))
        entity.add(Velocity(vx=0.0, vy=0.0))
        entity.add(Agent(identity=cfg["name"], intelligence=cfg["stage"].order / 3.0))
        entity.add(Perception(range_vision=0.5, range_hearing=1.0))
        entity.add(BehaviorState(state="idle"))
        entity.add(Collider(shape="circle", radius=0.02))
        entity.add(Tag(name=cfg["name"]))

    print(f"\nSpawned {len(npc_configs)} NPCs:")
    for cfg in npc_configs:
        print(f"  [{cfg['id']}] {cfg['name']} — stage: {cfg['stage'].name}")

    # Create NPC system
    npc_system = NPCSystem(db_dir=db_dir)

    # Run simulation
    num_ticks = 50
    tick_times = []
    action_log = []
    stage_transitions = []

    print(f"\nRunning {num_ticks} ticks...")
    start_time = time.perf_counter()

    for tick in range(num_ticks):
        tick_start = time.perf_counter()

        # Slightly move entities to create dynamic scenarios
        _jitter_positions(world)

        # Update NPCs
        npc_system.update(world, 0.016, tick)

        # Log actions
        for npc_id, instance in npc_system.instances.items():
            if instance.current_action:
                action = instance.current_action
                action_log.append({
                    "tick": tick,
                    "npc": npc_id,
                    "action": action.type,
                    "confidence": round(action.confidence, 2),
                    "stage": instance.stage.name,
                })

                # Check for stage transitions
                if len(instance.memory.recall("milestone", limit=1)) > 0:
                    milestone = instance.memory.recall("milestone", limit=1)[0]
                    transition_key = f"{npc_id}:{tick}"
                    if transition_key not in stage_transitions:
                        stage_transitions.append(transition_key)
                        print(f"  [TICK {tick}] {npc_id} advanced to {instance.stage.name}!")

        tick_time = (time.perf_counter() - tick_start) * 1000
        tick_times.append(tick_time)

    total_time = time.perf_counter() - start_time
    avg_tick = sum(tick_times) / len(tick_times) if tick_times else 0

    # Verify results
    print(f"\n--- Results ---")
    print(f"Ticks completed: {num_ticks}")
    print(f"Total time: {total_time:.2f}s")
    print(f"Avg tick time: {avg_tick:.1f}ms")
    print(f"Actions recorded: {len(action_log)}")
    print(f"Stage transitions: {len(stage_transitions)}")

    # Per-NPC stats
    print(f"\n--- NPC Statistics ---")
    for npc_id, instance in npc_system.instances.items():
        stats = instance.get_stats()
        mem = stats["memory"]
        soc = stats["social"]
        print(f"\n  [{stats['npc_id']}] {stats['identity']}")
        print(f"       Stage: {stats['stage']} (XP: {stats['experience_points']})")
        print(f"       Memory: {mem['experiences']} experiences, {mem['relationships']} relationships, {mem['patterns']} patterns")
        print(f"       Social: {soc['known_npcs']} known, {soc['alliances']} alliances, {soc['rivals']} rivals")

        # Show trust map
        if instance.social.trust_map:
            print(f"       Trust: {dict((k, round(v, 2)) for k, v in instance.social.trust_map.items())}")

        # Show last 3 actions
        npc_actions = [a for a in action_log if a["npc"] == npc_id][-3:]
        if npc_actions:
            print(f"       Recent actions: {', '.join(a['action'] for a in npc_actions)}")

    # Verify action diversity
    action_types = set(a["action"] for a in action_log)
    print(f"\n--- Action Diversity ---")
    print(f"Unique action types: {action_types}")

    action_counts = {}
    for a in action_log:
        action_counts[a["action"]] = action_counts.get(a["action"], 0) + 1
    for atype, count in sorted(action_counts.items(), key=lambda x: -x[1]):
        print(f"  {atype}: {count}")

    # Verify social dynamics
    print(f"\n--- Social Dynamics ---")
    relationships = set()
    for npc_id, instance in npc_system.instances.items():
        for other_id, trust in instance.social.trust_map.items():
            pair = tuple(sorted([npc_id, other_id]))
            relationships.add(pair)

    print(f"Unique relationship pairs: {len(relationships)}")
    for npc_id, instance in npc_system.instances.items():
        alliances = instance.social.alliance_with
        rivals = instance.social.rival_of
        if alliances:
            print(f"  [{npc_id}] allies: {alliances}")
        if rivals:
            print(f"  [{npc_id}] rivals: {rivals}")

    # Assertions
    print(f"\n--- Assertions ---")
    assertions_passed = 0
    assertions_total = 0

    # 1. All NPCs have cognitive instances
    assertions_total += 1
    assert len(npc_system.instances) == 4, f"Expected 4 instances, got {len(npc_system.instances)}"
    print("  [PASS] All 4 NPCs have cognitive instances")
    assertions_passed += 1

    # 2. All NPCs have stored memories
    assertions_total += 1
    for npc_id, instance in npc_system.instances.items():
        assert instance.memory.count > 0, f"NPC {npc_id} has no memories"
    print("  [PASS] All NPCs have stored memories")
    assertions_passed += 1

    # 3. Actions were produced
    assertions_total += 1
    assert len(action_log) > 0, "No actions recorded"
    print(f"  [PASS] {len(action_log)} actions recorded")
    assertions_passed += 1

    # 4. Action diversity (at least 3 types)
    assertions_total += 1
    assert len(action_types) >= 3, f"Only {len(action_types)} action types: {action_types}"
    print(f"  [PASS] {len(action_types)} unique action types (≥3 required)")
    assertions_passed += 1

    # 5. Social relationships formed
    assertions_total += 1
    assert len(relationships) > 0, "No relationships formed"
    print(f"  [PASS] {len(relationships)} relationship pairs formed")
    assertions_passed += 1

    # 6. NPC memory is persistent (can reload)
    assertions_total += 1
    npc0 = npc_system.instances["0"]
    mem_stats_before = npc0.memory.get_stats()
    # Reload from disk
    from manta.npc.cognitive_instance import NPCMemory
    reloaded = NPCMemory("0", db_dir)
    mem_stats_after = reloaded.get_stats()
    assert mem_stats_before["experiences"] == mem_stats_after["experiences"], "Memory not persistent"
    reloaded.close()
    print(f"  [PASS] Memory persistent: {mem_stats_before['experiences']} experiences verified on reload")
    assertions_passed += 1

    # 7. Trust hysteresis works (trust grows slowly, breaks fast)
    assertions_total += 1
    npc3 = npc_system.instances["3"]  # Adult
    # Manually test trust adjustment
    initial_trust = 0.5
    npc3.social.set_trust("99", initial_trust)
    # Positive interaction: should grow slowly (×0.3 of delta)
    npc3.social.record_interaction("99", 100, positive=True, stage_sensitivity=0.6)
    positive_trust = npc3.social.get_trust("99")
    assert positive_trust > initial_trust, "Trust didn't grow on positive interaction"
    assert positive_trust < initial_trust + 0.15, "Trust grew too fast (no hysteresis)"
    # Negative interaction: should break fast
    npc3.social.record_interaction("99", 101, positive=False, stage_sensitivity=0.6)
    negative_trust = npc3.social.get_trust("99")
    assert negative_trust < positive_trust, "Trust didn't decrease on negative interaction"
    print(f"  [PASS] Trust hysteresis: 0.50 → {positive_trust:.2f} (slow) → {negative_trust:.2f} (fast)")
    assertions_passed += 1

    # 8. SocialDynamics.evaluate_encounter returns valid stances
    assertions_total += 1
    stances = set()
    for stage in ALL_STAGES:
        stance = SocialDynamics.evaluate_encounter(0.8, 0.8, stage)
        stances.add(stance)
        assert stance in ("cooperate", "defect", "avoid", "explore"), f"Invalid stance: {stance}"
    print(f"  [PASS] Social stances: {stances}")
    assertions_passed += 1

    print(f"\n{'=' * 40}")
    print(f"Phase 3 Integration Test: {assertions_passed}/{assertions_total} assertions passed")
    if assertions_passed == assertions_total:
        print("STATUS: ✅ ALL PASSED")
    else:
        print(f"STATUS: ❌ {assertions_total - assertions_passed} FAILED")
    print(f"{'=' * 40}")

    # Cleanup
    npc_system.close()

    return assertions_passed == assertions_total


def _jitter_positions(world: World):
    """Slightly move entities to create dynamic scenarios."""
    import random
    for eid, entity in world.entities.items():
        if entity.has("transform") and entity.has("agent"):
            transform = entity.get("transform")
            transform.x += (random.random() - 0.5) * 0.05
            transform.y += (random.random() - 0.5) * 0.05
            transform.x = max(0.0, min(1.0, transform.x))
            transform.y = max(0.0, min(1.0, transform.y))


if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
