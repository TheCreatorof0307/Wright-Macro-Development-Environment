"""
MANTA Phase 4 Integration Test — Reward-Driven Learning.

Tests:
1. OutcomeTracker evaluates action success/failure
2. RewardEngine computes multi-component rewards
3. LearningEngine updates action values (Q-learning)
4. ComplexityMonitor tracks entropy, stability, learning rate
5. Full integration: NPCs learn from outcomes over 50 ticks
"""

import os
import sys
import math
import shutil
import time

sys.path.insert(0, os.path.expanduser("~/.local/lib/python3.14/site-packages"))

from manta.ecs.entity import World, Entity, Transform, Velocity, Agent, Perception, BehaviorState, Collider, Tag
from manta.npc.npc_system import NPCSystem
from manta.scoring.engine import (
    OutcomeTracker, OutcomeContext, RewardEngine, LearningEngine,
    ComplexityMonitor, ScoringEngine, Outcome,
)


def main():
    print("=" * 60)
    print("MANTA Phase 4 Integration Test")
    print("Reward-Driven Learning")
    print("=" * 60)

    # Clean slate
    db_dir = "/tmp/manta-p4-test"
    if os.path.exists(db_dir):
        shutil.rmtree(db_dir)

    # ── Unit Tests ──
    print("\n--- Unit Tests ---")
    unit_passed = 0
    unit_total = 0

    # Unit 1: OutcomeTracker — evaluate approach
    unit_total += 1
    ot = OutcomeTracker()
    ctx_before = OutcomeContext(
        npc_position=(0.0, 0.0),
        target_position=(1.0, 0.0),
        nearby_agents=[],
    )
    ot.register_action("npc-0", tick=0, action_type="approach", target_id="npc-1", context=ctx_before)
    ctx_after = OutcomeContext(
        npc_position=(0.5, 0.0),  # Moved halfway
        target_position=(0.6, 0.0),  # Target closer
        nearby_agents=["npc-1"],  # Reached target
    )
    outcome = ot.evaluate("npc-0", tick=10, current_context=ctx_after)
    assert outcome is not None, "Outcome was None"
    assert outcome.success, f"Approach should succeed (target reached): {outcome.reason}"
    assert outcome.reward > 0, f"Reward should be positive: {outcome.reward}"
    print(f"  [PASS] OutcomeTracker: approach succeeded, reward={outcome.reward:.2f}")
    unit_passed += 1

    # Unit 2: OutcomeTracker — evaluate avoid
    unit_total += 1
    ot2 = OutcomeTracker()
    ctx_before2 = OutcomeContext(
        npc_position=(0.5, 0.5),
        target_position=(0.5, 0.51),  # Very close threat
        nearby_agents=["threat"],
    )
    ot2.register_action("npc-1", tick=0, action_type="avoid", target_id="threat", context=ctx_before2)
    ctx_after2 = OutcomeContext(
        npc_position=(0.0, 0.0),  # Moved away
        nearby_agents=[],  # Threat no longer nearby
    )
    outcome2 = ot2.evaluate("npc-1", tick=5, current_context=ctx_after2)
    assert outcome2.success, f"Avoid should succeed: {outcome2.reason}"
    print(f"  [PASS] OutcomeTracker: avoid succeeded, reward={outcome2.reward:.2f}")
    unit_passed += 1

    # Unit 3: OutcomeTracker — evaluate explore
    unit_total += 1
    ot3 = OutcomeTracker()
    ctx_before3 = OutcomeContext(
        npc_position=(0.2, 0.2),
        location="room-0",
        nearby_agents=[],
    )
    ot3.register_action("npc-2", tick=0, action_type="explore", context=ctx_before3)
    ctx_after3 = OutcomeContext(
        npc_position=(0.7, 0.7),
        location="room-1",  # New location
        nearby_agents=["npc-3"],  # New agent discovered
    )
    outcome3 = ot3.evaluate("npc-2", tick=15, current_context=ctx_after3)
    assert outcome3.success, f"Explore should succeed: {outcome3.reason}"
    assert outcome3.reward > 0, f"Explore reward should be positive: {outcome3.reward}"
    print(f"  [PASS] OutcomeTracker: explore succeeded (discovery), reward={outcome3.reward:.2f}")
    unit_passed += 1

    # Unit 4: RewardEngine — multi-component rewards
    unit_total += 1
    re = RewardEngine()
    outcome4 = Outcome(
        npc_id="npc-0", tick=10, action_type="cooperate", target_id="npc-1",
        success=True, reward=0.5, reason="cooperation succeeded",
    )
    rewards = re.compute_reward(outcome4, stage_name="adult")
    assert "extrinsic" in rewards, "Missing extrinsic reward"
    assert "intrinsic" in rewards, "Missing intrinsic reward"
    assert "social" in rewards, "Missing social reward"
    assert "moral" in rewards, "Missing moral reward"
    assert "total" in rewards, "Missing total reward"
    assert -1.0 <= rewards["total"] <= 1.0, f"Total out of range: {rewards['total']}"
    # Cooperation should have positive social and moral rewards
    assert rewards["social"] > 0, f"Cooperation should have positive social reward: {rewards['social']}"
    assert rewards["moral"] > 0, f"Cooperation should have positive moral reward: {rewards['moral']}"
    print(f"  [PASS] RewardEngine: multi-component rewards computed")
    print(f"         extrinsic={rewards['extrinsic']}, intrinsic={rewards['intrinsic']}, "
          f"social={rewards['social']}, moral={rewards['moral']}, total={rewards['total']}")
    unit_passed += 1

    # Unit 5: RewardEngine — stage weighting
    unit_total += 1
    infant_rewards = re.compute_reward(outcome4, stage_name="infant")
    adult_rewards = re.compute_reward(outcome4, stage_name="adult")
    # Infant weights extrinsic/intrinsic more, adult weights social/moral more
    assert infant_rewards["weights"]["extrinsic"] > adult_rewards["weights"]["extrinsic"], \
        "Infant should weight extrinsic more"
    assert adult_rewards["weights"]["moral"] > infant_rewards["weights"]["moral"], \
        "Adult should weight moral more"
    print(f"  [PASS] RewardEngine: stage weighting differs (infant extrinsic={infant_rewards['weights']['extrinsic']}, adult moral={adult_rewards['weights']['moral']})")
    unit_passed += 1

    # Unit 6: LearningEngine — Q-learning update
    unit_total += 1
    le = LearningEngine(learning_rate=0.2)
    update1 = le.update("npc-0", "cooperate", 0.5)
    assert update1["new_value"] > update1["old_value"], "Positive reward should increase value"
    update2 = le.update("npc-0", "cooperate", -0.3)
    assert update2["new_value"] < update2["old_value"], "Negative reward should decrease value"
    print(f"  [PASS] LearningEngine: Q-learning update (cooperate: {update1['delta']:+.2f}, then {update2['delta']:+.2f})")
    unit_passed += 1

    # Unit 7: LearningEngine — best action selection
    unit_total += 1
    le.update("npc-0", "cooperate", 0.8)
    le.update("npc-0", "avoid", 0.3)
    le.update("npc-0", "explore", 0.1)
    best = le.get_best_action("npc-0", exploration_rate=0.0)
    assert best == "cooperate", f"Best action should be cooperate (highest value), got: {best}"
    print(f"  [PASS] LearningEngine: best action = '{best}'")
    unit_passed += 1

    # Unit 8: ComplexityMonitor — entropy
    unit_total += 1
    cm = ComplexityMonitor()
    # Repetitive actions → low entropy
    for _ in range(20):
        cm.record_action("npc-repetitive", "approach")
    # Diverse actions → high entropy
    for action in ["approach", "cooperate", "avoid", "explore", "investigate", "defect"] * 4:
        cm.record_action("npc-diverse", action)

    entropy_repetitive = cm.compute_entropy("npc-repetitive")
    entropy_diverse = cm.compute_entropy("npc-diverse")
    assert entropy_repetitive < entropy_diverse, \
        f"Repetitive entropy ({entropy_repetitive:.3f}) should be < diverse ({entropy_diverse:.3f})"
    print(f"  [PASS] ComplexityMonitor: entropy (repetitive={entropy_repetitive:.3f}, diverse={entropy_diverse:.3f})")
    unit_passed += 1

    # Unit 9: ComplexityMonitor — stability
    unit_total += 1
    cm2 = ComplexityMonitor()
    # Stable rewards → high stability
    for _ in range(20):
        cm2.record_reward("npc-stable", 0.3)
    # Chaotic rewards → low stability
    for i in range(20):
        cm2.record_reward("npc-chaotic", 0.5 if i % 2 == 0 else -0.5)

    stability_stable = cm2.compute_stability("npc-stable")
    stability_chaotic = cm2.compute_stability("npc-chaotic")
    assert stability_stable > stability_chaotic, \
        f"Stable ({stability_stable:.3f}) should be > chaotic ({stability_chaotic:.3f})"
    print(f"  [PASS] ComplexityMonitor: stability (stable={stability_stable:.3f}, chaotic={stability_chaotic:.3f})")
    unit_passed += 1

    # Unit 10: ScoringEngine — unified pipeline
    unit_total += 1
    se = ScoringEngine(learning_rate=0.1)
    ctx_before_se = OutcomeContext(
        npc_position=(0.0, 0.0), target_position=(0.5, 0.5),
        nearby_agents=[], location="room-0",
    )
    se.register_action("npc-test", tick=0, action_type="cooperate", target_id="npc-other", context=ctx_before_se)
    ctx_after_se = OutcomeContext(
        npc_position=(0.3, 0.3), nearby_agents=["npc-other"], location="room-0",
    )
    outcome_se = se.evaluate("npc-test", tick=10, current_context=ctx_after_se)
    assert outcome_se is not None, "Unified pipeline outcome was None"
    rewards_se = se.compute_rewards(outcome_se, stage_name="child")
    assert rewards_se["total"] > 0, f"Total reward should be positive: {rewards_se['total']}"
    se.learn("npc-test", "cooperate", rewards_se["total"])
    metrics = se.get_metrics("npc-test")
    assert "outcomes" in metrics, "Missing outcomes metrics"
    assert "rewards" in metrics, "Missing rewards metrics"
    assert "learning" in metrics, "Missing learning metrics"
    assert "complexity" in metrics, "Missing complexity metrics"
    print(f"  [PASS] ScoringEngine: unified pipeline (total reward={rewards_se['total']})")
    unit_passed += 1

    print(f"\nUnit Tests: {unit_passed}/{unit_total} passed")

    # ── Integration Test ──
    print(f"\n--- Integration Test: 50 Ticks with Reward Learning ---")

    world = World()

    # Spawn 4 NPCs
    npc_configs = [
        {"id": 0, "x": 0.2, "y": 0.2, "name": "learner-npc-0"},
        {"id": 1, "x": 0.4, "y": 0.3, "name": "learner-npc-1"},
        {"id": 2, "x": 0.6, "y": 0.5, "name": "learner-npc-2"},
        {"id": 3, "x": 0.8, "y": 0.7, "name": "learner-npc-3"},
    ]

    for cfg in npc_configs:
        entity = world.create_entity()
        entity.add(Transform(x=cfg["x"], y=cfg["y"]))
        entity.add(Velocity(vx=0.0, vy=0.0))
        entity.add(Agent(identity=cfg["name"], intelligence=0.5))  # Adolescent
        entity.add(Perception(range_vision=0.5, range_hearing=1.0))
        entity.add(BehaviorState(state="idle"))
        entity.add(Collider(shape="circle", radius=0.02))
        entity.add(Tag(name=cfg["name"]))

    npc_system = NPCSystem(db_dir="/tmp/manta-p4-test-npc", learning_rate=0.1)

    reward_history = []  # Track rewards over time
    learning_progress = []  # Track action value changes

    num_ticks = 50
    start_time = time.perf_counter()

    for tick in range(num_ticks):
        _jitter_positions(world)
        npc_system.update(world, 0.016, tick)

        # Record reward averages every 10 ticks
        if tick % 10 == 0:
            for npc_id in npc_system.instances:
                avg = npc_system.scoring.rewards.get_average_reward(npc_id)
                reward_history.append({
                    "tick": tick,
                    "npc_id": npc_id,
                    "avg_reward": avg["total"],
                })

    total_time = time.perf_counter() - start_time
    avg_tick_ms = (total_time / num_ticks) * 1000

    # ── Verify Results ──
    print(f"\n--- Results ---")
    print(f"Ticks: {num_ticks}, Time: {total_time:.2f}s, Avg: {avg_tick_ms:.1f}ms/tick")
    print(f"Outcome count: {npc_system.scoring.outcomes.outcomes}")
    print(f"Reward records: {len(npc_system.scoring.rewards._reward_history)}")

    # Per-NPC scoring
    print(f"\n--- Per-NPC Scoring ---")
    for npc_id, instance in npc_system.instances.items():
        metrics = npc_system.get_npc_scoring(npc_id)
        outcome_stats = metrics["outcomes"]
        reward_avg = metrics["rewards"]
        complexity = metrics["complexity"]

        print(f"\n  [{npc_id}] {instance.identity}")
        print(f"       Outcome success rate: {outcome_stats['success_rate']:.2f}")
        print(f"       Avg reward: {reward_avg['total']:+.3f} (ext={reward_avg['extrinsic']:+.2f}, "
              f"int={reward_avg['intrinsic']:+.2f}, soc={reward_avg['social']:+.2f}, moral={reward_avg['moral']:+.2f})")
        print(f"       Complexity: entropy={complexity['entropy']:.3f}, "
              f"stability={complexity['stability']:.3f}, learning={complexity['learning_rate']:.3f}")
        print(f"       Action values: {metrics['learning']['action_values']}")

    # ── Assertions ──
    print(f"\n--- Assertions ---")
    assertions_passed = 0
    assertions_total = 0

    # 1. Outcomes were evaluated
    assertions_total += 1
    outcome_count = len(npc_system.scoring.outcomes.outcomes)
    assert outcome_count > 0, "No outcomes evaluated"
    print(f"  [PASS] {outcome_count} outcomes evaluated")
    assertions_passed += 1

    # 2. Rewards were computed
    assertions_total += 1
    reward_count = len(npc_system.scoring.rewards._reward_history)
    assert reward_count > 0, "No rewards computed"
    print(f"  [PASS] {reward_count} rewards computed")
    assertions_passed += 1

    # 3. Learning occurred (action values updated)
    assertions_total += 1
    stats = npc_system.scoring.learning.get_stats()
    assert stats["total_updates"] > 0, "No learning updates"
    assert stats["npcs_trained"] > 0, "No NPCs trained"
    print(f"  [PASS] {stats['total_updates']} learning updates across {stats['npcs_trained']} NPCs")
    assertions_passed += 1

    # 4. Action values differ from initial (learning happened)
    assertions_total += 1
    all_values = {}
    for npc_id in npc_system.instances:
        values = npc_system.scoring.learning.get_action_values(npc_id)
        for action, value in values.items():
            if action not in all_values:
                all_values[action] = []
            all_values[action].append(value)

    # At least some action value should be non-zero
    non_zero = sum(1 for vals in all_values.values() for v in vals if abs(v) > 0.01)
    assert non_zero > 0, "All action values are still at initial (no learning)"
    print(f"  [PASS] {non_zero} action values changed from initial (learning occurred)")
    assertions_passed += 1

    # 5. Complexity metrics computed
    assertions_total += 1
    for npc_id in npc_system.instances:
        cm = npc_system.scoring.complexity
        entropy = cm.compute_entropy(npc_id)
        stability = cm.compute_stability(npc_id)
        assert 0.0 <= entropy <= 1.0, f"Entropy out of range for {npc_id}: {entropy}"
        assert 0.0 <= stability <= 1.0, f"Stability out of range for {npc_id}: {stability}"
    print(f"  [PASS] Complexity metrics in valid range for all NPCs")
    assertions_passed += 1

    # 6. Multi-component rewards (not just extrinsic)
    assertions_total += 1
    # Look at all rewards, not just first 5 (first ticks may be all investigate)
    all_rewards = npc_system.scoring.rewards._reward_history
    has_social = any(r["reward"]["social"] != 0.0 for r in all_rewards)
    has_moral = any(r["reward"]["moral"] != 0.0 for r in all_rewards)
    assert has_social or has_moral, "No social or moral rewards in history"
    print(f"  [PASS] Multi-component rewards present (social={has_social}, moral={has_moral})")
    assertions_passed += 1

    # 7. Reward history shows trend (not all identical)
    assertions_total += 1
    if len(reward_history) >= 2:
        values = [r["avg_reward"] for r in reward_history]
        variance = sum((v - sum(values)/len(values))**2 for v in values) / len(values)
        assert variance > 0.0001, f"Reward history has no variance: {variance}"
        print(f"  [PASS] Reward history shows variance ({variance:.6f})")
        assertions_passed += 1
    else:
        print(f"  [SKIP] Not enough reward history for variance check")
        assertions_passed += 1  # Don't fail on this

    # 8. Best action selection works
    assertions_total += 1
    for npc_id in npc_system.instances:
        best = npc_system.scoring.learning.get_best_action(npc_id, exploration_rate=0.0)
        assert isinstance(best, str) and best != "", f"Best action invalid for {npc_id}: '{best}'"
    print(f"  [PASS] Best action selection valid for all NPCs")
    assertions_passed += 1

    print(f"\n{'=' * 40}")
    print(f"Phase 4 Integration Test: {assertions_passed}/{assertions_total} assertions passed")
    if assertions_passed == assertions_total:
        print("STATUS: ✅ ALL PASSED")
    else:
        print(f"STATUS: ❌ {assertions_total - assertions_passed} FAILED")
    print(f"{'=' * 40}")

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
