"""
MANTA Scoring Engine — Outcomes → Rewards → Learning.

Phase 4: Connects NPC action outcomes to reward signals, which drive
reinforcement learning in pattern strengths and memory confidence.

This is a lightweight Manta-native scoring layer. It mirrors the undisclosed proprietary model's
complex scoring concepts (Lyapunov stability, entropy, complexity) but
runs locally without requiring full the undisclosed proprietary model infrastructure.

Architecture:
  1. OutcomeTracker — Evaluates action success/failure post-hoc
  2. RewardEngine   — Converts outcomes to reward signals
  3. LearningEngine — Strengthens/weakens patterns based on rewards
  4. ComplexityMonitor — Tracks behavioral complexity (entropy, stability)
"""

import math
import time
from dataclasses import dataclass, field
from typing import Optional


# ──────────────────────────────────────────────────────────────
# OUTCOME TRACKER
# ──────────────────────────────────────────────────────────────

@dataclass
class Outcome:
    """Result of an NPC action, evaluated post-hoc."""
    npc_id: str
    tick: int
    action_type: str  # The action that was taken
    target_id: str = ""
    success: bool = False  # Did the action achieve its goal?
    reward: float = 0.0  # Computed reward (-1.0 to 1.0)
    reason: str = ""  # Why this outcome
    state_before: dict = field(default_factory=dict)
    state_after: dict = field(default_factory=dict)
    duration: int = 0  # Ticks the action was active


@dataclass
class OutcomeContext:
    """World state snapshot for outcome evaluation."""
    npc_position: tuple[float, float] = (0.0, 0.0)
    target_position: tuple[float, float] = (0.0, 0.0)
    nearby_agents: list[str] = field(default_factory=list)
    nearby_walls: int = 0
    tick: int = 0
    location: str = ""


class OutcomeTracker:
    """
    Evaluates whether NPC actions succeeded.
    Called after the physics step to check outcomes.
    """

    def __init__(self):
        self.pending_actions: dict[str, dict] = {}  # npc_id → {action, tick, context}
        self.outcomes: list[Outcome] = []
        self._max_history = 200  # Trim to prevent memory bloat

    def register_action(self, npc_id: str, tick: int, action_type: str,
                        target_id: str = "", context: Optional[OutcomeContext] = None):
        """Register an action for later outcome evaluation."""
        self.pending_actions[npc_id] = {
            "action_type": action_type,
            "tick": tick,
            "target_id": target_id,
            "context": context or OutcomeContext(),
            "state_before": context.__dict__ if context else {},
        }

    def evaluate(self, npc_id: str, tick: int,
                 current_context: Optional[OutcomeContext] = None) -> Optional[Outcome]:
        """
        Evaluate the outcome of a previously registered action.
        Returns Outcome if one was pending, None otherwise.
        """
        if npc_id not in self.pending_actions:
            return None

        pending = self.pending_actions.pop(npc_id)
        action_type = pending["action_type"]
        target_id = pending["target_id"]
        start_tick = pending["tick"]
        state_before = pending["state_before"]
        before_ctx = pending["context"]

        after_ctx = current_context or OutcomeContext()
        duration = tick - start_tick

        # Evaluate success based on action type
        success, reason, reward = self._evaluate_action(
            action_type, before_ctx, after_ctx, target_id, duration
        )

        outcome = Outcome(
            npc_id=npc_id,
            tick=tick,
            action_type=action_type,
            target_id=target_id,
            success=success,
            reward=reward,
            reason=reason,
            state_before=state_before,
            state_after=after_ctx.__dict__,
            duration=duration,
        )

        self.outcomes.append(outcome)
        self._trim_history()

        return outcome

    def _evaluate_action(self, action_type: str,
                         before: OutcomeContext, after: OutcomeContext,
                         target_id: str, duration: int) -> tuple[bool, str, float]:
        """
        Evaluate specific action type against context change.
        Returns (success, reason, reward).
        """
        if action_type in ("approach", "investigate", "cooperate"):
            return self._evaluate_approach(before, after, target_id, duration)
        elif action_type == "avoid":
            return self._evaluate_avoid(before, after, target_id)
        elif action_type == "explore":
            return self._evaluate_explore(before, after)
        elif action_type == "defect":
            return self._evaluate_defect(before, after, target_id)
        else:
            return True, "neutral action", 0.0

    def _evaluate_approach(self, before: OutcomeContext, after: OutcomeContext,
                           target_id: str, duration: int) -> tuple[bool, str, float]:
        """Did the NPC get closer to its target?"""
        if not target_id:
            return False, "no target specified", -0.1

        # Success if target is now in nearby_agents
        if target_id in after.nearby_agents:
            # Faster is better, but always positive for success
            speed_bonus = max(0.0, 0.3 * (1.0 - duration / 20.0))
            reward = 0.4 + speed_bonus  # Base 0.4 + speed bonus up to 0.3
            reward = min(1.0, reward)
            return True, f"reached target {target_id} in {duration} ticks", reward

        # Partial success: made progress
        dx = after.target_position[0] - after.npc_position[0]
        dy = after.target_position[1] - after.npc_position[1]
        dist_now = math.sqrt(dx * dx + dy * dy)
        dx_before = before.target_position[0] - before.npc_position[0]
        dy_before = before.target_position[1] - before.npc_position[1]
        dist_before = math.sqrt(dx_before * dx_before + dy_before * dy_before)

        if dist_before > 0 and dist_now < dist_before:
            progress = (dist_before - dist_now) / dist_before
            return progress > 0.1, f"{'approached' if progress > 0.1 else 'failed to approach'} target", progress * 0.3

        return False, "no progress toward target", -0.2

    def _evaluate_avoid(self, before: OutcomeContext, after: OutcomeContext,
                        target_id: str) -> tuple[bool, str, float]:
        """Did the NPC get farther from its target/threat?"""
        if not target_id:
            return True, "no specific threat, avoidance succeeded", 0.3

        # Success if target is no longer in nearby_agents
        if target_id not in after.nearby_agents:
            return True, f"evaded {target_id}", 0.5
        return False, f"still near {target_id}", -0.1

    def _evaluate_explore(self, before: OutcomeContext, after: OutcomeContext) -> tuple[bool, str, float]:
        """Did exploration lead to new discoveries?"""
        new_agents = set(after.nearby_agents) - set(before.nearby_agents)
        new_location = after.location != before.location and after.location != ""

        if new_agents:
            return True, f"discovered {len(new_agents)} new agent(s)", 0.4
        elif new_location:
            return True, f"explored new area ({after.location})", 0.3
        else:
            return True, "exploring, no new discoveries", 0.1  # Neutral positive

    def _evaluate_defect(self, before: OutcomeContext, after: OutcomeContext,
                         target_id: str) -> tuple[bool, str, float]:
        """Defection: short-term gain, long-term trust cost."""
        if not target_id:
            return False, "no target to defect against", -0.3

        # Defection "succeeds" if target was vulnerable (lower trust)
        # But always carries a trust penalty
        return True, f"defected against {target_id} (trust penalty applies)", 0.3

    def get_outcomes_for(self, npc_id: str, limit: int = 20) -> list[Outcome]:
        """Get recent outcomes for an NPC."""
        results = [o for o in reversed(self.outcomes) if o.npc_id == npc_id]
        return results[:limit]

    def get_success_rate(self, npc_id: str) -> float:
        """Get overall success rate for an NPC."""
        outcomes = [o for o in self.outcomes if o.npc_id == npc_id]
        if not outcomes:
            return 0.5  # Neutral default
        successes = sum(1 for o in outcomes if o.success)
        return successes / len(outcomes)

    def get_average_reward(self, npc_id: str) -> float:
        """Get average reward for an NPC."""
        outcomes = [o for o in self.outcomes if o.npc_id == npc_id]
        if not outcomes:
            return 0.0
        return sum(o.reward for o in outcomes) / len(outcomes)

    def _trim_history(self):
        """Trim outcome history to prevent memory bloat."""
        if len(self.outcomes) > self._max_history:
            self.outcomes = self.outcomes[-self._max_history:]

    def get_stats(self) -> dict:
        """Get outcome statistics."""
        return {
            "total_outcomes": len(self.outcomes),
            "pending_actions": len(self.pending_actions),
            "npcs": list(set(o.npc_id for o in self.outcomes)),
        }


# ──────────────────────────────────────────────────────────────
# REWARD ENGINE
# ──────────────────────────────────────────────────────────────

class RewardEngine:
    """
    Converts outcomes to reward signals for learning.
    Provides multiple reward types:
    - Extrinsic: based on action success/failure
    - Intrinsic: based on curiosity (novelty, learning progress)
    - Social: based on trust changes and cooperation outcomes
    - Moral: based on alignment with prosocial values
    """

    def __init__(self):
        self._reward_history: list[dict] = []
        self._max_history = 500
        self._novelty_tracker: dict[str, int] = {}  # location → visit count

    def compute_reward(self, outcome: Outcome, stage_name: str = "adult") -> dict:
        """
        Compute multiple reward components for an outcome.
        Returns dict with reward types.
        """
        extrinsic = self._extrinsic_reward(outcome)
        intrinsic = self._intrinsic_reward(outcome)
        social = self._social_reward(outcome)
        moral = self._moral_reward(outcome)

        # Stage-dependent weighting
        weights = self._stage_weights(stage_name)

        total = (
            weights["extrinsic"] * extrinsic +
            weights["intrinsic"] * intrinsic +
            weights["social"] * social +
            weights["moral"] * moral
        )

        # Clamp to [-1.0, 1.0]
        total = max(-1.0, min(1.0, total))

        reward = {
            "extrinsic": round(extrinsic, 3),
            "intrinsic": round(intrinsic, 3),
            "social": round(social, 3),
            "moral": round(moral, 3),
            "total": round(total, 3),
            "weights": weights,
        }

        self._reward_history.append({
            "npc_id": outcome.npc_id,
            "tick": outcome.tick,
            "reward": reward,
        })
        self._trim_history()

        return reward

    def _extrinsic_reward(self, outcome: Outcome) -> float:
        """Reward based on action success."""
        if outcome.success:
            return max(0.1, outcome.reward)  # Minimum positive for success
        return min(-0.1, outcome.reward)  # Minimum negative for failure

    def _intrinsic_reward(self, outcome: Outcome) -> float:
        """Reward based on curiosity and novelty."""
        # Novelty bonus: visiting new locations
        location = outcome.state_after.get("location", "")
        if location:
            visits = self._novelty_tracker.get(location, 0)
            self._novelty_tracker[location] = visits + 1
            # Diminishing returns on revisit
            if visits == 0:
                return 0.3  # First visit bonus
            elif visits < 3:
                return 0.1  # Small bonus for few revisits
        return 0.0  # No intrinsic reward

    def _social_reward(self, outcome: Outcome) -> float:
        """Reward based on social outcomes."""
        if outcome.action_type == "cooperate":
            return 0.4 if outcome.success else -0.2
        elif outcome.action_type == "defect":
            return -0.3  # Social penalty for defection (long-term cost)
        elif outcome.action_type == "avoid":
            return -0.1  # Social cost of isolation
        return 0.0

    def _moral_reward(self, outcome: Outcome) -> float:
        """Reward based on moral alignment."""
        # Prosocial actions are morally rewarded
        prosocial = ["cooperate", "help", "protect"]
        antisocial = ["defect", "attack", "harm"]

        if outcome.action_type in prosocial:
            return 0.3
        elif outcome.action_type in antisocial:
            return -0.3
        return 0.0  # Neutral for other actions

    def _stage_weights(self, stage_name: str) -> dict:
        """Reward weighting by developmental stage."""
        weights = {
            "infant": {
                "extrinsic": 0.5, "intrinsic": 0.4, "social": 0.05, "moral": 0.05,
            },
            "child": {
                "extrinsic": 0.4, "intrinsic": 0.3, "social": 0.2, "moral": 0.1,
            },
            "adolescent": {
                "extrinsic": 0.3, "intrinsic": 0.2, "social": 0.3, "moral": 0.2,
            },
            "adult": {
                "extrinsic": 0.25, "intrinsic": 0.15, "social": 0.3, "moral": 0.3,
            },
        }
        return weights.get(stage_name, weights["adult"])

    def get_reward_history(self, npc_id: str, limit: int = 50) -> list[dict]:
        """Get recent reward history for an NPC."""
        results = [r for r in reversed(self._reward_history)
                   if r["npc_id"] == npc_id]
        return results[:limit]

    def get_average_reward(self, npc_id: str) -> dict:
        """Get average reward components for an NPC."""
        history = self.get_reward_history(npc_id, limit=100)
        if not history:
            return {"extrinsic": 0.0, "intrinsic": 0.0, "social": 0.0,
                    "moral": 0.0, "total": 0.0}

        return {
            "extrinsic": sum(r["reward"]["extrinsic"] for r in history) / len(history),
            "intrinsic": sum(r["reward"]["intrinsic"] for r in history) / len(history),
            "social": sum(r["reward"]["social"] for r in history) / len(history),
            "moral": sum(r["reward"]["moral"] for r in history) / len(history),
            "total": sum(r["reward"]["total"] for r in history) / len(history),
        }

    def _trim_history(self):
        if len(self._reward_history) > self._max_history:
            self._reward_history = self._reward_history[-self._max_history:]


# ──────────────────────────────────────────────────────────────
# LEARNING ENGINE (Reinforcement Learning)
# ──────────────────────────────────────────────────────────────

class LearningEngine:
    """
    Reinforcement learning from reward signals.
    Updates pattern strengths, memory confidence, and behavioral preferences.
    """

    def __init__(self, learning_rate: float = 0.1):
        self.learning_rate = learning_rate
        self._action_values: dict[str, dict[str, float]] = {}  # npc_id → {action → value}
        self._update_count = 0

    def update(self, npc_id: str, action_type: str, reward: float,
               context_trigger: str = "", context_response: str = ""):
        """
        Update learning from a reward signal.
        - Strengthens patterns associated with rewarded actions
        - Weakens patterns associated with punished actions
        - Updates action value estimates (Q-learning style)
        """
        self._update_count += 1

        # Q-learning style update
        if npc_id not in self._action_values:
            self._action_values[npc_id] = {}
        if action_type not in self._action_values[npc_id]:
            self._action_values[npc_id][action_type] = 0.0

        # Temporal difference update
        old_value = self._action_values[npc_id][action_type]
        new_value = old_value + self.learning_rate * (reward - old_value)
        self._action_values[npc_id][action_type] = new_value

        # Update memory confidence and patterns via callbacks
        # (Called from NPC cognitive instance)
        return {
            "action_type": action_type,
            "old_value": round(old_value, 3),
            "new_value": round(new_value, 3),
            "delta": round(new_value - old_value, 3),
        }

    def get_best_action(self, npc_id: str, exploration_rate: float = 0.1) -> str:
        """
        Get the best-known action for an NPC, with ε-greedy exploration.
        """
        import random
        if npc_id not in self._action_values or not self._action_values[npc_id]:
            return "explore"

        if random.random() < exploration_rate:
            return random.choice(list(self._action_values[npc_id].keys()))

        return max(self._action_values[npc_id],
                   key=self._action_values[npc_id].get)

    def get_action_values(self, npc_id: str) -> dict[str, float]:
        """Get all action values for an NPC."""
        return self._action_values.get(npc_id, {}).copy()

    def get_stats(self) -> dict:
        """Get learning statistics."""
        total_updates = self._update_count
        npcs_trained = len(self._action_values)
        return {
            "total_updates": total_updates,
            "npcs_trained": npcs_trained,
            "action_values_per_npc": {
                npc: len(values)
                for npc, values in self._action_values.items()
            },
        }


# ──────────────────────────────────────────────────────────────
# COMPLEXITY MONITOR (Simplified the undisclosed proprietary model scoring)
# ──────────────────────────────────────────────────────────────

class ComplexityMonitor:
    """
    Tracks behavioral complexity using simplified versions of
    the undisclosed proprietary model's complex scoring metrics.

    Metrics:
    - Entropy: Diversity of actions (Shannon entropy)
    - Stability: Consistency of behavior (Lyapunov-like)
    - Learning rate: How quickly action values change
    """

    def __init__(self):
        self._action_sequences: dict[str, list[str]] = {}  # npc_id → [actions]
        self._reward_sequences: dict[str, list[float]] = {}  # npc_id → [rewards]

    def record_action(self, npc_id: str, action_type: str):
        """Record an action for complexity analysis."""
        if npc_id not in self._action_sequences:
            self._action_sequences[npc_id] = []
        self._action_sequences[npc_id].append(action_type)
        self._trim(npc_id, self._action_sequences, 200)

    def record_reward(self, npc_id: str, reward: float):
        """Record a reward for stability analysis."""
        if npc_id not in self._reward_sequences:
            self._reward_sequences[npc_id] = []
        self._reward_sequences[npc_id].append(reward)
        self._trim(npc_id, self._reward_sequences, 200)

    def compute_entropy(self, npc_id: str) -> float:
        """
        Compute Shannon entropy of action distribution.
        High entropy = diverse behavior, Low entropy = repetitive.
        """
        actions = self._action_sequences.get(npc_id, [])
        if not actions:
            return 0.0

        counts = {}
        for a in actions:
            counts[a] = counts.get(a, 0) + 1

        total = len(actions)
        entropy = 0.0
        for count in counts.values():
            p = count / total
            if p > 0:
                entropy -= p * math.log2(p)

        # Normalize to [0, 1] by max possible entropy
        num_types = len(counts)
        max_entropy = math.log2(num_types) if num_types > 1 else 1.0
        return entropy / max_entropy if max_entropy > 0 else 0.0

    def compute_stability(self, npc_id: str) -> float:
        """
        Compute behavioral stability (simplified Lyapunov-like measure).
        Measures average change in reward sequence.
        Low change = stable, High change = chaotic.
        """
        rewards = self._reward_sequences.get(npc_id, [])
        if len(rewards) < 2:
            return 0.5  # Neutral default

        changes = []
        for i in range(1, len(rewards)):
            changes.append(abs(rewards[i] - rewards[i - 1]))

        avg_change = sum(changes) / len(changes)
        # Low change = high stability
        stability = max(0.0, min(1.0, 1.0 - avg_change * 2))
        return stability

    def compute_learning_rate(self, npc_id: str) -> float:
        """
        Estimate how quickly the NPC is learning.
        Based on variance in recent action values vs older ones.
        """
        rewards = self._reward_sequences.get(npc_id, [])
        if len(rewards) < 10:
            return 0.0  # Not enough data

        # Compare recent vs older variance
        recent = rewards[-10:]
        older = rewards[:-10]

        recent_var = self._variance(recent)
        older_var = self._variance(older) if older else 1.0

        # If recent variance < older variance, learning is stabilizing
        if older_var > 0:
            return max(0.0, 1.0 - recent_var / older_var)
        return 0.0

    def get_metrics(self, npc_id: str) -> dict:
        """Get all complexity metrics for an NPC."""
        return {
            "entropy": round(self.compute_entropy(npc_id), 3),
            "stability": round(self.compute_stability(npc_id), 3),
            "learning_rate": round(self.compute_learning_rate(npc_id), 3),
            "action_count": len(self._action_sequences.get(npc_id, [])),
            "reward_count": len(self._reward_sequences.get(npc_id, [])),
        }

    @staticmethod
    def _variance(values: list[float]) -> float:
        if not values:
            return 0.0
        mean = sum(values) / len(values)
        return sum((x - mean) ** 2 for x in values) / len(values)

    @staticmethod
    def _trim(npc_id: str, data: dict, max_len: int):
        if npc_id in data and len(data[npc_id]) > max_len:
            data[npc_id] = data[npc_id][-max_len:]


# ──────────────────────────────────────────────────────────────
# SCORING ENGINE (Unifies all components)
# ──────────────────────────────────────────────────────────────

class ScoringEngine:
    """
    Unified scoring engine for Manta.
    Combines outcome tracking, reward computation, learning, and complexity.

    Usage:
        scoring = ScoringEngine()
        # After NPC acts:
        scoring.register_action(npc_id, tick, action_type, target_id, context)
        # After physics step:
        outcome = scoring.evaluate(npc_id, tick, new_context)
        rewards = scoring.compute_rewards(outcome, stage_name)
        scoring.learn(npc_id, action_type, rewards["total"])
        metrics = scoring.get_metrics(npc_id)
    """

    def __init__(self, learning_rate: float = 0.1):
        self.outcomes = OutcomeTracker()
        self.rewards = RewardEngine()
        self.learning = LearningEngine(learning_rate)
        self.complexity = ComplexityMonitor()

    def register_action(self, npc_id: str, tick: int, action_type: str,
                        target_id: str = "", context: Optional[OutcomeContext] = None):
        """Register an action for outcome evaluation."""
        self.outcomes.register_action(npc_id, tick, action_type, target_id, context)

    def evaluate(self, npc_id: str, tick: int,
                 current_context: Optional[OutcomeContext] = None) -> Optional[Outcome]:
        """Evaluate outcome of a registered action."""
        outcome = self.outcomes.evaluate(npc_id, tick, current_context)
        if outcome:
            self.complexity.record_action(npc_id, outcome.action_type)
        return outcome

    def compute_rewards(self, outcome: Outcome,
                        stage_name: str = "adult") -> dict:
        """Compute reward signals for an outcome."""
        reward = self.rewards.compute_reward(outcome, stage_name)
        self.complexity.record_reward(outcome.npc_id, reward["total"])
        return reward

    def learn(self, npc_id: str, action_type: str, total_reward: float,
              context_trigger: str = "", context_response: str = ""):
        """Update learning from reward signal."""
        return self.learning.update(npc_id, action_type, total_reward,
                                    context_trigger, context_response)

    def get_metrics(self, npc_id: str) -> dict:
        """Get all scoring metrics for an NPC."""
        return {
            "outcomes": {
                "success_rate": self.outcomes.get_success_rate(npc_id),
                "avg_outcome_reward": self.outcomes.get_average_reward(npc_id),
                "total_outcomes": len(self.outcomes.get_outcomes_for(npc_id)),
            },
            "rewards": self.rewards.get_average_reward(npc_id),
            "learning": {
                "action_values": self.learning.get_action_values(npc_id),
                "best_action": self.learning.get_best_action(npc_id),
            },
            "complexity": self.complexity.get_metrics(npc_id),
        }

    def get_stats(self) -> dict:
        """Get overall scoring engine statistics."""
        return {
            "outcomes": self.outcomes.get_stats(),
            "learning": self.learning.get_stats(),
        }
