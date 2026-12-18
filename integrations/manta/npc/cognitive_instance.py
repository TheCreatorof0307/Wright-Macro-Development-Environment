"""
MANTA — NPC Cognitive Instance.

Scaled-down the undisclosed proprietary model per NPC: perception → memory → reasoning → action.

This is NOT a full the undisclosed proprietary model instance. It's a lightweight cognitive loop
(~300 LOC) with SQLite-backed persistent memory, simple reasoning, and
action selection. Each NPC gets its own isolated instance.

Design principle: lightweight enough for 10+ NPCs, persistent across sessions,
developmentally staged, socially aware.
"""

import sqlite3
import os
import math
import time
import json
import random
from dataclasses import dataclass, field
from typing import Optional


# ──────────────────────────────────────────────────────────────
# DEVELOPMENTAL STAGES
# ──────────────────────────────────────────────────────────────

@dataclass
class DevelopmentalStage:
    """Stage of cognitive development."""
    name: str
    order: int  # 0=infant, 1=child, 2=adolescent, 3=adult
    memory_capacity: int  # Max memories stored
    reasoning_depth: float  # 0.0–1.0, how deep reasoning goes
    curiosity: float  # 0.0–1.0, drive to explore
    abstraction: float  # 0.0–1.0, ability to abstract patterns
    social_awareness: float  # 0.0–1.0, awareness of other NPCs
    trust_sensitivity: float  # 0.0–1.0, how easily trust changes
    action_repertoire: int  # Number of available actions
    cycle_cost_ms: float  # Cognitive cycle time budget


# Canonical stages
INFANT = DevelopmentalStage(
    name="infant", order=0,
    memory_capacity=10, reasoning_depth=0.1, curiosity=0.9,
    abstraction=0.0, social_awareness=0.1, trust_sensitivity=0.3,
    action_repertoire=3, cycle_cost_ms=5.0,
)
CHILD = DevelopmentalStage(
    name="child", order=1,
    memory_capacity=50, reasoning_depth=0.3, curiosity=0.8,
    abstraction=0.2, social_awareness=0.3, trust_sensitivity=0.4,
    action_repertoire=6, cycle_cost_ms=10.0,
)
ADOLESCENT = DevelopmentalStage(
    name="adolescent", order=2,
    memory_capacity=150, reasoning_depth=0.6, curiosity=0.6,
    abstraction=0.5, social_awareness=0.6, trust_sensitivity=0.5,
    action_repertoire=10, cycle_cost_ms=20.0,
)
ADULT = DevelopmentalStage(
    name="adult", order=3,
    memory_capacity=500, reasoning_depth=1.0, curiosity=0.4,
    abstraction=1.0, social_awareness=1.0, trust_sensitivity=0.6,
    action_repertoire=15, cycle_cost_ms=30.0,
)

ALL_STAGES = [INFANT, CHILD, ADOLESCENT, ADULT]

# Experience thresholds for stage transitions (total experience points)
STAGE_THRESHOLDS = {
    "infant": 0,
    "child": 50,
    "adolescent": 200,
    "adult": 500,
}


# ──────────────────────────────────────────────────────────────
# NPC MEMORY (SQLite-backed, persistent across sessions)
# ──────────────────────────────────────────────────────────────

class NPCMemory:
    """
    Persistent memory for an NPC. SQLite-backed, survives session restarts.

    Schema:
    - experiences: factual memories (what happened, where, when)
    - relationships: social memories about other NPCs
    - patterns: learned associations (if X then Y)
    """

    def __init__(self, npc_id: str, db_dir: str = "/tmp/manta-npc-db"):
        self.npc_id = npc_id
        self.db_dir = db_dir
        os.makedirs(db_dir, exist_ok=True)
        self.db_path = os.path.join(db_dir, f"{npc_id}.db")
        self.conn: Optional[sqlite3.Connection] = None
        self.count = 0
        self._connect()

    def _connect(self):
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self):
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS experiences (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tick INTEGER NOT NULL,
                type TEXT NOT NULL,
                content TEXT NOT NULL,
                location TEXT DEFAULT '',
                confidence REAL DEFAULT 0.5,
                emotional_valence REAL DEFAULT 0.0,
                created_at REAL DEFAULT (strftime('%s', 'now'))
            );
            CREATE TABLE IF NOT EXISTS relationships (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                other_npc TEXT NOT NULL,
                trust REAL DEFAULT 0.5,
                interactions INTEGER DEFAULT 0,
                last_seen_tick INTEGER DEFAULT 0,
                notes TEXT DEFAULT '',
                created_at REAL DEFAULT (strftime('%s', 'now'))
            );
            CREATE TABLE IF NOT EXISTS patterns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                trigger TEXT NOT NULL,
                response TEXT NOT NULL,
                strength REAL DEFAULT 0.5,
                activation_count INTEGER DEFAULT 0,
                created_at REAL DEFAULT (strftime('%s', 'now'))
            );
            CREATE INDEX IF NOT EXISTS idx_exp_type ON experiences(type);
            CREATE INDEX IF NOT EXISTS idx_exp_confidence ON experiences(confidence);
            CREATE INDEX IF NOT EXISTS idx_rel_npc ON relationships(other_npc);
        """)

    def store_experience(self, tick: int, exp_type: str, content: str,
                         location: str = "", confidence: float = 0.5,
                         emotional_valence: float = 0.0):
        """Store a new experience."""
        self.conn.execute(
            "INSERT INTO experiences (tick, type, content, location, confidence, emotional_valence) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (tick, exp_type, content, location, confidence, emotional_valence),
        )
        self.conn.commit()
        self.count += 1

    def recall(self, query_type: str = "", query_content: str = "",
               limit: int = 5, min_confidence: float = 0.0) -> list[dict]:
        """Recall memories matching criteria."""
        conditions = []
        params = []

        if query_type:
            conditions.append("type = ?")
            params.append(query_type)
        if query_content:
            conditions.append("content LIKE ?")
            params.append(f"%{query_content}%")
        if min_confidence > 0.0:
            conditions.append("confidence >= ?")
            params.append(min_confidence)

        where = " AND ".join(conditions) if conditions else "1=1"
        cursor = self.conn.execute(
            f"SELECT * FROM experiences WHERE {where} "
            f"ORDER BY emotional_valence DESC, tick DESC LIMIT ?",
            params + [limit],
        )
        return [dict(row) for row in cursor.fetchall()]

    def update_relationship(self, other_npc: str, trust_delta: float,
                            tick: int, notes: str = ""):
        """Update trust with another NPC. Trust grows slowly, breaks fast."""
        row = self.conn.execute(
            "SELECT * FROM relationships WHERE other_npc = ?", (other_npc,)
        ).fetchone()

        if row:
            # Hysteresis: trust grows slowly (×0.3 of delta) but breaks fast (×1.0 of delta)
            if trust_delta >= 0:
                new_trust = row["trust"] + trust_delta * 0.3
            else:
                new_trust = row["trust"] + trust_delta  # Full impact for negative

            new_trust = max(0.0, min(1.0, new_trust))
            self.conn.execute(
                "UPDATE relationships SET trust = ?, interactions = interactions + 1, "
                "last_seen_tick = ?, notes = ? WHERE other_npc = ?",
                (new_trust, tick, notes, other_npc),
            )
        else:
            initial_trust = max(0.0, min(1.0, 0.5 + trust_delta * 0.3))
            self.conn.execute(
                "INSERT INTO relationships (other_npc, trust, interactions, last_seen_tick, notes) "
                "VALUES (?, ?, 1, ?, ?)",
                (other_npc, initial_trust, tick, notes),
            )
        self.conn.commit()

    def get_relationships(self) -> list[dict]:
        """Get all known relationships."""
        cursor = self.conn.execute("SELECT * FROM relationships ORDER BY trust DESC")
        return [dict(row) for row in cursor.fetchall()]

    def get_trust(self, other_npc: str) -> float:
        """Get trust level for a specific NPC."""
        row = self.conn.execute(
            "SELECT trust FROM relationships WHERE other_npc = ?", (other_npc,)
        ).fetchone()
        return row["trust"] if row else 0.5

    def learn_pattern(self, trigger: str, response: str):
        """Learn a new association."""
        existing = self.conn.execute(
            "SELECT * FROM patterns WHERE trigger = ? AND response = ?",
            (trigger, response),
        ).fetchone()

        if existing:
            self.conn.execute(
                "UPDATE patterns SET strength = MIN(1.0, strength + 0.1), "
                "activation_count = activation_count + 1 WHERE trigger = ? AND response = ?",
                (trigger, response),
            )
        else:
            self.conn.execute(
                "INSERT INTO patterns (trigger, response) VALUES (?, ?)",
                (trigger, response),
            )
        self.conn.commit()

    def query_patterns(self, trigger: str = "") -> list[dict]:
        """Query learned patterns."""
        if trigger:
            cursor = self.conn.execute(
                "SELECT * FROM patterns WHERE trigger LIKE ? ORDER BY strength DESC",
                (f"%{trigger}%",),
            )
        else:
            cursor = self.conn.execute(
                "SELECT * FROM patterns ORDER BY strength DESC LIMIT 20"
            )
        return [dict(row) for row in cursor.fetchall()]

    def get_stats(self) -> dict:
        """Get memory statistics."""
        exp_count = self.conn.execute("SELECT COUNT(*) FROM experiences").fetchone()[0]
        rel_count = self.conn.execute("SELECT COUNT(*) FROM relationships").fetchone()[0]
        pat_count = self.conn.execute("SELECT COUNT(*) FROM patterns").fetchone()[0]
        return {
            "experiences": exp_count,
            "relationships": rel_count,
            "patterns": pat_count,
            "total": exp_count + rel_count + pat_count,
        }

    def close(self):
        if self.conn:
            self.conn.close()
            self.conn = None


# ──────────────────────────────────────────────────────────────
# SOCIAL DYNAMICS
# ──────────────────────────────────────────────────────────────

@dataclass
class SocialState:
    """Current social awareness of an NPC."""
    known_npcs: list[str] = field(default_factory=list)
    trust_map: dict[str, float] = field(default_factory=dict)  # npc_id → trust
    reputation: float = 0.5  # How others perceive this NPC
    alliance_with: list[str] = field(default_factory=list)
    rival_of: list[str] = field(default_factory=list)
    last_interactions: dict[str, int] = field(default_factory=dict)  # npc_id → tick

    def get_trust(self, npc_id: str) -> float:
        return self.trust_map.get(npc_id, 0.5)

    def set_trust(self, npc_id: str, trust: float):
        self.trust_map[npc_id] = max(0.0, min(1.0, trust))

    def adjust_trust(self, npc_id: str, delta: float, sensitivity: float = 0.5):
        """Adjust trust with hysteresis."""
        current = self.get_trust(npc_id)
        if delta >= 0:
            self.set_trust(npc_id, current + delta * sensitivity * 0.3)
        else:
            self.set_trust(npc_id, current + delta * sensitivity)  # Fast break

    def record_interaction(self, npc_id: str, tick: int, positive: bool,
                           stage_sensitivity: float):
        """Record a social interaction."""
        if npc_id not in self.known_npcs:
            self.known_npcs.append(npc_id)

        delta = 0.15 if positive else -0.25  # Negative hits harder
        self.adjust_trust(npc_id, delta, stage_sensitivity)
        self.last_interactions[npc_id] = tick

        # Alliance/rivalry thresholds
        if self.get_trust(npc_id) >= 0.8 and npc_id not in self.alliance_with:
            self.alliance_with.append(npc_id)
        if self.get_trust(npc_id) <= 0.2 and npc_id not in self.rival_of:
            self.rival_of.append(npc_id)


class SocialDynamics:
    """
    Manages social interactions between NPCs.
    Implements game theory: cooperate, defect, trust, reputation.
    """

    @staticmethod
    def evaluate_encounter(
        my_trust: float, their_trust: float, stage: DevelopmentalStage
    ) -> str:
        """
        Decide social stance toward another NPC.
        Returns: "cooperate", "defect", "avoid", "explore"
        """
        avg_trust = (my_trust + their_trust) / 2.0

        # Infants: mostly cooperate (naive)
        if stage.order == 0:
            if avg_trust > 0.3:
                return "cooperate"
            return "avoid"

        # Children: cooperate if trust is decent
        if stage.order == 1:
            if avg_trust > 0.5:
                return "cooperate"
            elif avg_trust > 0.3:
                return "explore"
            return "avoid"

        # Adolescents: more strategic, may defect for advantage
        if stage.order == 2:
            if avg_trust > 0.7:
                return "cooperate"
            elif avg_trust > 0.4:
                return "explore"
            elif my_trust > their_trust:
                return "defect"  # Exploit trust advantage
            return "avoid"

        # Adults: fully strategic
        if avg_trust > 0.8:
            return "cooperate"
        elif avg_trust > 0.5:
            return "explore"
        elif my_trust > their_trust + 0.2:
            return "defect"
        return "avoid"

    @staticmethod
    def compute_reputation(interactions: dict[str, int],
                           trust_map: dict[str, float]) -> float:
        """Compute overall reputation from interaction history."""
        if not trust_map:
            return 0.5

        # Weighted average: more recent interactions count more
        total_trust = sum(trust_map.values()) / len(trust_map)
        interaction_count = sum(interactions.values())
        recency_bonus = min(0.2, interaction_count * 0.01)

        return max(0.0, min(1.0, total_trust * 0.8 + recency_bonus))

    @staticmethod
    def prisoner_dilemma(my_cooperate: bool, their_cooperate: bool) -> tuple[float, float]:
        """
        Classic prisoner's dilemma payoff matrix.
        Returns (my_payoff, their_payoff).
        """
        if my_cooperate and their_cooperate:
            return (3.0, 3.0)  # Mutual cooperation
        elif my_cooperate and not their_cooperate:
            return (0.0, 5.0)  # I get exploited
        elif not my_cooperate and their_cooperate:
            return (5.0, 0.0)  # I exploit them
        else:
            return (1.0, 1.0)  # Mutual defection


# ──────────────────────────────────────────────────────────────
# NPC COGNITIVE INSTANCE
# ──────────────────────────────────────────────────────────────

@dataclass
class NPCPerception:
    """What the NPC perceives in a tick."""
    nearby_entities: list[dict] = field(default_factory=list)  # {id, x, y, type, distance}
    sounds: list[dict] = field(default_factory=list)  # {source_id, loudness, direction}
    tick: int = 0
    location: str = ""  # Room name if known


@dataclass
class NPCAction:
    """Action decided by the cognitive instance."""
    type: str = "idle"  # idle, explore, approach, avoid, cooperate, defect, investigate
    target_id: str = ""
    target_x: float = 0.0
    target_y: float = 0.0
    confidence: float = 0.0
    reasoning: str = ""  # Human-readable explanation


class NPCCognitiveInstance:
    """
    Scaled-down the undisclosed proprietary model per NPC.

    Lifecycle:
    1. perceive() — gather sensory data
    2. remember() — recall relevant memories
    3. reason() — decide what to do
    4. act() — produce action
    5. learn() — store experience
    """

    def __init__(self, npc_id: str, identity: str = "",
                 db_dir: str = "/tmp/manta-npc-db",
                 stage: DevelopmentalStage = INFANT,
                 seed: Optional[int] = None):
        self.npc_id = npc_id
        self.identity = identity or npc_id
        self.stage = stage
        self.memory = NPCMemory(npc_id, db_dir)
        self.social = SocialState()
        self.rng = random.Random(seed or hash(npc_id))
        self.last_tick = 0
        self.experience_points = 0
        self.total_cycles = 0
        self.current_action: Optional[NPCAction] = None
        self._pending_perceptions: list[NPCPerception] = []

    # ── Perception ──

    def perceive(self, tick: int, nearby_entities: list[dict],
                 sounds: list[dict] = None, location: str = ""):
        """Register perceptions for this tick."""
        self.last_tick = tick
        perception = NPCPerception(
            nearby_entities=nearby_entities,
            sounds=sounds or [],
            tick=tick,
            location=location,
        )
        self._pending_perceptions.append(perception)

        # Track social awareness
        for ent in nearby_entities:
            if ent.get("type") == "agent" and ent.get("id") != self.npc_id:
                other_id = str(ent["id"])
                if other_id not in self.social.known_npcs:
                    self.social.known_npcs.append(other_id)
                self.social.last_interactions[other_id] = tick

    # ── Memory ──

    def remember(self, query_type: str = "", query_content: str = "") -> list[dict]:
        """Recall relevant memories."""
        # Capacity limit based on developmental stage
        limit = min(10, self.stage.memory_capacity // 5)
        return self.memory.recall(query_type, query_content,
                                  limit=limit,
                                  min_confidence=0.3)

    # ── Reasoning ──

    def reason(self, perception: NPCPerception,
               memories: list[dict]) -> NPCAction:
        """
        Decide action based on perceptions and memories.
        Reasoning depth depends on developmental stage.
        """
        self.total_cycles += 1

        # Stage-dependent reasoning
        if self.stage.order == 0:  # Infant
            return self._infant_reason(perception)
        elif self.stage.order == 1:  # Child
            return self._child_reason(perception, memories)
        elif self.stage.order == 2:  # Adolescent
            return self._adolescent_reason(perception, memories)
        else:  # Adult
            return self._adult_reason(perception, memories)

    def _infant_reason(self, perception: NPCPerception) -> NPCAction:
        """Infant: reflexive actions, no memory integration."""
        if perception.nearby_entities:
            closest = min(perception.nearby_entities,
                         key=lambda e: e.get("distance", 999))
            return NPCAction(
                type="approach" if closest.get("type") != "wall" else "avoid",
                target_id=str(closest.get("id", "")),
                target_x=closest.get("x", 0.0),
                target_y=closest.get("y", 0.0),
                confidence=0.3,
                reasoning="something is nearby",
            )
        return NPCAction(
            type="explore", confidence=0.2,
            reasoning="nothing nearby, wandering",
        )

    def _child_reason(self, perception: NPCPerception,
                      memories: list[dict]) -> NPCAction:
        """Child: basic memory integration, simple pattern matching."""
        # Check for remembered dangers
        dangers = self.memory.recall(query_type="danger", min_confidence=0.4, limit=3)
        for entity in perception.nearby_entities:
            eid = str(entity.get("id", ""))
            if any(d.get("content", "").find(eid) >= 0 for d in dangers):
                return NPCAction(
                    type="avoid", target_id=eid,
                    target_x=entity.get("x", 0.0),
                    target_y=entity.get("y", 0.0),
                    confidence=0.5,
                    reasoning=f"remembered danger near {eid}",
                )

        # Social reasoning
        for entity in perception.nearby_entities:
            if entity.get("type") == "agent":
                other_id = str(entity.get("id", ""))
                trust = self.social.get_trust(other_id)
                if trust > 0.6:
                    return NPCAction(
                        type="cooperate", target_id=other_id,
                        target_x=entity.get("x", 0.0),
                        target_y=entity.get("y", 0.0),
                        confidence=0.6,
                        reasoning=f"trust {other_id} ({trust:.1f})",
                    )
                elif trust < 0.3:
                    return NPCAction(
                        type="avoid", target_id=other_id,
                        confidence=0.5,
                        reasoning=f"distrust {other_id} ({trust:.1f})",
                    )

        if perception.nearby_entities:
            closest = min(perception.nearby_entities,
                         key=lambda e: e.get("distance", 999))
            return NPCAction(
                type="investigate", target_id=str(closest.get("id", "")),
                target_x=closest.get("x", 0.0),
                target_y=closest.get("y", 0.0),
                confidence=0.4,
                reasoning="something interesting nearby",
            )

        return NPCAction(
            type="explore", confidence=0.3,
            reasoning="exploring, nothing notable",
        )

    def _adolescent_reason(self, perception: NPCPerception,
                           memories: list[dict]) -> NPCAction:
        """Adolescent: strategic reasoning, may exploit trust."""
        # Social dynamics
        for entity in perception.nearby_entities:
            if entity.get("type") == "agent":
                other_id = str(entity.get("id", ""))
                my_trust = self.social.get_trust(other_id)
                their_trust = self.social.get_trust(other_id)  # symmetric for now

                stance = SocialDynamics.evaluate_encounter(
                    my_trust, their_trust, self.stage
                )

                if stance == "cooperate":
                    return NPCAction(
                        type="cooperate", target_id=other_id,
                        target_x=entity.get("x", 0.0),
                        target_y=entity.get("y", 0.0),
                        confidence=0.7,
                        reasoning=f"cooperate with {other_id} (trust {my_trust:.1f})",
                    )
                elif stance == "defect":
                    return NPCAction(
                        type="defect", target_id=other_id,
                        confidence=0.6,
                        reasoning=f"exploit trust advantage vs {other_id}",
                    )
                elif stance == "avoid":
                    return NPCAction(
                        type="avoid", target_id=other_id,
                        confidence=0.5,
                        reasoning=f"avoid {other_id} (low trust)",
                    )

        # Pattern-based reasoning
        if memories:
            patterns = self.memory.query_patterns()
            for pat in patterns[:3]:
                if pat["strength"] > 0.7:
                    # High-confidence pattern → act on it
                    return NPCAction(
                        type="explore",
                        confidence=pat["strength"],
                        reasoning=f"pattern: {pat['trigger']} → {pat['response']}",
                    )

        return self._child_reason(perception, memories)

    def _adult_reason(self, perception: NPCPerception,
                      memories: list[dict]) -> NPCAction:
        """Adult: full strategic reasoning, long-term planning."""
        # Multi-step reasoning: evaluate all nearby entities
        agents = [e for e in perception.nearby_entities
                  if e.get("type") == "agent"]

        if agents:
            # Find most trusted ally
            best_ally = None
            best_trust = -1
            for a in agents:
                aid = str(a.get("id", ""))
                trust = self.social.get_trust(aid)
                if trust > best_trust:
                    best_trust = trust
                    best_ally = a

            if best_ally and best_trust > 0.7:
                return NPCAction(
                    type="cooperate", target_id=str(best_ally.get("id", "")),
                    target_x=best_ally.get("x", 0.0),
                    target_y=best_ally.get("y", 0.0),
                    confidence=0.8,
                    reasoning=f"ally with {best_ally.get('id')} (trust {best_trust:.1f})",
                )

            # Evaluate prisoner's dilemma with each agent
            for a in agents:
                aid = str(a.get("id", ""))
                my_trust = self.social.get_trust(aid)
                their_trust = my_trust  # symmetric

                stance = SocialDynamics.evaluate_encounter(
                    my_trust, their_trust, self.stage
                )
                if stance == "defect" and my_trust > 0.5:
                    return NPCAction(
                        type="defect", target_id=aid,
                        confidence=0.7,
                        reasoning=f"strategic defection vs {aid}",
                    )

        # Memory-driven exploration
        patterns = self.memory.query_patterns()
        weak_patterns = [p for p in patterns if p["strength"] < 0.5]
        if weak_patterns:
            weakest = min(weak_patterns, key=lambda p: p["strength"])
            return NPCAction(
                type="investigate",
                confidence=0.5,
                reasoning=f"investigate weak pattern: {weakest['trigger']}",
            )

        return NPCAction(
            type="explore", confidence=0.6,
            reasoning="strategic exploration",
        )

    # ── Action ──

    def act(self) -> Optional[NPCAction]:
        """Get the decided action for this tick."""
        if not self._pending_perceptions:
            return None

        perception = self._pending_perceptions[-1]  # Latest
        memories = self.remember()
        action = self.reason(perception, memories)
        self.current_action = action

        # Learn from this cycle
        self._learn(perception, action)
        self._pending_perceptions.clear()

        return action

    # ── Learning ──

    def _learn(self, perception: NPCPerception, action: NPCAction):
        """Store experience and update patterns."""
        self.experience_points += 1

        # Store experience
        content = f"{action.type} at ({perception.location or 'unknown'})"
        emotional_valence = 0.0
        exp_type = "action"

        # Emotional tagging based on action type
        if action.type == "cooperate":
            emotional_valence = 0.3
            exp_type = "social_positive"
        elif action.type in ("defect", "avoid"):
            emotional_valence = -0.2
            exp_type = "social_negative"
        elif action.type == "investigate":
            emotional_valence = 0.1
            exp_type = "curiosity"

        self.memory.store_experience(
            tick=perception.tick,
            exp_type=exp_type,
            content=content,
            location=perception.location,
            confidence=action.confidence,
            emotional_valence=emotional_valence,
        )

        # Learn patterns: if same context → same action, strengthen association
        trigger = f"nearby={len(perception.nearby_entities)} location={perception.location or 'unknown'}"
        self.memory.learn_pattern(trigger, action.type)

        # Update social memory from interactions
        for ent in perception.nearby_entities:
            if ent.get("type") == "agent":
                other_id = str(ent["id"])
                was_positive = action.type in ("cooperate", "investigate")
                self.social.record_interaction(
                    other_id, perception.tick, was_positive,
                    self.stage.trust_sensitivity,
                )
                self.memory.update_relationship(
                    other_id,
                    trust_delta=0.1 if was_positive else -0.15,
                    tick=perception.tick,
                    notes=f"{action.type}",
                )

        # Check for developmental stage transition
        self._check_stage_transition()

    def _check_stage_transition(self):
        """Check if NPC should advance to next developmental stage."""
        current_name = self.stage.name
        next_threshold = None

        for stage in ALL_STAGES:
            if stage.order > self.stage.order:
                if self.experience_points >= STAGE_THRESHOLDS.get(stage.name, 9999):
                    next_threshold = stage.name

        if next_threshold:
            new_stage = next(s for s in ALL_STAGES if s.name == next_threshold)
            old_stage = self.stage.name
            self.stage = new_stage
            # Store milestone experience
            self.memory.store_experience(
                tick=self.last_tick, exp_type="milestone",
                content=f"advanced from {old_stage} to {new_stage}",
                confidence=1.0, emotional_valence=0.5,
            )

    # ── Utility ──

    def get_stats(self) -> dict:
        return {
            "npc_id": self.npc_id,
            "identity": self.identity,
            "stage": self.stage.name,
            "experience_points": self.experience_points,
            "total_cycles": self.total_cycles,
            "memory": self.memory.get_stats(),
            "social": {
                "known_npcs": len(self.social.known_npcs),
                "alliances": len(self.social.alliance_with),
                "rivals": len(self.social.rival_of),
                "reputation": self.social.reputation,
            },
        }

    def get_attention_walk(self) -> float:
        """[0,1] priority score — XP (0.4), memory (0.3), social (0.2), age (0.1)."""
        stats = self.get_stats()
        xp = min(1.0, stats["experience_points"] / 500.0) * 0.4
        mem = min(1.0, stats["memory"]["total"] / 50.0) * 0.3
        soc = min(1.0, stats["social"]["known_npcs"] / 5.0) * 0.2
        age = min(1.0, stats["total_cycles"] / 200.0) * 0.1
        return xp + mem + soc + age

    def close(self):
        self.memory.close()
