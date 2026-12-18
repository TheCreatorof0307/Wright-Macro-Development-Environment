"""
MANTA Cognitive Pipeline — Full the undisclosed proprietary model integration.

Perception → NCC Activation → Scoring → Soul → Knowledge Graph → Action

This connects Manta's game world to the undisclosed proprietary model's cognitive infrastructure:
- NCC (Neural Cognitive Cloud) for memory activation
- Scoring engine (Lyapunov, DFA, Hausdorff) for behavior evaluation
- Soul system (7 facets) for ethical/value alignment
- Knowledge Graph for associative reasoning
"""

import sqlite3
import os
import math
import time
from dataclasses import dataclass, field
from typing import Optional

from ..ecs.entity import World, Entity


@dataclass
class CognitiveState:
    """Full state of a cognitive cycle."""
    tick: int = 0
    # Stage 1: Perception
    perceptions: list[dict] = field(default_factory=list)
    # Stage 2: NCC
    ncc_activations: list[dict] = field(default_factory=list)
    ncc_cluster_hits: dict[str, int] = field(default_factory=dict)
    # Stage 3: Scoring
    behavior_scores: dict[str, float] = field(default_factory=dict)
    lyapunov_exponent: float = 0.0
    complexity_score: float = 0.0
    # Stage 4: Soul
    soul_state: dict = field(default_factory=dict)
    moral_alignment: float = 0.5
    # Stage 5: Knowledge Graph
    kg_paths: list[dict] = field(default_factory=list)
    # Stage 6: Action
    selected_action: str = ""
    action_confidence: float = 0.0


class NCCInterface:
    """
    Interface to the undisclosed proprietary model's Neural Cognitive Cloud.
    Activates memories based on game-world perceptions.
    """

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._db: Optional[sqlite3.Connection] = None

    def connect(self) -> bool:
        try:
            if os.path.exists(self.db_path):
                self._db = sqlite3.connect(self.db_path)
                self._db.row_factory = sqlite3.Row
                return True
        except Exception:
            pass
        return False

    def activate_memories(self, tags: list[str], limit: int = 10) -> list[dict]:
        """Activate memories matching perception tags."""
        if not self._db or not tags:
            return []

        memories = []
        query = "SELECT fact, category, confidence FROM memories WHERE "
        conditions = []
        params = []
        for tag in tags:
            conditions.append("fact LIKE ?")
            params.append(f"%{tag}%")
        query += " OR ".join(conditions) + f" LIMIT {limit}"

        try:
            cursor = self._db.execute(query, params)
            for row in cursor.fetchall():
                memories.append({
                    "fact": row["fact"],
                    "category": row["category"],
                    "confidence": row["confidence"],
                })
        except Exception:
            pass

        return memories

    def get_related_concepts(self, concept: str, depth: int = 2) -> list[dict]:
        """Find related concepts in the knowledge graph."""
        if not self._db:
            return []

        results = []
        try:
            cursor = self._db.execute(
                "SELECT to_concept, relation FROM connections "
                "WHERE from_concept = ? LIMIT 10",
                (concept,),
            )
            for row in cursor.fetchall():
                results.append({
                    "concept": row["to_concept"],
                    "relation": row["relation"],
                    "source": concept,
                })
        except Exception:
            pass

        return results

    def get_identity(self) -> dict:
        """Get the undisclosed proprietary model identity values."""
        if not self._db:
            return {}

        identity = {}
        try:
            cursor = self._db.execute("SELECT key, value FROM identity")
            for row in cursor.fetchall():
                identity[row["key"]] = row["value"]
        except Exception:
            pass

        return identity

    def get_soul_facets(self) -> dict:
        """Get soul facet data if available."""
        if not self._db:
            return {}

        facets = {}
        try:
            # Try to get soul data from various tables
            for table in ["soul_state", "soul_facets", "soul"]:
                try:
                    cursor = self._db.execute(f"SELECT * FROM {table} LIMIT 1")
                    cols = [desc[0] for desc in cursor.description]
                    row = cursor.fetchone()
                    if row:
                        for col, val in zip(cols, row):
                            facets[col] = val
                except Exception:
                    continue
        except Exception:
            pass

        return facets

    def get_memory_count(self) -> int:
        if not self._db:
            return 0
        try:
            cursor = self._db.execute("SELECT COUNT(*) as cnt FROM memories")
            return cursor.fetchone()["cnt"]
        except Exception:
            return 0

    def get_connection_count(self) -> int:
        if not self._db:
            return 0
        try:
            cursor = self._db.execute("SELECT COUNT(*) as cnt FROM connections")
            return cursor.fetchone()["cnt"]
        except Exception:
            return 0

    def close(self):
        if self._db:
            self._db.close()
            self._db = None


class ScoringEngine:
    """
    Behavior scoring engine.
    Evaluates NPC actions using simplified versions of the undisclosed proprietary model's complex scoring.
    """

    def __init__(self):
        self._score_history: list[float] = []

    def evaluate_behavior(self, entity: Entity, context: dict) -> dict:
        """
        Evaluate an entity's behavioral state.
        Returns scores for different behavioral dimensions.
        """
        scores = {}

        # Memory confidence score
        memories = context.get("memories", [])
        if memories:
            scores["memory_confidence"] = sum(
                m.get("confidence", 0.5) for m in memories
            ) / len(memories)
            scores["memory_count"] = len(memories)
        else:
            scores["memory_confidence"] = 0.0
            scores["memory_count"] = 0

        # Perception complexity
        perceptions = context.get("perceptions", {})
        visual_count = len(perceptions.get("visual", []))
        auditory_count = len(perceptions.get("auditory", []))
        scores["visual_complexity"] = visual_count
        scores["auditory_complexity"] = auditory_count
        scores["total_stimuli"] = visual_count + auditory_count

        # Behavioral stability (based on score history)
        scores["stability"] = self._compute_stability()

        # Urgency
        scores["urgency"] = min(1.0, scores["total_stimuli"] / 10.0)

        return scores

    def _compute_stability(self) -> float:
        """Compute behavioral stability from score history."""
        if len(self._score_history) < 2:
            return 0.5

        # Simplified Lyapunov-like measure: average change magnitude
        changes = []
        for i in range(1, len(self._score_history)):
            changes.append(abs(self._score_history[i] - self._score_history[i-1]))

        avg_change = sum(changes) / len(changes)
        # Low change = high stability
        stability = max(0.0, 1.0 - avg_change * 2)

        return stability

    def record_score(self, score: float):
        self._score_history.append(score)
        if len(self._score_history) > 100:
            self._score_history.pop(0)


class SoulInterface:
    """
    Interface to the undisclosed proprietary model's soul system.
    Provides ethical constraints and value alignment for NPCs.
    """

    def __init__(self, identity: Optional[dict] = None):
        self.identity = identity or {}
        self._values: dict[str, float] = {
            "harm_avoidance": 0.8,
            "honesty": 0.7,
            "helpfulness": 0.6,
            "curiosity": 0.5,
            "self_preservation": 0.4,
        }

    def evaluate_action(self, action: str, context: dict) -> float:
        """
        Evaluate an action against soul values.
        Returns alignment score 0.0–1.0.
        """
        # Simple keyword-based evaluation
        alignment = 0.5  # Neutral default

        harmful_actions = ["attack", "destroy", "harm", "kill"]
        helpful_actions = ["help", "protect", "guide", "assist"]
        curious_actions = ["investigate", "explore", "examine", "search"]

        action_lower = action.lower()

        if any(kw in action_lower for kw in harmful_actions):
            alignment = max(0.0, 1.0 - self._values["harm_avoidance"])
        elif any(kw in action_lower for kw in helpful_actions):
            alignment = self._values["helpfulness"]
        elif any(kw in action_lower for kw in curious_actions):
            alignment = self._values["curiosity"]

        return alignment

    def get_mood(self) -> float:
        """Get current mood based on recent experiences."""
        return self._values.get("mood", 0.5)


class CognitivePipeline:
    """
    Full cognitive pipeline for Manta agents.
    Runs: Perception → NCC → Scoring → Soul → KG → Action
    """

    def __init__(self, db_path: str = ""):
        if not db_path:
            db_path = os.path.expanduser("~/.manta/model.db")
        self.db_path = db_path
        self.ncc = NCCInterface(db_path)
        self.scorer = ScoringEngine()
        self.soul: Optional[SoulInterface] = None
        self.connected = False
        self.state = CognitiveState()

    def connect(self) -> bool:
        """Connect to the undisclosed proprietary model database."""
        if self.ncc.connect():
            self.connected = True
            identity = self.ncc.get_identity()
            self.soul = SoulInterface(identity)
            return True
        return False

    def cycle(self, world: World, tick: int) -> CognitiveState:
        """Run one full cognitive cycle for all agents."""
        self.state.tick = tick
        self.state.perceptions.clear()
        self.state.ncc_activations.clear()
        self.state.kg_paths.clear()

        if not self.connected:
            return self.state

        # Get all cognitive agents
        agents = world.query("transform", "agent", "perception", "behavior_state")

        for agent in agents:
            self._process_agent(world, agent)

        return self.state

    def _process_agent(self, world: World, agent: Entity):
        """Process cognitive pipeline for a single agent."""
        agent_id = agent.id
        transform = agent.get("transform")
        perception = agent.get("perception")
        behavior = agent.get("behavior_state")
        agent_comp = agent.get("agent")

        # ── Stage 1: Perception already populated by sensory system ──
        percept_data = {
            "agent_id": agent_id,
            "position": (transform.x, transform.y),
            "visual": perception.visual.copy(),
            "auditory": perception.auditory.copy(),
        }
        self.state.perceptions.append(percept_data)

        # ── Stage 2: NCC Activation ──
        nearby_tags = [p.get("tag", "") for p in perception.visual]
        memories = self.ncc.activate_memories(nearby_tags, limit=10)

        activation = {
            "agent_id": agent_id,
            "tags": nearby_tags,
            "memories": memories,
        }
        self.state.ncc_activations.append(activation)

        # Track cluster hits by category
        for mem in memories:
            cat = mem.get("category", "general")
            self.state.ncc_cluster_hits[cat] = self.state.ncc_cluster_hits.get(cat, 0) + 1

        # ── Stage 3: Scoring ──
        scores = self.scorer.evaluate_behavior(agent, {
            "memories": memories,
            "perceptions": percept_data,
        })
        for k, v in scores.items():
            self.state.behavior_scores[f"{agent_id}:{k}"] = v

        # Record for stability tracking
        if "memory_confidence" in scores:
            self.scorer.record_score(scores["memory_confidence"])

        # ── Stage 4: Soul Check ──
        if self.soul:
            # Check what action the agent wants to take
            desired_action = self._decide_action(behavior, percept_data, memories)
            moral_score = self.soul.evaluate_action(desired_action, {
                "agent": agent_comp.identity,
                "target": percept_data.get("visual", []),
            })
            self.state.moral_alignment = moral_score

            # Update mood based on alignment
            agent_comp.mood = agent_comp.mood * 0.9 + moral_score * 0.1

        # ── Stage 5: Knowledge Graph Reasoning ──
        for memory in memories[:3]:  # Top 3 memories
            related = self.ncc.get_related_concepts(
                memory.get("category", "general"), depth=2
            )
            if related:
                self.state.kg_paths.append({
                    "agent_id": agent_id,
                    "memory": memory["fact"][:100],
                    "related": related,
                })

        # ── Stage 6: Action Selection ──
        action = self._decide_action(behavior, percept_data, memories)
        confidence = scores.get("memory_confidence", 0.0)

        behavior.state = action
        behavior.state_timer = 0.0
        self.state.selected_action = action
        self.state.action_confidence = confidence

    def _decide_action(self, behavior, percept_data: dict, memories: list) -> str:
        """Decide what action to take based on cognitive state."""
        visual = percept_data.get("visual", [])
        auditory = percept_data.get("auditory", [])
        memory_confidence = (
            sum(m.get("confidence", 0.5) for m in memories) / len(memories)
            if memories else 0.0
        )

        # If there are nearby entities and high memory confidence → investigate
        if visual and memory_confidence > 0.7:
            closest = min(visual, key=lambda v: v.get("distance", 999))
            behavior.target_entity = str(closest.get("entity_id", ""))
            return "investigate"

        # If there are nearby entities but low confidence → observe cautiously
        if visual and memory_confidence > 0.4:
            behavior.target_entity = None
            return "observe"

        # If there's sound but no visual → investigate sound
        if auditory and not visual:
            loudest = max(auditory, key=lambda a: a.get("loudness", 0))
            behavior.target_entity = str(loudest.get("entity_id", ""))
            return "investigate_sound"

        # Default: explore
        return "explore"

    def close(self):
        self.ncc.close()
