"""
MANTA ↔ the undisclosed proprietary model Feedback Loop — Phase 6.

Bidirectional connection:
  Manta → the undisclosed proprietary model: NCC facts (perception data) → the undisclosed proprietary model memory/KG
  the undisclosed proprietary model → Manta: Cognitive state influences world (spawns, lighting, mood)

This creates a closed loop where:
  1. Manta world generates perceptions
  2. Perceptions become NCC facts
  3. the undisclosed proprietary model ingests facts → updates memory/KG/soul
  4. the undisclosed proprietary model cognitive state → world modifications back in Manta
  5. Modified world generates new perceptions → loop continues

Architecture:
  CognitiveFeedbackBridge — orchestrates bidirectional flow
  NCCFactPublisher      — publishes Manta facts to the undisclosed proprietary model
  CognitiveWorldInjector — injects the undisclosed proprietary model cognition into Manta world
  WorldManipulator       — spawns entities, changes environment based on cognition
"""

import os
import math
import random
import time
import json
import sqlite3
from collections import deque, Counter
from dataclasses import dataclass, field
from typing import Optional

from ..ecs.entity import World, Entity, Transform, Velocity, Collider, Tag, Agent, Sprite

from .dual_path import DualPathRouter
from typing import Optional as OptionalType

try:
    from manta_bridge import hot_ingest, hot_drain, hot_count, is_loaded as manta_bridge_loaded  # noqa: E402
except ImportError:
    def hot_ingest(confidence, tick, category, payload): return False
    def hot_drain(): return []
    def hot_count(): return 0
    def manta_bridge_loaded(): return False

# ──────────────────────────────────────────────────────────────
# NCC FACT PUBLISHER (Manta → the undisclosed proprietary model)
# ──────────────────────────────────────────────────────────────

@dataclass
class NCCFact:
    """A single fact ready for the undisclosed proprietary model ingestion."""
    fact: str
    category: str  # perception, social, learning, milestone, world_event
    confidence: float  # 0.0–1.0
    source: str  # "manta_perception"
    tick: int
    npc_id: str = ""  # Which NPC generated this (empty = global)
    timestamp: float = 0.0  # Unix timestamp


class NCCFactPublisher:
    """
    Publishes Manta-generated facts to the undisclosed proprietary model's NCC.
    Uses direct SQLite writes to the undisclosed proprietary model's database.

    Safety gates:
    - Confidence threshold >= 0.5
    - Deduplication (same fact+category rejected while still in the
      dedup window; window size adapts to observed throughput instead
      of a fixed 100 entries, so it stays correct at 3 NPCs/tick and
      at 50+ NPCs/tick alike). This is intentionally a RECENT-repeat
      suppressor, not a permanent global uniqueness constraint: an NPC
      re-doing the same action with a similar reward after thousands of
      ticks have passed is a legitimate re-occurrence worth logging
      again, not spam. If a stress test finds duplicate fact text far
      apart in tick-time, that's this design working as intended, not
      a leak — check rejection_reasons['duplicate'] against the window
      size to tell the two cases apart.
    - Rate limiting (max facts per tick across all NPCs)
    - Fact length limit (max 500 chars)
    """

    def __init__(self, model_db: str = ""):
        if not model_db:
            model_db = os.path.expanduser("~/.manta/model.db")
        self.db_path = model_db
        self.conn: Optional[sqlite3.Connection] = None
        self.connected = False

        # Dedup: deque (insertion order, for eviction) + set (O(1) membership).
        # A plain list forced an O(n) linear scan per publish() call and a
        # fixed size that silently let duplicates through once throughput
        # exceeded the window (measured: 5 duplicate fact+category pairs
        # landed in the DB at 50 NPCs/tick with the old 100-entry window).
        self._recent_facts: deque = deque()
        self._recent_set: set = set()
        self._min_recent = 100
        self._max_recent_cap = 20000  # hard ceiling so memory can't grow unbounded
        self._max_recent = self._min_recent  # current adaptive window size

        # Rolling estimate of facts/tick, used to size the dedup window so it
        # always covers at least ~3 ticks of throughput.
        self._tick_volume_window: deque = deque(maxlen=20)

        # Self-baselining anomaly watch: tracks the DUPLICATE-REJECTION RATE
        # per tick (not raw count) using an online running mean/variance
        # (Welford's algorithm, so no need to keep raw history). A rate that
        # sits within its own recent normal range is left alone; a rate that
        # jumps several standard deviations past that baseline gets logged
        # to self.anomalies without needing anyone to run a stress test and
        # read rejection_reasons by hand to notice. This is what actually
        # distinguishes "steady background collisions from limited fact
        # entropy" (expected, harmless) from "something upstream just started
        # producing near-identical facts" (worth looking at) automatically.
        self._dup_rate_n = 0
        self._dup_rate_mean = 0.0
        self._dup_rate_m2 = 0.0  # sum of squared deviations, for variance
        self._dup_this_tick = 0
        self._published_this_tick = 0
        self.anomalies: deque = deque(maxlen=50)  # bounded self-diagnostic log
        self._anomaly_z_threshold = 3.0  # ~99.7th percentile under normality
        self._anomaly_min_samples = 30  # don't judge a baseline that's barely formed

        self._facts_per_tick = 0
        self._max_per_tick = 100
        self._current_tick = -1
        self.published_count = 0
        self.rejected_count = 0
        # Breakdown by gate, so a rejection spike is diagnosable instead of
        # just being one opaque counter.
        self.rejection_reasons: Counter = Counter()

    def connect(self) -> bool:
        """Connect to the undisclosed proprietary model database."""
        try:
            if os.path.exists(self.db_path):
                self.conn = sqlite3.connect(self.db_path)
                self.conn.row_factory = sqlite3.Row
                self.connected = True
                return True
        except Exception:
            pass
        return False

    def _reject(self, reason: str) -> bool:
        self.rejected_count += 1
        self.rejection_reasons[reason] += 1
        if reason == "duplicate":
            self._dup_this_tick += 1
        return False

    def _check_duplicate_rate_anomaly(self, tick: int, dup_count: int, published_count: int):
        """
        Update the running baseline for duplicate-rejection rate and flag it
        as an anomaly if this tick's rate is a genuine outlier against its
        own recent history, rather than against a fixed hand-picked number.
        """
        total = dup_count + published_count
        if total == 0:
            return
        rate = dup_count / total

        # Welford's online update for running mean/variance of the rate.
        self._dup_rate_n += 1
        delta = rate - self._dup_rate_mean
        self._dup_rate_mean += delta / self._dup_rate_n
        delta2 = rate - self._dup_rate_mean
        self._dup_rate_m2 += delta * delta2

        if self._dup_rate_n < self._anomaly_min_samples:
            return  # baseline still forming, nothing to compare against yet

        variance = self._dup_rate_m2 / (self._dup_rate_n - 1)
        std = math.sqrt(variance) if variance > 0 else 0.0
        if std == 0:
            return  # perfectly flat history so far; no meaningful z-score yet

        z = (rate - self._dup_rate_mean) / std
        if z > self._anomaly_z_threshold:
            self.anomalies.append({
                "tick": tick,
                "duplicate_rate": round(rate, 4),
                "baseline_mean": round(self._dup_rate_mean, 4),
                "baseline_std": round(std, 4),
                "z_score": round(z, 2),
            })

    def _resize_dedup_window(self):
        """Grow/shrink the dedup window based on recent per-tick volume."""
        if not self._tick_volume_window:
            return
        avg_per_tick = sum(self._tick_volume_window) / len(self._tick_volume_window)
        # Cover ~3 ticks of throughput, never below the floor, never above the cap.
        target = int(avg_per_tick * 3)
        self._max_recent = max(self._min_recent, min(self._max_recent_cap, target))
        while len(self._recent_facts) > self._max_recent:
            old = self._recent_facts.popleft()
            self._recent_set.discard(old)

    def publish(self, fact: NCCFact) -> bool:
        """
        Publish a fact to the undisclosed proprietary model's NCC.
        Returns True if published, False if rejected by safety gates.
        """
        # Gate 1: Rate limiting
        if fact.tick == self._current_tick:
            if self._facts_per_tick >= self._max_per_tick:
                return self._reject("rate_limit")
        else:
            # New tick: check this tick's duplicate rate against baseline,
            # record volume for window sizing, then reset per-tick counters.
            if self._current_tick >= 0:
                self._check_duplicate_rate_anomaly(
                    self._current_tick, self._dup_this_tick, self._facts_per_tick
                )
                self._tick_volume_window.append(self._facts_per_tick)
                self._resize_dedup_window()
            self._current_tick = fact.tick
            self._facts_per_tick = 0
            self._dup_this_tick = 0

        # Gate 2: Confidence threshold
        if fact.confidence < 0.5:
            return self._reject("low_confidence")

        # Gate 3: Deduplication (O(1) set lookup, adaptive window)
        key = (fact.fact, fact.category)
        if key in self._recent_set:
            return self._reject("duplicate")

        # Gate 4: Fact length (truncate but don't reject)
        if len(fact.fact) > 500:
            fact.fact = fact.fact[:497] + "..."

        # Write to the undisclosed proprietary model memories table
        if not self.conn:
            return self._reject("no_connection")

        try:
            self.conn.execute(
                "INSERT INTO memories (fact, category, confidence, source, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (fact.fact, fact.category, fact.confidence, fact.source, time.time()),
            )
            self.conn.commit()

            # Track for dedup
            self._recent_facts.append(key)
            self._recent_set.add(key)
            if len(self._recent_facts) > self._max_recent:
                old = self._recent_facts.popleft()
                self._recent_set.discard(old)

            self._facts_per_tick += 1
            self.published_count += 1
            return True

        except sqlite3.IntegrityError:
            # Duplicate (UNIQUE constraint)
            return self._reject("db_integrity")
        except Exception:
            return self._reject("db_error")

    def publish_batch(self, facts: list[NCCFact]) -> int:
        """Publish multiple facts. Returns count of successful publishes."""
        return sum(1 for f in facts if self.publish(f))

    def get_stats(self) -> dict:
        return {
            "published": self.published_count,
            "rejected": self.rejected_count,
            "rejection_reasons": dict(self.rejection_reasons),
            "connected": self.connected,
            "recent_facts_tracked": len(self._recent_facts),
            "dedup_window_size": self._max_recent,
            "duplicate_rate_baseline": round(self._dup_rate_mean, 4),
            "anomalies_detected": len(self.anomalies),
            "recent_anomalies": list(self.anomalies)[-5:],
        }

    def close(self):
        if self.conn:
            self.conn.close()
            self.conn = None


# ──────────────────────────────────────────────────────────────
# FILE-SINK PUBLISHER (zero-DB hot-path jsonl)
# ──────────────────────────────────────────────────────────────

class FileSinkPublisher:
    """DB-free fact sink — appends json lines to a local file."""

    def __init__(self, path: str = ""):
        import os
        if not path:
            d = os.path.expanduser("~/.manta")
            os.makedirs(d, exist_ok=True)
            path = os.path.join(d, "hot_facts.jsonl")
        self.path = path
        self.published_count = 0
        self._fd = None

    def _ensure_fd(self):
        if self._fd is None:
            self._fd = open(self.path, "a")

    def publish(self, fact: "NCCFact") -> bool:
        self._ensure_fd()
        self._fd.write(json.dumps({
            "t": fact.tick,
            "f": fact.fact,
            "c": fact.category,
            "cf": fact.confidence,
            "s": fact.source,
            "n": fact.npc_id or "",
        }) + "\n")
        self._fd.flush()
        self.published_count += 1
        return True

    def publish_batch(self, facts: list["NCCFact"]) -> int:
        return sum(1 for f in facts if self.publish(f))

    @property
    def connected(self):
        return self._fd is not None

    def close(self):
        if self._fd:
            self._fd.close()
            self._fd = None


# ──────────────────────────────────────────────────────────────
# COGNITIVE WORLD INJECTOR (the undisclosed proprietary model → Manta)
# ──────────────────────────────────────────────────────────────

@dataclass
class WorldModification:
    """A modification to apply to the Manta world."""
    type: str  # "spawn_entity", "change_lighting", "spawn_item", "change_mood", "trigger_event"
    params: dict = field(default_factory=dict)
    reason: str = ""  # Why this modification was made (the undisclosed proprietary model reasoning)
    cognitive_state: dict = field(default_factory=dict)  # the undisclosed proprietary model state that triggered this


@dataclass
class ModelCognitiveState:
    """Simplified snapshot of the undisclosed proprietary model's cognitive state."""
    mood: float = 0.5  # -1.0 to 1.0
    stress: float = 0.0  # 0.0 to 1.0
    curiosity: float = 0.5  # 0.0 to 1.0
    social_engagement: float = 0.5  # 0.0 to 1.0
    moral_alignment: float = 0.5  # 0.0 to 1.0
    ncc_activation: dict = field(default_factory=dict)  # category → count
    recent_insights: list[str] = field(default_factory=list)


class CognitiveWorldInjector:
    """
    Translates the undisclosed proprietary model cognitive state into Manta world modifications.

    Rules:
    - Mood → ambient world effects (color tint, particle density)
    - Curiosity → spawns exploration incentives (memory crystals, clues)
    - Social engagement → spawns social scenarios (NPC encounters)
    - Stress → environmental tension (darkness, obstacles)
    - Moral alignment → world alignment (helpful vs challenging items)
    """

    def __init__(self, rng_seed: int = 42, max_world_entities: int = 2000):
        self.rng = random.Random(rng_seed)
        self.modifications_applied = 0
        self._last_mood = 0.5
        self._last_stress = 0.0
        self.max_world_entities = max_world_entities

    def generate_modifications(self, cognitive: ModelCognitiveState,
                               world_state: dict) -> list[WorldModification]:
        """
        Generate world modifications based on the undisclosed proprietary model's cognitive state.
        """
        mods = []

        # Mood → ambient effects
        mood_delta = cognitive.mood - self._last_mood
        if abs(mood_delta) > 0.1:
            mods.append(WorldModification(
                type="change_mood",
                params={"mood": cognitive.mood, "delta": mood_delta},
                reason=f"the undisclosed proprietary model mood shifted: {self._last_mood:.2f} → {cognitive.mood:.2f}",
                cognitive_state={"mood": cognitive.mood},
            ))
            self._last_mood = cognitive.mood

        # Curiosity → spawn exploration items
        if cognitive.curiosity > 0.7:
            mods.append(WorldModification(
                type="spawn_entity",
                params={
                    "entity_type": "memory_crystal",
                    "x": self.rng.uniform(0.1, 0.9),
                    "y": self.rng.uniform(0.1, 0.9),
                    "value": round(cognitive.curiosity * 10),  # Higher curiosity = more valuable
                },
                reason=f"the undisclosed proprietary model curiosity high ({cognitive.curiosity:.2f}) — spawning exploration incentive",
                cognitive_state={"curiosity": cognitive.curiosity},
            ))

        # Stress → environmental tension
        stress_delta = cognitive.stress - self._last_stress
        if stress_delta > 0.15:
            mods.append(WorldModification(
                type="spawn_entity",
                params={
                    "entity_type": "obstacle",
                    "x": self.rng.uniform(0.2, 0.8),
                    "y": self.rng.uniform(0.2, 0.8),
                },
                reason=f"the undisclosed proprietary model stress increased ({stress_delta:+.2f}) — adding environmental challenge",
                cognitive_state={"stress": cognitive.stress},
            ))
            self._last_stress = cognitive.stress
        elif stress_delta < -0.15:
            # Stress decreased → calm the environment
            mods.append(WorldModification(
                type="change_lighting",
                params={"warmth": 0.7, "brightness": 0.8},
                reason=f"the undisclosed proprietary model stress decreased ({stress_delta:+.2f}) — calming environment",
                cognitive_state={"stress": cognitive.stress},
            ))
            self._last_stress = cognitive.stress

        # Social engagement → spawn encounters
        if cognitive.social_engagement > 0.7:
            mods.append(WorldModification(
                type="spawn_entity",
                params={
                    "entity_type": "social_encounter",
                    "x": self.rng.uniform(0.1, 0.9),
                    "y": self.rng.uniform(0.1, 0.9),
                    "npc_archetype": self.rng.choice(["mentor", "rival", "ally", "stranger"]),
                },
                reason=f"the undisclosed proprietary model social engagement high ({cognitive.social_engagement:.2f})",
                cognitive_state={"social_engagement": cognitive.social_engagement},
            ))

        # Moral alignment → world items
        if cognitive.moral_alignment > 0.7:
            mods.append(WorldModification(
                type="spawn_entity",
                params={
                    "entity_type": "helpful_item",
                    "x": self.rng.uniform(0.1, 0.9),
                    "y": self.rng.uniform(0.1, 0.9),
                    "effect": "healing",
                },
                reason=f"the undisclosed proprietary model moral alignment high ({cognitive.moral_alignment:.2f}) — spawning healing items",
                cognitive_state={"moral_alignment": cognitive.moral_alignment},
            ))
        elif cognitive.moral_alignment < 0.3:
            mods.append(WorldModification(
                type="spawn_entity",
                params={
                    "entity_type": "challenging_item",
                    "x": self.rng.uniform(0.1, 0.9),
                    "y": self.rng.uniform(0.1, 0.9),
                    "effect": "test",
                },
                reason=f"the undisclosed proprietary model moral alignment low ({cognitive.moral_alignment:.2f}) — spawning challenges",
                cognitive_state={"moral_alignment": cognitive.moral_alignment},
            ))

        # NCC activation spikes → insight manifestations
        for category, count in cognitive.ncc_activation.items():
            if count > 5:  # High activation in a category
                mods.append(WorldModification(
                    type="trigger_event",
                    params={
                        "event_type": "insight_manifestation",
                        "category": category,
                        "intensity": min(1.0, count / 20.0),
                    },
                    reason=f"NCC {category} activation spike ({count} hits)",
                    cognitive_state={"ncc_activation": {category: count}},
                ))

        return mods

    def apply(self, world: World, modifications: list[WorldModification]) -> list[Entity]:
        """Apply modifications to the Manta world. Returns spawned entities."""
        spawned = []
        for mod in modifications:
            entities = self._apply_modification(world, mod)
            spawned.extend(entities)
            self.modifications_applied += 1
        return spawned

    def _apply_modification(self, world: World, mod: WorldModification) -> list[Entity]:
        """Apply a single world modification."""
        spawned = []

        if mod.type == "spawn_entity":
            # Check entity cap before spawning
            if len(world.entities) >= self.max_world_entities:
                return []  # World full, skip spawn
            entity = self._spawn_entity(world, mod)
            if entity:
                spawned.append(entity)

        elif mod.type == "change_lighting":
            # Use world's dict for dynamic attributes (World uses __slots__)
            if not hasattr(world, "_manta_meta"):
                world._manta_meta = {}
            world._manta_meta["lighting_override"] = mod.params

        elif mod.type == "change_mood":
            if not hasattr(world, "_manta_meta"):
                world._manta_meta = {}
            world._manta_meta["mood_override"] = mod.params.get("mood", 0.5)

        elif mod.type == "trigger_event":
            if not hasattr(world, "_manta_meta"):
                world._manta_meta = {}
            if "_pending_events" not in world._manta_meta:
                world._manta_meta["_pending_events"] = []
            world._manta_meta["_pending_events"].append(mod.params)

        return spawned

    def _spawn_entity(self, world: World, mod: WorldModification) -> Optional[Entity]:
        """Spawn a new entity based on modification params."""
        entity_type = mod.params.get("entity_type", "unknown")
        x = mod.params.get("x", 0.5)
        y = mod.params.get("y", 0.5)

        entity = world.create_entity()
        entity.add(Transform(x=x, y=y))
        entity.add(Velocity(vx=0.0, vy=0.0))
        entity.add(Collider(shape="circle", radius=0.02))

        if entity_type == "memory_crystal":
            entity.add(Tag(name="memory_crystal"))
            entity.add(Sprite(char="D", color="cyan"))
        elif entity_type == "obstacle":
            entity.add(Tag(name="obstacle"))
            entity.add(Sprite(char="X", color="red"))
        elif entity_type == "social_encounter":
            archetype = mod.params.get("npc_archetype", "stranger")
            entity.add(Tag(name=f"encounter_{archetype}"))
            entity.add(Agent(identity=archetype, intelligence=0.5))
            entity.add(Sprite(char="?", color="yellow"))
        elif entity_type == "helpful_item":
            entity.add(Tag(name="healing_item"))
            entity.add(Sprite(char="+", color="green"))
        elif entity_type == "challenging_item":
            entity.add(Tag(name="challenge_item"))
            entity.add(Sprite(char="!", color="orange"))
        else:
            entity.add(Tag(name=entity_type))
            entity.add(Sprite(char=".", color="gray"))

        return entity


# ──────────────────────────────────────────────────────────────
# COGNITIVE FEEDBACK BRIDGE (Unifies bidirectional flow)
# ──────────────────────────────────────────────────────────────

class CognitiveFeedbackBridge:
    """
    Bidirectional bridge between Manta and the undisclosed proprietary model.

    Flow per tick:
    1. Manta perception → NCC facts → the undisclosed proprietary model memory
    2. the undisclosed proprietary model cognitive state → world modifications → Manta
    3. World changes → new perceptions → loop continues

    This creates a genuinely coupled system where the undisclosed proprietary model's cognition
    directly influences the Manta world, and Manta's events shape
    the undisclosed proprietary model's memories and reasoning.
    """

    def __init__(self, model_db: str = "", npc_scoring=None,
                 max_world_entities: int = 2000, dual_path: bool = True):
        self.publisher = NCCFactPublisher(model_db)
        self.injector = CognitiveWorldInjector(max_world_entities=max_world_entities)
        self.npc_scoring = npc_scoring
        self.router = DualPathRouter() if dual_path and manta_bridge_loaded() else None
        self.connected = False
        self.cycle_count = 0
        self.last_model_state = ModelCognitiveState()
        self.max_world_entities = max_world_entities
        self._total_spawned = 0
        self._hot_sent: int = 0
        self.file_sink = FileSinkPublisher()  # DB-free fallback sink

    def _dual_publish_batch(self, facts: list["NCCFact"]) -> int:
        """Route facts through DualPathRouter (hot + cognitive)."""
        if self.router is None:
            return self.publisher.publish_batch(facts)
        published = 0
        for fact in facts:
            walk = self._npc_attention_walk(fact.npc_id)
            routed = self.router.route(fact, walk=walk)
            if routed.cognitive_weight > 0.01:
                if self.publisher.publish(fact):
                    published += 1
            if routed.hot_weight > 0.01:
                ok = hot_ingest(routed.confidence, routed.tick,
                                 routed.category, routed.fact)
                if ok:
                    self._hot_sent += 1
        return published

    def _npc_attention_walk(self, npc_id: str) -> float:
        if not self.npc_scoring or not npc_id:
            return 0.0
        inst = self.npc_scoring.instances.get(npc_id)
        if inst is None:
            return 0.0
        return getattr(inst, 'get_attention_walk', lambda: 0.0)()

    def hot_flush(self) -> list[dict]:
        """Drain the hot inbox (call e.g. every 10 ticks)."""
        return hot_drain()

    def flush_hot_to_model(self) -> int:
        """Drain hot inbox, publish to DB or file sink."""
        facts = hot_drain()
        sink = self.publisher if self.connected else self.file_sink
        published = 0
        for fdata in facts:
            nfact = NCCFact(
                fact=fdata.get("payload", ""),
                category=fdata.get("category", "perception"),
                confidence=fdata.get("confidence", 0.5),
                source="manta_hot_path",
                tick=fdata.get("tick", 0),
                npc_id="",
            )
            if sink.publish(nfact):
                published += 1
        return published

    def dual_path_stats(self) -> dict:
        return {
            "hot_sent": self._hot_sent,
            "hot_queue": hot_count(),
            "inbox_ready": manta_bridge_loaded(),
            "router_active": self.router is not None,
        }

    def connect(self) -> bool:
        """Connect to the undisclosed proprietary model database."""
        result = self.publisher.connect()
        self.connected = result
        return result

    def manta_to_model(self, tick: int, npc_actions: list[dict],
                           world_events: list[dict]) -> int:
        """
        Send Manta data to the undisclosed proprietary model.
        Returns number of facts published.
        """
        facts = []

        # NPC action outcomes as facts
        for npc in npc_actions:
            npc_id = npc.get("npc_id", "")
            action = npc.get("action", "")
            success = npc.get("success", False)
            reward = npc.get("reward", 0.0)

            if success:
                facts.append(NCCFact(
                    # 3-decimal reward precision (not 2): at high NPC counts,
                    # 2 decimals collapses a continuous reward into ~130
                    # buckets, which manufactures false-looking duplicate
                    # fact text for what are actually distinct events.
                    fact=f"Manta NPC {npc_id} successfully {action} (reward={reward:.3f})",
                    category="learning",
                    confidence=min(1.0, 0.5 + abs(reward) * 0.5),
                    source="manta_perception",
                    tick=tick,
                    npc_id=npc_id,
                ))

        # World events as facts
        for event in world_events:
            event_type = event.get("type", "unknown")
            facts.append(NCCFact(
                fact=f"Manta world event: {event_type}",
                category="world_event",
                confidence=0.8,
                source="manta_perception",
                tick=tick,
            ))

        # Scoring metrics as facts (if available)
        if self.npc_scoring and hasattr(self.npc_scoring, "instances"):
            for npc_id, instance in self.npc_scoring.instances.items():
                try:
                    stage = getattr(instance, "stage", None)
                    stage_name = stage.name if stage else "unknown"
                    stats = instance.get_stats()
                    xp = stats.get("experience_points", 0)
                    mem_total = stats.get("memory", {}).get("total", 0)
                    social_known = stats.get("social", {}).get("known_npcs", 0)
                    facts.append(NCCFact(
                        fact=f"Manta NPC {npc_id} ({stage_name}): "
                             f"XP={xp}, "
                             f"memory={mem_total}, "
                             f"social={social_known} known",
                        category="perception",
                        confidence=0.9,
                        source="manta_perception",
                        tick=tick,
                        npc_id=npc_id,
                    ))
                except Exception:
                    pass  # NPC instance may have changed structure

        return self._dual_publish_batch(facts)

    def model_to_manta(self, world: World,
                           cognitive: Optional[ModelCognitiveState] = None) -> list[Entity]:
        """
        Apply the undisclosed proprietary model cognitive state to Manta world.
        Returns list of spawned entities.
        """
        if cognitive is None:
            # Derive cognitive state from the undisclosed proprietary model DB if connected
            cognitive = self._read_model_state()

        self.last_model_state = cognitive
        modifications = self.injector.generate_modifications(
            cognitive, self._get_world_state(world)
        )
        return self.injector.apply(world, modifications)

    def full_cycle(self, world: World, tick: int,
                   npc_actions: list[dict],
                   world_events: list[dict],
                   cognitive: Optional[ModelCognitiveState] = None) -> dict:
        """
        Run a complete Manta↔the undisclosed proprietary model feedback cycle.
        1. Manta → the undisclosed proprietary model (publish facts)
        2. the undisclosed proprietary model → Manta (modify world)
        """
        self.cycle_count += 1

        # Step 1: Send Manta data to the undisclosed proprietary model
        facts_published = self.manta_to_model(tick, npc_actions, world_events)

        # Step 2: Apply the undisclosed proprietary model cognition to world
        spawned = self.model_to_manta(world, cognitive)

        return {
            "tick": tick,
            "cycle": self.cycle_count,
            "facts_published": facts_published,
            "entities_spawned": len(spawned),
            "model_state": self.last_model_state.__dict__,
        }

    def _read_model_state(self) -> ModelCognitiveState:
        """
        Read the undisclosed proprietary model cognitive state from database.

        Uses percentile-based scaling so thresholds adapt as the undisclosed proprietary model grows.
        As the undisclosed proprietary model accumulates more memories and connections, the
        sensitivity scales proportionally rather than using fixed thresholds.
        """
        state = ModelCognitiveState()

        if not self.connected or not self.publisher.conn:
            return state

        try:
            # Get total memory count for percentile scaling
            cursor = self.publisher.conn.execute("SELECT COUNT(*) as cnt FROM memories")
            row = cursor.fetchone()
            total_memories = row["cnt"] if row else 0

            # Recent memory activity (last 60 seconds)
            cursor = self.publisher.conn.execute(
                "SELECT COUNT(*) as cnt FROM memories WHERE created_at > ?",
                (time.time() - 60,),
            )
            row = cursor.fetchone()
            if row:
                recent = row["cnt"]
                # Scale: curiosity based on % of total that was recent
                # 10% of total memories in last minute = high curiosity
                if total_memories > 0:
                    state.curiosity = min(1.0, (recent / max(1, total_memories)) * 10.0)
                else:
                    state.curiosity = min(1.0, recent / 10.0)

            # Get connection count for social engagement
            cursor = self.publisher.conn.execute("SELECT COUNT(*) as cnt FROM connections")
            row = cursor.fetchone()
            if row:
                connections = row["cnt"]
                # Scale: social engagement based on connection density
                # More connections = more cognitive integration = more social
                # Adaptive: uses log scale so it works from 100 to 100K connections
                import math
                state.social_engagement = min(1.0, math.log10(max(1, connections)) / 5.0)

            # Read recent memory categories for NCC activation
            cursor = self.publisher.conn.execute(
                "SELECT category, COUNT(*) as cnt FROM memories "
                "WHERE created_at > ? GROUP BY category",
                (time.time() - 60,),
            )
            for row in cursor.fetchall():
                state.ncc_activation[row["category"]] = row["cnt"]

        except Exception:
            pass

        return state

    @staticmethod
    def _get_world_state(world: World) -> dict:
        """Get simplified world state for modification decisions."""
        entity_count = len(world.entities)
        agent_count = sum(1 for e in world.entities.values() if e.has("agent"))
        meta = getattr(world, "_manta_meta", {})
        return {
            "entity_count": entity_count,
            "agent_count": agent_count,
            "has_mood": "mood_override" in meta,
            "has_lighting": "lighting_override" in meta,
        }

    def get_stats(self) -> dict:
        return {
            "cycles": self.cycle_count,
            "publisher": self.publisher.get_stats(),
            "injector": {
                "modifications_applied": self.injector.modifications_applied,
            },
        }

    def close(self):
        self.publisher.close()
        self.file_sink.close()
