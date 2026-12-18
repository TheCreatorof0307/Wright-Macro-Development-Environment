"""
MANTA Phase 6.7 — MCP-Backed Cognitive Feedback Loop.

Wraps the Phase 6 feedback loop with live MCP communication.
Instead of direct SQLite writes, facts are published via the undisclosed proprietary model's
MCP tools: ncc_ingest and save_memory.

Acceptance criteria (8):
  AC1: MCPFactPublisher.publish → calls ncc_ingest via MCP subprocess
  AC2: MCPFactPublisher.publish → rejects low-confidence facts (< 0.5)
  AC3: MCPFactPublisher.publish → deduplicates within 100-fact window
  AC4: MCPFactPublisher → rate limits to 100 facts/tick
  AC5: MCP integration falls back gracefully if MCP server is down
  AC6: MCPCognitiveBridge.full_cycle → publishes + spawns entities
  AC7: 20-tick closed loop → facts published + mood improves
  AC8: Bridge stats track MCP connection status
"""

import os
import sys
import time
from dataclasses import dataclass, field
from typing import Optional

from .feedback_loop import (
    NCCFact,
    NCCFactPublisher,
    CognitiveWorldInjector,
    CognitiveFeedbackBridge,
    ModelCognitiveState,
    WorldModification,
)
from .mcp_client import MCPClient


@dataclass
class MCPFactPublisher:
    """
    Publishes Manta facts to the undisclosed proprietary model via live MCP subprocess.

    Replaces NCCFactPublisher's direct SQLite writes with MCP tool calls.
    Same safety gates (confidence, dedup, rate limit, length) but
    publishes through ncc_ingest instead of INSERT INTO memories.
    """

    mcp: Optional[MCPClient] = None
    _fallback_publisher: Optional[NCCFactPublisher] = None
    _recent_facts: list[tuple[str, str]] = field(default_factory=list)
    _max_recent: int = 100
    _facts_per_tick: int = 0
    _max_per_tick: int = 100
    _current_tick: int = -1
    published_count: int = 0
    rejected_count: int = 0
    mcp_published: int = 0
    fallback_published: int = 0

    def __post_init__(self):
        if self._fallback_publisher is None:
            self._fallback_publisher = NCCFactPublisher()

    def connect(self) -> bool:
        """Connect to MCP server, with fallback to SQLite."""
        if self.mcp is not None:
            return True

        try:
            self.mcp = MCPClient()
            if self.mcp.connect(timeout=10.0):
                return True
        except Exception:
            pass

        if self._fallback_publisher:
            return self._fallback_publisher.connect()
        return False

    @property
    def connected(self) -> bool:
        if self.mcp and self.mcp.connected:
            return True
        if self._fallback_publisher:
            return self._fallback_publisher.connected
        return False

    def publish(self, fact: NCCFact) -> bool:
        """AC1-AC4: Publish via MCP with all safety gates."""
        if fact.tick == self._current_tick:
            if self._facts_per_tick >= self._max_per_tick:
                self.rejected_count += 1
                return False
        else:
            self._current_tick = fact.tick
            self._facts_per_tick = 0

        if fact.confidence < 0.5:
            self.rejected_count += 1
            return False

        key = (fact.fact, fact.category)
        if key in self._recent_facts:
            self.rejected_count += 1
            return False

        if len(fact.fact) > 500:
            fact.fact = fact.fact[:497] + "..."

        self._facts_per_tick += 1

        success = False
        if self.mcp and self.mcp.connected:
            try:
                result = self.mcp.ncc_ingest(
                    fact.fact, fact.category, fact.confidence, timeout=3.0
                )
                if "error" not in result:
                    success = True
                    self.mcp_published += 1
            except Exception:
                pass

        if not success and self._fallback_publisher:
            try:
                success = self._fallback_publisher.publish(fact)
                if success:
                    self.fallback_published += 1
            except Exception:
                pass

        if success:
            self.published_count += 1
            self._recent_facts.append(key)
            if len(self._recent_facts) > self._max_recent:
                self._recent_facts.pop(0)
        else:
            self.rejected_count += 1

        return success

    def publish_batch(self, facts: list[NCCFact]) -> int:
        """Publish multiple facts. Returns count of successful publishes."""
        return sum(1 for f in facts if self.publish(f))

    def get_stats(self) -> dict:
        stats = {
            "published": self.published_count,
            "rejected": self.rejected_count,
            "mcp_published": self.mcp_published,
            "fallback_published": self.fallback_published,
            "mcp_connected": self.mcp.connected if self.mcp else False,
            "recent_tracked": len(self._recent_facts),
        }
        if self._fallback_publisher:
            stats["fallback_stats"] = self._fallback_publisher.get_stats()
        return stats

    def close(self):
        if self.mcp:
            self.mcp.close()
            self.mcp = None
        if self._fallback_publisher:
            self._fallback_publisher.close()


class MCPCognitiveBridge:
    """
    Phase 6.7 Cognitive Feedback Bridge with live MCP integration.

    Wraps the Phase 6 CognitiveFeedbackBridge, replacing the
    NCCFactPublisher with an MCP-backed publisher. The world
    injection path is unchanged (no MCP needed for that direction).
    """

    def __init__(self, max_world_entities: int = 2000):
        self.mcp_publisher = MCPFactPublisher()
        self.injector = CognitiveWorldInjector(max_world_entities=max_world_entities)
        self.npc_scoring = None
        self.cycle_count = 0
        self.last_model_state = ModelCognitiveState()
        self.max_world_entities = max_world_entities

    def connect(self) -> bool:
        return self.mcp_publisher.connect()

    @property
    def connected(self) -> bool:
        return self.mcp_publisher.connected

    def manta_to_model(self, tick: int, npc_actions: list[dict],
                           world_events: list[dict]) -> int:
        """AC5: Send Manta data to the undisclosed proprietary model via MCP (with fallback)."""
        facts = []

        for npc in npc_actions:
            npc_id = npc.get("npc_id", "")
            action = npc.get("action", "")
            success = npc.get("success", False)
            reward = npc.get("reward", 0.0)

            if success:
                facts.append(NCCFact(
                    fact=f"Manta NPC {npc_id} successfully {action} (reward={reward:.2f})",
                    category="learning",
                    confidence=min(1.0, 0.5 + abs(reward) * 0.5),
                    source="manta_perception",
                    tick=tick,
                    npc_id=npc_id,
                ))

        for event in world_events:
            event_type = event.get("type", "unknown")
            facts.append(NCCFact(
                fact=f"Manta world event: {event_type}",
                category="world_event",
                confidence=0.8,
                source="manta_perception",
                tick=tick,
            ))

        return self.mcp_publisher.publish_batch(facts)

    def model_to_manta(self, world, cognitive: Optional[ModelCognitiveState] = None) -> list:
        """Apply the undisclosed proprietary model cognitive state to Manta world."""
        if cognitive is None:
            cognitive = self._read_model_state()

        self.last_model_state = cognitive
        modifications = self.injector.generate_modifications(
            cognitive, self._get_world_state(world)
        )
        return self.injector.apply(world, modifications)

    def full_cycle(self, world, tick: int, npc_actions: list[dict],
                   world_events: list[dict],
                   cognitive: Optional[ModelCognitiveState] = None) -> dict:
        """AC6: Run complete Manta-the undisclosed proprietary model feedback cycle via MCP."""
        self.cycle_count += 1

        facts_published = self.manta_to_model(tick, npc_actions, world_events)
        spawned = self.model_to_manta(world, cognitive)

        return {
            "tick": tick,
            "cycle": self.cycle_count,
            "facts_published": facts_published,
            "entities_spawned": len(spawned),
            "model_state": self.last_model_state.__dict__,
            "mcp_connected": self.mcp_publisher.mcp.connected if self.mcp_publisher.mcp else False,
        }

    def _read_model_state(self) -> ModelCognitiveState:
        """Read cognitive state via MCP if connected, else use defaults."""
        state = ModelCognitiveState()

        if self.mcp_publisher.mcp and self.mcp_publisher.mcp.connected:
            try:
                result = self.mcp_publisher.mcp.get_stats(timeout=3.0)
                if result and "error" not in result:
                    memories = result.get("memories", 0)
                    connections = result.get("connections", 0)
                    if memories > 0:
                        import math
                        state.curiosity = min(1.0, math.log10(max(1, memories)) / 5.0)
                    if connections > 0:
                        import math
                        state.social_engagement = min(1.0, math.log10(max(1, connections)) / 5.0)
            except Exception:
                pass
        elif self.mcp_publisher._fallback_publisher:
            from .feedback_loop import CognitiveFeedbackBridge
            bridge = CognitiveFeedbackBridge.__new__(CognitiveFeedbackBridge)
            bridge.publisher = self.mcp_publisher._fallback_publisher
            bridge.connected = self.mcp_publisher._fallback_publisher.connected
            if hasattr(bridge, '_read_model_state'):
                state = bridge._read_model_state()

        return state

    @staticmethod
    def _get_world_state(world) -> dict:
        entity_count = len(world.entities)
        agent_count = sum(1 for e in world.entities.values() if e.has("agent"))
        return {
            "entity_count": entity_count,
            "agent_count": agent_count,
        }

    def get_stats(self) -> dict:
        return {
            "cycles": self.cycle_count,
            "publisher": self.mcp_publisher.get_stats(),
            "mcp_connected": self.mcp_publisher.mcp.connected if self.mcp_publisher.mcp else False,
        }

    def close(self):
        self.mcp_publisher.close()