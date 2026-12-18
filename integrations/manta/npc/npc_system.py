"""
MANTA NPC System v2 — Cognitive-driven NPC behavior.

Replaces behavior.py. NPCs are driven by NPCCognitiveInstance
(perception → memory → reasoning → action) rather than hardcoded FSMs.

Integration: Game calls npc_system.update(world, delta, tick).
Each agent gets perceptions, cognitive processing, and action execution.
"""

import math
import os
from typing import Optional

from ..ecs.entity import World, Entity, Transform, Velocity, Agent, Perception, BehaviorState
from .cognitive_instance import (
    NPCCognitiveInstance, DevelopmentalStage, INFANT, CHILD, ADOLESCENT, ADULT,
    SocialDynamics, NPCAction,
)
from ..scoring.engine import ScoringEngine, OutcomeContext


class _PathfinderStub:
    """Compatibility stub — set_from_world is a no-op for cognitive NPCs."""
    def set_from_world(self, world):
        pass  # Cognitive NPCs don't use tile-based pathfinding yet


class NPCSystem:
    """
    Manages all NPC cognitive instances in the world.
    Called each frame from the game loop.

    Backward compatibility: provides .pathfinder for legacy code.
    """

    def __init__(self, db_dir: str = "/tmp/manta-npc-db",
                 default_stage: DevelopmentalStage = None,
                 learning_rate: float = 0.1):
        self.db_dir = db_dir
        self.default_stage = default_stage or INFANT
        self.pathfinder = _PathfinderStub()
        self.scoring = ScoringEngine(learning_rate=learning_rate)
        self.instances: dict[str, NPCCognitiveInstance] = {}  # npc_id → instance
        self._world_map: dict[str, str] = {}  # room_bounds cache

    def _get_or_create(self, entity: Entity) -> NPCCognitiveInstance:
        """Get or create cognitive instance for an agent entity."""
        npc_id = str(entity.id)
        if npc_id not in self.instances:
            agent_comp = entity.get("agent")
            identity = agent_comp.identity if agent_comp else f"npc-{npc_id}"

            # Stage from agent intelligence (maps 0.0–1.0 to developmental stage)
            intelligence = agent_comp.intelligence if agent_comp else 0.5
            if intelligence >= 0.8:
                stage = ADULT
            elif intelligence >= 0.5:
                stage = ADOLESCENT
            elif intelligence >= 0.2:
                stage = CHILD
            else:
                stage = INFANT

            self.instances[npc_id] = NPCCognitiveInstance(
                npc_id=npc_id,
                identity=identity,
                db_dir=self.db_dir,
                stage=stage,
                seed=entity.id,
            )
        return self.instances[npc_id]

    def update(self, world: World, delta: float, tick: int):
        """
        Update all NPCs in the world.
        1. Gather perceptions for each agent
        2. Run cognitive processing
        3. Execute actions
        """
        agents = world.query("transform", "agent", "perception", "behavior_state")

        for agent in agents:
            self._update_agent(world, agent, delta, tick)

    def _update_agent(self, world: World, agent: Entity, delta: float, tick: int):
        """Process single NPC: perceive → reason → act → learn."""
        npc_id = str(agent.id)
        instance = self._get_or_create(agent)

        # Gather perceptions
        transform = agent.get("transform")
        perception = agent.get("perception")
        behavior = agent.get("behavior_state")

        nearby = []
        for eid, entity in world.entities.items():
            if entity.id == agent.id:
                continue
            if not entity.has("transform"):
                continue
            other_t = entity.get("transform")
            dx = other_t.x - transform.x
            dy = other_t.y - transform.y
            dist = math.sqrt(dx * dx + dy * dy)

            if dist < perception.range_vision:
                nearby.append({
                    "id": entity.id,
                    "x": other_t.x,
                    "y": other_t.y,
                    "type": self._entity_type(entity),
                    "distance": dist,
                })

        sounds = []
        for a in perception.auditory:
            sounds.append({
                "source_id": a.get("entity_id", ""),
                "loudness": a.get("loudness", 0),
                "direction": a.get("direction", 0),
            })

        location = ""
        if hasattr(world, "room_map") and npc_id in world.room_map:
            location = world.room_map[npc_id]

        # Build outcome context for this tick
        current_context = OutcomeContext(
            npc_position=(transform.x, transform.y),
            target_position=(0.0, 0.0),  # Updated after action
            nearby_agents=[str(e["id"]) for e in nearby if e["type"] == "agent"],
            nearby_walls=sum(1 for e in nearby if e["type"] == "wall"),
            tick=tick,
            location=location,
        )

        # Evaluate outcome of PREVIOUS action (if any)
        outcome = self.scoring.evaluate(npc_id, tick, current_context)
        if outcome:
            # Compute rewards
            stage_name = instance.stage.name
            rewards = self.scoring.compute_rewards(outcome, stage_name)

            # Learn from reward
            self.scoring.learn(npc_id, outcome.action_type, rewards["total"],
                               context_trigger=f"nearby={len(nearby)} location={location or 'unknown'}",
                               context_response=outcome.action_type)

            # Update NPC memory confidence from outcome
            if outcome.success:
                instance.experience_points += 1  # Bonus XP for success
            else:
                instance.experience_points += 0  # No bonus for failure (still gets 1 from _learn)

        # Feed perceptions to cognitive instance
        instance.perceive(tick, nearby, sounds, location)

        # Run cognitive cycle → get action
        action = instance.act()
        if not action:
            return

        # Register THIS action for future outcome evaluation
        target_pos = (action.target_x, action.target_y) if action.target_x else (0.0, 0.0)
        action_context = OutcomeContext(
            npc_position=(transform.x, transform.y),
            target_position=target_pos,
            nearby_agents=[str(e["id"]) for e in nearby if e["type"] == "agent"],
            nearby_walls=sum(1 for e in nearby if e["type"] == "wall"),
            tick=tick,
            location=location,
        )
        self.scoring.register_action(
            npc_id, tick, action.type, action.target_id, action_context
        )

        # Execute action → update behavior state
        self._execute_action(agent, action, behavior)

        # Update agent mood from social state
        if agent.has("agent"):
            agent_comp = agent.get("agent")
            trust_values = list(instance.social.trust_map.values())
            if trust_values:
                avg_trust = sum(trust_values) / len(trust_values)
                agent_comp.mood = avg_trust

    def _execute_action(self, agent: Entity, action: NPCAction, behavior: BehaviorState):
        """Translate cognitive action into behavior state and movement."""
        behavior.state = action.type
        behavior.state_timer = 2.0  # Hold state for 2 seconds

        if action.target_id:
            behavior.target_entity = action.target_id

        # Set movement target if applicable
        if action.type in ("approach", "investigate", "cooperate", "defect") and agent.has("velocity"):
            vel = agent.get("velocity")
            if action.target_x and action.target_y:
                # Simple approach: set velocity toward target
                dx = action.target_x - agent.get("transform").x
                dy = action.target_y - agent.get("transform").y
                dist = math.sqrt(dx * dx + dy * dy)
                if dist > 0.01:
                    speed = 0.5  # Movement speed
                    vel.vx = (dx / dist) * speed
                    vel.vy = (dy / dist) * speed
                else:
                    vel.vx = 0.0
                    vel.vy = 0.0

        elif action.type == "avoid" and agent.has("velocity"):
            vel = agent.get("velocity")
            # Move away from target
            if action.target_x and action.target_y:
                dx = agent.get("transform").x - action.target_x
                dy = agent.get("transform").y - action.target_y
                dist = math.sqrt(dx * dx + dy * dy)
                if dist > 0.01:
                    speed = 0.8  # Faster when fleeing
                    vel.vx = (dx / dist) * speed
                    vel.vy = (dy / dist) * speed

        elif action.type == "explore" and agent.has("velocity"):
            vel = agent.get("velocity")
            # Random walk
            import random
            vel.vx = (random.random() - 0.5) * 0.4
            vel.vy = (random.random() - 0.5) * 0.4

    @staticmethod
    def _entity_type(entity: Entity) -> str:
        """Determine entity type for perception."""
        if entity.has("agent"):
            return "agent"
        if entity.has("collider"):
            collider = entity.get("collider")
            if collider.shape == "rect":
                return "wall"
        if entity.has("tag"):
            return "object"
        return "unknown"

    def get_npc_stats(self) -> list[dict]:
        """Get stats for all NPC instances."""
        return [inst.get_stats() for inst in self.instances.values()]

    def get_relationships(self, npc_id: str) -> dict:
        """Get relationships for a specific NPC."""
        instance = self.instances.get(npc_id)
        if not instance:
            return {}
        return {
            "social": {
                "known_npcs": instance.social.known_npcs,
                "trust_map": instance.social.trust_map,
                "alliances": instance.social.alliance_with,
                "rivals": instance.social.rival_of,
            },
            "memory": instance.memory.get_stats(),
        }

    def get_npc_scoring(self, npc_id: str) -> dict:
        """Get scoring/learning metrics for a specific NPC."""
        return self.scoring.get_metrics(npc_id)

    def get_scoring_stats(self) -> dict:
        """Get overall scoring engine statistics."""
        return self.scoring.get_stats()

    def close(self):
        """Clean up all NPC instances."""
        for inst in self.instances.values():
            inst.close()
        self.instances.clear()
