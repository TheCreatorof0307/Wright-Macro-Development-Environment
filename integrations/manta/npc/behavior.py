"""
MANTA NPC System — NPC behavior execution.
Translates cognitive pipeline decisions into actual NPC movement and actions.
"""

import math
import random

from ..ecs.entity import World, Entity
from ..ai.engine import Pathfinder, StateMachine, State, SensorySystem
from ..cognitive.pipeline import CognitiveState


class NPCSystem:
    """
    Executes NPC behaviors based on cognitive pipeline decisions.
    Uses A* pathfinding and sensory systems.
    """

    def __init__(self, grid_size: int = 128):
        self.pathfinder = Pathfinder(grid_size, grid_size)
        self.sensory = SensorySystem()
        self._npc_sm: dict[int, StateMachine] = {}

    def update(self, world: World, delta: float, cognitive_state: CognitiveState):
        """Update all NPCs."""
        # Update pathfinder grid
        self.pathfinder.set_from_world(world, grid_size=self.pathfinder.width)

        # Update each NPC
        npcs = world.query("transform", "agent", "perception", "behavior_state")

        for npc in npcs:
            # Ensure FSM exists
            if npc.id not in self._npc_sm:
                self._create_fsm(npc)

            # Update sensory system
            self.sensory.update(world, npc, delta)

            # Update FSM
            context = {
                "entity": npc,
                "world": world,
                "cognitive_state": cognitive_state,
            }
            self._npc_sm[npc.id].update(context, delta)

            # Execute behavior
            self._execute_behavior(npc, world, delta)

    def _create_fsm(self, npc: Entity):
        """Create a state machine for an NPC."""
        sm = StateMachine()

        # Idle state
        idle = State("idle")
        idle.on_update(lambda ctx, dt: self._idle_update(ctx, dt))
        idle.add_transition(
            lambda ctx: ctx["entity"].get("behavior_state").state == "explore",
            "explore"
        )
        idle.add_transition(
            lambda ctx: ctx["entity"].get("behavior_state").state == "investigate",
            "investigate"
        )
        idle.add_transition(
            lambda ctx: ctx["entity"].get("behavior_state").state == "observe",
            "observe"
        )
        sm.add_state(idle)

        # Explore state
        explore = State("explore")
        explore.on_enter(lambda ctx: self._explore_enter(ctx))
        explore.on_update(lambda ctx, dt: self._explore_update(ctx, dt))
        explore.add_transition(
            lambda ctx: ctx["entity"].get("behavior_state").state == "investigate",
            "investigate"
        )
        explore.add_transition(
            lambda ctx: ctx["entity"].get("behavior_state").state == "idle",
            "idle"
        )
        sm.add_state(explore)

        # Investigate state
        investigate = State("investigate")
        investigate.on_enter(lambda ctx: self._investigate_enter(ctx))
        investigate.on_update(lambda ctx, dt: self._investigate_update(ctx, dt))
        investigate.add_transition(
            lambda ctx: ctx["entity"].get("behavior_state").state == "idle",
            "idle"
        )
        investigate.add_transition(
            lambda ctx: ctx["entity"].get("behavior_state").state == "explore",
            "explore"
        )
        sm.add_state(investigate)

        # Observe state
        observe = State("observe")
        observe.on_update(lambda ctx, dt: self._observe_update(ctx, dt))
        observe.add_transition(
            lambda ctx: ctx["entity"].get("behavior_state").state == "investigate",
            "investigate"
        )
        observe.add_transition(
            lambda ctx: ctx["entity"].get("behavior_state").state == "explore",
            "explore"
        )
        sm.add_state(observe)

        sm.start({"entity": npc})
        self._npc_sm[npc.id] = sm

    def _execute_behavior(self, npc: Entity, world: World, delta: float):
        """Execute current behavior as movement."""
        transform = npc.get("transform")
        velocity = npc.get("velocity")
        behavior = npc.get("behavior_state")

        if not (transform and velocity and behavior):
            return

        if behavior.state == "explore" and behavior.path:
            self._follow_path(npc, transform, velocity, behavior)
        elif behavior.state == "investigate" and behavior.target_entity:
            self._move_toward(npc, transform, velocity, behavior, world)

    def _follow_path(self, npc, transform, velocity, behavior):
        """Follow the current path."""
        if behavior.path_index >= len(behavior.path):
            behavior.path = []
            behavior.path_index = 0
            return

        target_x, target_y = behavior.path[behavior.path_index]
        dx = target_x + 0.5 - transform.x
        dy = target_y + 0.5 - transform.y
        dist = math.sqrt(dx * dx + dy * dy)

        if dist < 0.3:
            behavior.path_index += 1
            velocity.vx = 0
            velocity.vy = 0
        else:
            speed = 2.0
            velocity.vx = (dx / dist) * speed
            velocity.vy = (dy / dist) * speed
            transform.rotation = math.atan2(dy, dx)

    def _move_toward(self, npc, transform, velocity, behavior, world):
        """Move toward target entity."""
        target_id = behavior.target_entity
        target = world.get_entity(int(target_id)) if target_id else None

        if not target or not target.has("transform"):
            behavior.state = "explore"
            return

        target_t = target.get("transform")
        dx = target_t.x - transform.x
        dy = target_t.y - transform.y
        dist = math.sqrt(dx * dx + dy * dy)

        if dist < 2.0:
            velocity.vx = 0
            velocity.vy = 0
            behavior.state = "observe"
        else:
            speed = 2.5
            velocity.vx = (dx / dist) * speed
            velocity.vy = (dy / dist) * speed
            transform.rotation = math.atan2(dy, dx)

    # ── State callbacks ──

    def _idle_update(self, ctx, dt):
        npc = ctx["entity"]
        vel = npc.get("velocity")
        if vel:
            vel.vx *= 0.9
            vel.vy *= 0.9

    def _explore_enter(self, ctx):
        npc = ctx["entity"]
        behavior = npc.get("behavior_state")
        if behavior:
            # Generate random exploration path
            transform = npc.get("transform")
            if transform:
                tx = int(transform.x + random.randint(-5, 5))
                ty = int(transform.y + random.randint(-5, 5))
                world = ctx["world"]
                pathfinder = self.pathfinder
                pathfinder.set_from_world(world)
                path = pathfinder.find_path(
                    (int(transform.x), int(transform.y)),
                    (tx, ty)
                )
                behavior.path = path
                behavior.path_index = 0

    def _explore_update(self, ctx, dt):
        npc = ctx["entity"]
        behavior = npc.get("behavior_state")
        if behavior and not behavior.path:
            # Generate new path
            self._explore_enter(ctx)

    def _investigate_enter(self, ctx):
        pass  # Target already set by cognitive pipeline

    def _investigate_update(self, ctx, dt):
        pass  # Movement handled by _execute_behavior

    def _observe_update(self, ctx, dt):
        npc = ctx["entity"]
        vel = npc.get("velocity")
        if vel:
            vel.vx *= 0.95
            vel.vy *= 0.95
