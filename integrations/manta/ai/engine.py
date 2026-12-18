"""
MANTA AI Engine.
Full AI system with:
- Behavior trees (selector, sequence, condition, action nodes)
- A* pathfinding on tile grids
- Finite state machines
- Sensory system (vision, hearing)
"""

import math
import heapq
from dataclasses import dataclass, field
from typing import Optional, Callable

from ..ecs.entity import World, Entity


# ──────────────────────────────────────────────────────────────
# BEHAVIOR TREE
# ──────────────────────────────────────────────────────────────

class BTStatus:
    SUCCESS = "success"
    FAILURE = "failure"
    RUNNING = "running"


class BTNode:
    """Base behavior tree node."""
    def tick(self, context: dict) -> str:
        raise NotImplementedError


class Sequence(BTNode):
    """Runs children in order. Fails if any child fails. Succeeds if all succeed."""
    def __init__(self, children: list[BTNode]):
        self.children = children

    def tick(self, context: dict) -> str:
        for child in self.children:
            status = child.tick(context)
            if status != BTStatus.SUCCESS:
                return status
        return BTStatus.SUCCESS


class Selector(BTNode):
    """Runs children in order. Succeeds if any child succeeds. Fails if all fail."""
    def __init__(self, children: list[BTNode]):
        self.children = children

    def tick(self, context: dict) -> str:
        for child in self.children:
            status = child.tick(context)
            if status != BTStatus.FAILURE:
                return status
        return BTStatus.FAILURE


class Condition(BTNode):
    """Runs a condition check. Returns SUCCESS or FAILURE."""
    def __init__(self, predicate: Callable[[dict], bool]):
        self.predicate = predicate

    def tick(self, context: dict) -> str:
        return BTStatus.SUCCESS if self.predicate(context) else BTStatus.FAILURE


class Action(BTNode):
    """Executes an action. Returns SUCCESS, FAILURE, or RUNNING."""
    def __init__(self, action_fn: Callable[[dict], str]):
        self.action_fn = action_fn

    def tick(self, context: dict) -> str:
        return self.action_fn(context)


class Inverter(BTNode):
    """Inverts the result of its child."""
    def __init__(self, child: BTNode):
        self.child = child

    def tick(self, context: dict) -> str:
        status = self.child.tick(context)
        if status == BTStatus.SUCCESS:
            return BTStatus.FAILURE
        elif status == BTStatus.FAILURE:
            return BTStatus.SUCCESS
        return status


class Repeater(BTNode):
    """Repeats its child N times (or forever if N=0)."""
    def __init__(self, child: BTNode, count: int = 0):
        self.child = child
        self.count = count
        self.current = 0

    def tick(self, context: dict) -> str:
        if self.count > 0 and self.current >= self.count:
            return BTStatus.SUCCESS

        status = self.child.tick(context)
        if status == BTStatus.SUCCESS:
            self.current += 1
            return BTStatus.RUNNING if (self.count == 0 or self.current < self.count) else BTStatus.SUCCESS
        return status

    def reset(self):
        self.current = 0


# ──────────────────────────────────────────────────────────────
# A* PATHFINDING
# ──────────────────────────────────────────────────────────────

class Pathfinder:
    """
    A* pathfinding on a 2D grid.
    Uses a walkable grid for obstacle avoidance.
    """

    def __init__(self, width: int = 128, height: int = 128):
        self.width = width
        self.height = height
        self.walkable: list[list[bool]] = [[True] * width for _ in range(height)]

    def set_walkable(self, x: int, y: int, walkable: bool):
        if 0 <= x < self.width and 0 <= y < self.height:
            self.walkable[y][x] = walkable

    def set_from_world(self, world: World, grid_size: int = 128):
        """Build walkable grid from world entities with colliders."""
        self.width = grid_size
        self.height = grid_size
        self.walkable = [[True] * grid_size for _ in range(grid_size)]

        for entity in world.query("transform", "collider"):
            collider = entity.get("collider")
            transform = entity.get("transform")
            if collider.solid and not collider.trigger:
                cx, cy = int(transform.x), int(transform.y)
                # Mark occupied cells
                for dx in range(-1, 2):
                    for dy in range(-1, 2):
                        nx, ny = cx + dx, cy + dy
                        if 0 <= nx < grid_size and 0 <= ny < grid_size:
                            self.walkable[ny][nx] = False

    def find_path(self, start: tuple[int, int], goal: tuple[int, int]) -> list[tuple[int, int]]:
        """Find path using A*. Returns list of (x, y) waypoints."""
        sx, sy = int(start[0]), int(start[1])
        gx, gy = int(goal[0]), int(goal[1])

        if not (0 <= sx < self.width and 0 <= sy < self.height):
            return []
        if not (0 <= gx < self.width and 0 <= gy < self.height):
            return []

        if not self.walkable[sy][sx] or not self.walkable[gy][gx]:
            return []

        # A* with Manhattan heuristic
        open_set = [(0, sx, sy)]
        came_from: dict[tuple[int, int], tuple[int, int]] = {}
        g_score: dict[tuple[int, int], float] = {(sx, sy): 0}

        while open_set:
            _, cx, cy = heapq.heappop(open_set)

            if (cx, cy) == (gx, gy):
                # Reconstruct path
                path = []
                current = (gx, gy)
                while current in came_from:
                    path.append(current)
                    current = came_from[current]
                path.reverse()
                return path

            for dx, dy in [(0, 1), (0, -1), (1, 0), (-1, 0), (1, 1), (-1, -1), (1, -1), (-1, 1)]:
                nx, ny = cx + dx, cy + dy
                if not (0 <= nx < self.width and 0 <= ny < self.height):
                    continue
                if not self.walkable[ny][nx]:
                    continue

                # Diagonal movement cost
                cost = 1.414 if dx != 0 and dy != 0 else 1.0
                tentative_g = g_score[(cx, cy)] + cost

                if (nx, ny) not in g_score or tentative_g < g_score[(nx, ny)]:
                    came_from[(nx, ny)] = (cx, cy)
                    g_score[(nx, ny)] = tentative_g
                    h = abs(nx - gx) + abs(ny - gy)  # Manhattan
                    f = tentative_g + h
                    heapq.heappush(open_set, (f, nx, ny))

        return []  # No path found


# ──────────────────────────────────────────────────────────────
# FINITE STATE MACHINE
# ──────────────────────────────────────────────────────────────

class State:
    """A state in the FSM."""
    def __init__(self, name: str):
        self.name = name
        self._on_enter = None
        self._on_exit = None
        self._on_update = None
        self._transitions: list[tuple[Callable[[dict], bool], str]] = []

    def on_enter(self, callback: Callable[[dict], None]):
        self._on_enter = callback
        return self

    def on_exit(self, callback: Callable[[dict], None]):
        self._on_exit = callback
        return self

    def on_update(self, callback: Callable[[dict, float], None]):
        self._on_update = callback
        return self

    def add_transition(self, condition: Callable[[dict], bool], target_state: str):
        self._transitions.append((condition, target_state))

    def enter(self, context: dict):
        if self._on_enter:
            self._on_enter(context)

    def exit(self, context: dict):
        if self._on_exit:
            self._on_exit(context)

    def update(self, context: dict, delta: float):
        if self._on_update:
            self._on_update(context, delta)

    def check_transitions(self, context: dict) -> Optional[str]:
        for condition, target in self._transitions:
            if condition(context):
                return target
        return None


class StateMachine:
    """Finite State Machine with transitions."""
    def __init__(self):
        self.states: dict[str, State] = {}
        self.current_state: Optional[State] = None
        self.initial_state: Optional[str] = None

    def add_state(self, state: State):
        self.states[state.name] = state
        if self.initial_state is None:
            self.initial_state = state.name

    def set_initial(self, name: str):
        self.initial_state = name

    def start(self, context: dict):
        if self.initial_state and self.initial_state in self.states:
            self.current_state = self.states[self.initial_state]
            self.current_state.enter(context)

    def update(self, context: dict, delta: float):
        if not self.current_state:
            return

        # Check transitions
        next_state = self.current_state.check_transitions(context)
        if next_state and next_state in self.states:
            self.current_state.exit(context)
            self.current_state = self.states[next_state]
            self.current_state.enter(context)
            return

        self.current_state.update(context, delta)

    @property
    def current(self) -> Optional[str]:
        return self.current_state.name if self.current_state else None


# ──────────────────────────────────────────────────────────────
# SENSORY SYSTEM
# ──────────────────────────────────────────────────────────────

class SensorySystem:
    """
    Perception system for AI agents.
    Handles vision cones, hearing range, and sensory memory.
    """

    def __init__(self):
        self._sensory_memory: dict[int, list[dict]] = {}  # entity_id -> perceptions

    def update(self, world: World, entity: Entity, delta: float):
        """Update sensory input for an entity."""
        if not (entity.has("transform") and entity.has("perception")):
            return

        transform = entity.get("transform")
        perception = entity.get("perception")

        # Clear old perceptions
        perception.visual.clear()
        perception.auditory.clear()

        # Vision sweep
        self._sense_vision(world, entity, transform, perception)

        # Hearing sweep
        self._sense_hearing(world, entity, transform, perception)

        perception.last_update += 1

    def _sense_vision(self, world: World, entity: Entity, transform, perception):
        """Detect visible entities within vision range and FOV."""
        nearby = world.query_nearby(
            transform.x, transform.y, perception.range_vision,
            "transform"
        )

        for other in nearby:
            if other.id == entity.id:
                continue

            other_t = other.get("transform")
            dx = other_t.x - transform.x
            dy = other_t.y - transform.y
            dist = math.sqrt(dx * dx + dy * dy)
            angle = math.atan2(dy, dx)

            # Check FOV
            angle_diff = abs(self._angle_diff(angle, transform.rotation))
            if angle_diff > perception.field_of_view / 2:
                continue

            # Line of sight check (simplified — check for blocking entities)
            if self._has_line_of_sight(world, transform, other_t):
                perception.visual.append({
                    "entity_id": other.id,
                    "tag": other.tag,
                    "distance": dist,
                    "angle": angle,
                    "transform": other_t,
                })

    def _sense_hearing(self, world: World, entity: Entity, transform, perception):
        """Detect sounds within hearing range."""
        # Check for entities making noise (have velocity = movement sound)
        nearby = world.query_nearby(
            transform.x, transform.y, perception.range_hearing,
            "transform", "velocity"
        )

        for other in nearby:
            if other.id == entity.id:
                continue

            vel = other.get("velocity")
            speed = math.sqrt(vel.vx**2 + vel.vy**2)

            if speed > 0.1:  # Only detect if moving
                other_t = other.get("transform")
                dx = other_t.x - transform.x
                dy = other_t.y - transform.y
                dist = math.sqrt(dx * dx + dy * dy)

                perception.auditory.append({
                    "entity_id": other.id,
                    "tag": other.tag,
                    "distance": dist,
                    "loudness": speed,
                })

    def _has_line_of_sight(self, world, from_t, to_t) -> bool:
        """Simple LOS check — sample points along the line."""
        dx = to_t.x - from_t.x
        dy = to_t.y - from_t.y
        dist = math.sqrt(dx * dx + dy * dy)
        steps = max(1, int(dist))

        for i in range(1, steps):
            t = i / steps
            check_x = from_t.x + dx * t
            check_y = from_t.y + dy * t

            # Check for blocking entities at this point
            blockers = world.query_nearby(check_x, check_y, 0.5, "transform", "collider")
            for blocker in blockers:
                bc = blocker.get("collider")
                if bc and bc.solid and not bc.trigger:
                    return False

        return True

    def _angle_diff(self, a: float, b: float) -> float:
        """Calculate the smallest angle difference."""
        diff = a - b
        while diff > math.pi:
            diff -= 2 * math.pi
        while diff < -math.pi:
            diff += 2 * math.pi
        return abs(diff)
