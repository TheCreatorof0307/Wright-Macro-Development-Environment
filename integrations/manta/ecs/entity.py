"""
MANTA Entity Component System.
Data-oriented, archetype-based ECS with spatial indexing.
"""

from dataclasses import dataclass, field
from typing import Any, Optional
import math


# ──────────────────────────────────────────────────────────────
# COMPONENT DEFINITIONS
# ──────────────────────────────────────────────────────────────

@dataclass
class Component:
    """Base component. All components inherit from this."""
    _type: str = "component"

    def to_dict(self) -> dict:
        return {"type": self._type, "data": {k: v for k, v in self.__dict__.items() if not k.startswith("_")}}


@dataclass
class Transform(Component):
    """Position, rotation, scale in 3D space."""
    x: float = 0.0
    y: float = 0.0
    z: float = 0.0
    rotation: float = 0.0  # radians
    scale_x: float = 1.0
    scale_y: float = 1.0
    _type: str = "transform"

    def distance_to(self, other: "Transform") -> float:
        return math.sqrt((self.x - other.x)**2 + (self.y - other.y)**2 + (self.z - other.z)**2)

    def angle_to(self, other: "Transform") -> float:
        return math.atan2(other.y - self.y, other.x - self.x)

    def forward(self, distance: float = 1.0) -> tuple[float, float]:
        return (self.x + math.cos(self.rotation) * distance,
                self.y + math.sin(self.rotation) * distance)


@dataclass
class Velocity(Component):
    """Linear and angular velocity."""
    vx: float = 0.0
    vy: float = 0.0
    vz: float = 0.0
    angular: float = 0.0  # radians per second
    _type: str = "velocity"


@dataclass
class Acceleration(Component):
    """Linear and angular acceleration."""
    ax: float = 0.0
    ay: float = 0.0
    az: float = 0.0
    angular_acc: float = 0.0
    _type: str = "acceleration"


@dataclass
class Sprite(Component):
    """Visual representation — character/sprite/tile."""
    char: str = "#"
    color: str = "white"
    bg_color: str = ""
    layer: int = 0  # render order
    visible: bool = True
    flip_x: bool = False
    flip_y: bool = False
    _type: str = "sprite"


@dataclass
class Collider(Component):
    """Collision boundary."""
    shape: str = "rect"  # rect, circle, point
    width: float = 1.0
    height: float = 1.0
    radius: float = 0.5
    offset_x: float = 0.0
    offset_y: float = 0.0
    solid: bool = True  # blocks movement
    trigger: bool = False  # overlap without blocking
    layer: int = 0  # collision layer
    _type: str = "collider"


@dataclass
class RigidBody(Component):
    """Physics body properties."""
    mass: float = 1.0
    drag: float = 0.0
    gravity_scale: float = 1.0
    bounce: float = 0.0  # restitution
    _type: str = "rigidbody"


@dataclass
class Agent(Component):
    """Cognitive agent — connects to the undisclosed proprietary model."""
    identity: str = ""
    mood: float = 0.5       # -1.0 to 1.0
    awareness: float = 0.0  # 0.0 to 1.0
    intelligence: float = 0.5
    memory_context: str = ""
    behavior_tree: Optional[dict] = None
    _type: str = "agent"


@dataclass
class Perception(Component):
    """Sensory input buffer."""
    visual: list = field(default_factory=list)
    auditory: list = field(default_factory=list)
    tactile: list = field(default_factory=list)
    range_vision: float = 10.0
    range_hearing: float = 15.0
    field_of_view: float = 6.283  # 360 degrees
    last_update: int = 0
    _type: str = "perception"


@dataclass
class BehaviorState(Component):
    """Current AI behavior state."""
    state: str = "idle"
    target_entity: Optional[str] = None
    path: list = field(default_factory=list)
    path_index: int = 0
    state_timer: float = 0.0
    _type: str = "behavior_state"


@dataclass
class CognitiveAction(Component):
    """Action decided by cognitive pipeline."""
    pending: str = ""
    target_x: float = 0.0
    target_y: float = 0.0
    urgency: float = 0.0
    confidence: float = 0.0
    _type: str = "cognitive_action"


@dataclass
class Health(Component):
    """Hit points and status."""
    current: float = 100.0
    max: float = 100.0
    regeneration: float = 0.0
    _type: str = "health"


@dataclass
class Inventory(Component):
    """Item storage."""
    items: dict = field(default_factory=dict)
    max_slots: int = 10
    _type: str = "inventory"


@dataclass
class Tag(Component):
    """Named identifier."""
    name: str = ""
    group: str = ""
    labels: list = field(default_factory=list)
    _type: str = "tag"


@dataclass
class Timer(Component):
    """Countdown or stopwatch."""
    duration: float = 0.0
    remaining: float = 0.0
    loop: bool = False
    expired: bool = False
    _type: str = "timer"


@dataclass
class Script(Component):
    """Attached behavior script."""
    code: str = ""
    context: dict = field(default_factory=dict)
    _type: str = "script"


# ──────────────────────────────────────────────────────────────
# ENTITY
# ──────────────────────────────────────────────────────────────

class Entity:
    """
    An entity is a unique ID with a bag of components.
    No inheritance — composition only.
    """

    __slots__ = ["id", "tag", "components", "_active"]

    def __init__(self, entity_id: int, tag: str = ""):
        self.id = entity_id
        self.tag = tag
        self.components: dict[str, Component] = {}
        self._active = True

    def add(self, component: Component) -> "Entity":
        self.components[component._type] = component
        return self

    def get(self, component_type: str) -> Optional[Component]:
        return self.components.get(component_type)

    def has(self, component_type: str) -> bool:
        return component_type in self.components

    def remove(self, component_type: str) -> Optional[Component]:
        return self.components.pop(component_type, None)

    def destroy(self):
        self._active = False
        self.components.clear()

    @property
    def active(self) -> bool:
        return self._active

    @property
    def component_types(self) -> set[str]:
        return set(self.components.keys())

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "tag": self.tag,
            "active": self._active,
            "components": {k: v.to_dict() for k, v in self.components.items()},
        }


# ──────────────────────────────────────────────────────────────
# WORLD — ECS manager with spatial indexing
# ──────────────────────────────────────────────────────────────

class World:
    """
    ECS World — manages entities, components, spatial hashing.
    Supports archetype queries and spatial lookups.
    """

    def __init__(self, cell_size: float = 1.0, grid_size: int = 128):
        self.entities: dict[int, Entity] = {}
        self._next_id = 0
        self._dirty = False

        # Spatial hash grid
        self._cell_size = cell_size
        self._grid_size = grid_size
        self._spatial_grid: dict[tuple[int, int], list[int]] = {}

        # Archetype cache
        self._archetype_cache: dict[frozenset, list[int]] = {}

    def create_entity(self, tag: str = "") -> Entity:
        entity = Entity(self._next_id, tag=tag)
        self._next_id += 1
        self.entities[entity.id] = entity
        return entity

    def get_entity(self, entity_id: int) -> Optional[Entity]:
        return self.entities.get(entity_id)

    def remove_entity(self, entity_id: int):
        entity = self.entities.pop(entity_id, None)
        if entity:
            self._remove_from_spatial(entity_id)
            self._invalidate_cache()

    def count(self) -> int:
        return len(self.entities)

    # ── Component operations ──

    def add_component(self, entity_id: int, component: Component):
        entity = self.entities.get(entity_id)
        if entity:
            entity.add(component)
            self._invalidate_cache()

    def get_component(self, entity_id: int, component_type: str) -> Optional[Component]:
        entity = self.entities.get(entity_id)
        return entity.get(component_type) if entity else None

    # ── Queries ──

    def query(self, *component_types: str) -> list[Entity]:
        """Find entities that have ALL specified components."""
        key = frozenset(component_types)

        if key in self._archetype_cache:
            return [self.entities[eid] for eid in self._archetype_cache[key]
                    if eid in self.entities]

        # Build cache
        result_ids = []
        for eid, entity in self.entities.items():
            if all(entity.has(ct) for ct in component_types):
                result_ids.append(eid)

        self._archetype_cache[key] = result_ids
        return [self.entities[eid] for eid in result_ids]

    def query_nearby(self, x: float, y: float, radius: float,
                     *component_types: str) -> list[Entity]:
        """Find entities near a position with specific components."""
        results = []
        cell_radius = max(1, int(radius / self._cell_size))
        cx, cy = self._to_cell(x, y)

        for dx in range(-cell_radius, cell_radius + 1):
            for dy in range(-cell_radius, cell_radius + 1):
                cell = self._spatial_grid.get((cx + dx, cy + dy), [])
                for eid in cell:
                    entity = self.entities.get(eid)
                    if entity and entity.active:
                        if all(entity.has(ct) for ct in component_types):
                            transform = entity.get("transform")
                            if transform:
                                dist = math.sqrt(
                                    (transform.x - x)**2 + (transform.y - y)**2
                                )
                                if dist <= radius:
                                    results.append(entity)
        return results

    # ── Spatial hashing ──

    def update_spatial(self, entity_id: int, x: float, y: float):
        """Update entity position in spatial grid."""
        self._remove_from_spatial(entity_id)
        cell = self._to_cell(x, y)
        if cell not in self._spatial_grid:
            self._spatial_grid[cell] = []
        self._spatial_grid[cell].append(entity_id)

    def _remove_from_spatial(self, entity_id: int):
        """Remove entity from all spatial cells."""
        for cell_ents in self._spatial_grid.values():
            if entity_id in cell_ents:
                cell_ents.remove(entity_id)

    def _to_cell(self, x: float, y: float) -> tuple[int, int]:
        cx = int(x / self._cell_size) % self._grid_size
        cy = int(y / self._cell_size) % self._grid_size
        return (cx, cy)

    def _invalidate_cache(self):
        self._dirty = True
        self._archetype_cache.clear()

    # ── World update ──

    def update(self, delta: float):
        """Update all entity physics (position += velocity * delta)."""
        for entity in self.query("transform", "velocity"):
            transform = entity.get("transform")
            velocity = entity.get("velocity")

            # Integrate
            transform.x += velocity.vx * delta
            transform.y += velocity.vy * delta
            transform.z += velocity.vz * delta
            transform.rotation += velocity.angular * delta

            # Apply drag if rigidbody
            if entity.has("rigidbody"):
                rb = entity.get("rigidbody")
                velocity.vx *= (1.0 - rb.drag * delta)
                velocity.vy *= (1.0 - rb.drag * delta)
                velocity.angular *= (1.0 - rb.drag * delta)

            # Update spatial index
            self.update_spatial(entity.id, transform.x, transform.y)

    def clear(self):
        self.entities.clear()
        self._spatial_grid.clear()
        self._archetype_cache.clear()
        self._next_id = 0
