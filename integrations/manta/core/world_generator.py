"""
MANTA World Generator — Procedural dungeon-style level creation.

Generates rooms, corridors, and objects for the physics simulation.
Output feeds directly into the physics system as static/kinematic bodies.

Design: Simple BSP-style room placement with corridor connections.
        No external dependencies. Pure Python.
"""

import random
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Room:
    """A rectangular room in world space (normalized 0-1 coords)."""
    x: float          # left edge
    y: float          # bottom edge
    w: float          # width
    h: float          # height
    name: str = ""
    walls: list = field(default_factory=list)  # list of (x, y, w, h) for walls


@dataclass
class Corridor:
    """A corridor connecting two rooms."""
    x1: float
    y1: float
    x2: float
    y2: float
    width: float = 0.08


@dataclass
class WorldObject:
    """A dynamic object in the world (can interact with physics)."""
    x: float
    y: float
    z: float
    radius: float
    mass: float
    shape: str  # "sphere" or "box"
    color: tuple  # (r, g, b)
    glyph: str = "@"
    label: str = ""


@dataclass
class WorldData:
    """Complete world description for the physics/renderer pipeline."""
    rooms: list = field(default_factory=list)
    corridors: list = field(default_factory=list)
    objects: list = field(default_factory=list)
    wall_count: int = 0  # Track wall count for perception pipeline classification
    gravity: float = -5.0
    width: float = 1.0
    height: float = 1.0
    floor_y: float = 0.02
    seed: int = 0


class WorldGenerator:
    """
    Procedural dungeon generator.

    Generates:
    1. N rooms placed via BSP-style subdivision
    2. Corridors connecting rooms (L-shaped paths)
    3. Objects scattered in rooms (physics bodies)

    Output: WorldData → feed to physics system as bodies
    """

    def __init__(self, seed: int = None):
        self._seed = seed
        self._rng = random.Random(seed) if seed is not None else random.Random()
        self.world = WorldData(seed=seed or self._rng.randint(0, 99999))

    def generate(self, num_rooms: int = 5, min_size: float = 0.12,
                 max_size: float = 0.25, min_gap: float = 0.05) -> WorldData:
        """Generate a complete world."""
        self._generate_rooms(num_rooms, min_size, max_size, min_gap)
        self._connect_rooms()
        self._place_objects(num_per_room=3)
        return self.world

    def _generate_rooms(self, n: int, min_s: float, max_s: float, gap: float):
        """Place rooms via random placement with overlap check."""
        attempts = 0
        max_attempts = n * 50
        while len(self.world.rooms) < n and attempts < max_attempts:
            attempts += 1
            w = self._rng.uniform(min_s, max_s)
            h = self._rng.uniform(min_s, max_s * 0.6)
            x = self._rng.uniform(gap, 1.0 - w - gap)
            y = self._rng.uniform(gap + self.world.floor_y, 0.9 - h - gap)

            room = Room(x=x, y=y, w=w, h=h, name=f"Room-{len(self.world.rooms)}")
            if not self._overlaps(room, gap):
                self.world.rooms.append(room)
                self._add_walls(room)

    def _overlaps(self, room: Room, gap: float) -> bool:
        """Check if a room overlaps any existing room."""
        for existing in self.world.rooms:
            if (room.x < existing.x + existing.w + gap and
                room.x + room.w > existing.x - gap and
                room.y < existing.y + existing.h + gap and
                room.y + room.h > existing.y - gap):
                return True
        return False

    def _add_walls(self, room: Room):
        """Add wall segments around a room (for physics bodies)."""
        t = 0.02  # wall thickness
        room.walls = [
            # Floor wall (static, mass=0)
            (room.x, self.world.floor_y, room.w, t),
            # Left wall
            (room.x - t, room.y, t, room.h),
            # Right wall
            (room.x + room.w, room.y, t, room.h),
            # Ceiling
            (room.x, room.y + room.h, room.w, t),
        ]

    def _connect_rooms(self):
        """Connect rooms via L-shaped corridors."""
        rooms = self.world.rooms
        for i in range(len(rooms) - 1):
            a = rooms[i]
            b = rooms[i + 1]
            # Connect from right edge of A to left edge of B (or vice versa)
            x1 = a.x + a.w / 2
            y1 = a.y + a.h / 2
            x2 = b.x + b.w / 2
            y2 = b.y + b.h / 2
            self.world.corridors.append(Corridor(x1=x1, y1=y1, x2=x2, y2=y2))

    def _place_objects(self, num_per_room: int = 3):
        """Place interactive objects inside rooms."""
        colors = [
            (255, 100, 50),   # orange
            (50, 200, 255),   # cyan
            (255, 255, 50),   # yellow
            (200, 50, 255),   # purple
            (50, 255, 100),   # green
        ]
        for room in self.world.rooms:
            for j in range(num_per_room):
                ox = room.x + self._rng.uniform(0.05, room.w - 0.05)
                oy = room.y + self._rng.uniform(0.1, room.h - 0.05)
                obj = WorldObject(
                    x=ox, y=oy, z=0.1,
                    radius=self._rng.uniform(0.015, 0.04),
                    mass=self._rng.uniform(0.3, 2.0),
                    shape=self._rng.choice(["sphere", "box"]),
                    color=self._rng.choice(colors),
                    glyph="*",
                    label=f"{room.name}-obj-{j}"
                )
                self.world.objects.append(obj)

    def to_physics_bodies(self) -> list:
        """Convert world to list of physics body definitions.

        Returns list of dicts with keys: id, x, y, z, mass, shape,
        radius, half_size, restitution, friction.
        """
        bodies = []
        bid = 0

        # Floor (static)
        bodies.append({
            "id": bid, "x": 0.5, "y": self.world.floor_y, "z": 0,
            "mass": 0.0, "shape": "box",
            "half_size": [0.5, self.world.floor_y, 0.02],
            "restitution": 0.1, "friction": 0.8
        })
        bid += 1

        # Room walls (static)
        wc = 0
        for room in self.world.rooms:
            for wx, wy, ww, wh in room.walls:
                if wy <= self.world.floor_y + 0.001:
                    continue  # skip duplicate floor
                bodies.append({
                    "id": bid, "x": wx + ww/2, "y": wy + wh/2, "z": 0,
                    "mass": 0.0, "shape": "box",
                    "half_size": [ww/2, wh/2, 0.02],
                    "restitution": 0.1, "friction": 0.8
                })
                bid += 1
                wc += 1
        self.world.wall_count = wc  # Set wall count for perception pipeline

        # Dynamic objects
        for obj in self.world.objects:
            body = {
                "id": bid, "x": obj.x, "y": obj.y, "z": obj.z,
                "mass": obj.mass, "shape": obj.shape,
                "radius": obj.radius,
                "half_size": [obj.radius, obj.radius, obj.radius],
                "restitution": 0.3, "friction": 0.5,
                "color": obj.color, "glyph": obj.glyph, "label": obj.label
            }
            bodies.append(body)
            bid += 1

        # Drop agents (falling entities)
        for i in range(4):
            bodies.append({
                "id": bid, "x": 0.2 + i * 0.2, "y": 0.8 + self._rng.uniform(0, 0.1), "z": 0.1,
                "mass": 1.0, "shape": "sphere",
                "radius": 0.03,
                "half_size": [0.03, 0.03, 0.03],
                "restitution": 0.4, "friction": 0.5,
                "color": (255, 150 + i*25, 50), "glyph": "@",
                "label": f"agent-{i}"
            })
            bid += 1

        return bodies

    def render_ascii(self, w: int = 80, h: int = 24) -> str:
        """Render the world as ASCII for debugging/verification."""
        grid = [["." for _ in range(w)] for _ in range(h)]

        # Draw walls
        for room in self.world.rooms:
            x0, y0 = int(room.x * (w-1)), int(room.y * (h-1))
            x1, y1 = int((room.x + room.w) * (w-1)), int((room.y + room.h) * (h-1))
            for xx in range(max(0, x0), min(w, x1+1)):
                grid[h-1-y0][xx] = "#"  # bottom
                grid[h-1-y1][xx] = "#"  # top
            for yy in range(max(0, y0), min(h, y1+1)):
                grid[h-1-yy][x0] = "|"  # left
                grid[h-1-yy][x1] = "|"  # right

        # Draw objects
        for obj in self.world.objects:
            ox = int(obj.x * (w-1))
            oy = int(obj.y * (h-1))
            if 0 <= oy < h and 0 <= ox < w:
                grid[oy][ox] = obj.glyph

        # Draw agents (high up)
        for i in range(4):
            ax = int((0.2 + i*0.2) * (w-1))
            ay = int(0.85 * (h-1))
            if 0 <= ay < h and 0 <= ax < w:
                grid[ay][ax] = "A"

        # Floor
        fy = int(self.world.floor_y * (h-1))
        for xx in range(w):
            grid[h-1-fy][xx] = "─"

        return "\n".join("".join(row) for row in grid)
