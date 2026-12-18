"""
MANTA Level System.
Dungeon generation, tilemaps, entity spawning, level format.
"""

import random
import json
from dataclasses import dataclass, field
from typing import Optional

from ..ecs.entity import World, Entity


# Tile definitions
TILES = {
    "#": {"char": "█", "color": "gray", "solid": True, "layer": 0},
    ".": {"char": "·", "color": "dark_gray", "solid": False, "layer": 0},
    "+": {"char": "＋", "color": "brown", "solid": False, "layer": 0},  # door
    "~": {"char": "≈", "color": "blue", "solid": False, "layer": 0},   # water
    "^": {"char": "▲", "color": "green", "solid": True, "layer": 0},   # mountain
    "T": {"char": "♠", "color": "green", "solid": True, "layer": 0},   # tree
    "D": {"char": "◆", "color": "magenta", "solid": False, "layer": 0}, # crystal
    "S": {"char": "★", "color": "yellow", "solid": False, "layer": 0},  # start
    "E": {"char": "☠", "color": "red", "solid": False, "layer": 0},     # enemy spawn
    "C": {"char": "▣", "color": "cyan", "solid": False, "layer": 0},    # chest
    "=": {"char": "═", "color": "brown", "solid": False, "layer": 0},   # corridor
    " ": {"char": " ", "color": "black", "solid": False, "layer": 0},
}


class TileMap:
    """2D tile-based map."""

    def __init__(self, width: int = 64, height: int = 64):
        self.width = width
        self.height = height
        self.tiles: list[list[str]] = [["." for _ in range(width)] for _ in range(height)]

    def set_tile(self, x: int, y: int, tile: str):
        if 0 <= x < self.width and 0 <= y < self.height:
            self.tiles[y][x] = tile

    def get_tile(self, x: int, y: int) -> str:
        if 0 <= x < self.width and 0 <= y < self.height:
            return self.tiles[y][x]
        return "#"

    def is_walkable(self, x: int, y: int) -> bool:
        tile = self.get_tile(x, y)
        tile_def = TILES.get(tile, TILES["."])
        return not tile_def.get("solid", False)

    def to_tile_data(self) -> dict:
        """Convert to renderer tile data format."""
        data = {}
        for y in range(self.height):
            for x in range(self.width):
                tile_char = self.tiles[y][x]
                tile_def = TILES.get(tile_char, TILES["."])
                if tile_def["char"] != " ":
                    data[(x, y)] = {
                        "char": tile_def["char"],
                        "color": tile_def["color"],
                        "layer": tile_def.get("layer", 0),
                    }
        return data


class DungeonGenerator:
    """
    Procedural dungeon generator using BSP (Binary Space Partitioning).
    Generates rooms, corridors, doors, and populates with entities.
    """

    def __init__(self, seed: Optional[int] = None, width: int = 64, height: int = 64):
        self.rng = random.Random(seed)
        self.width = width
        self.height = height
        self.tilemap = TileMap(width, height)
        self.rooms: list[dict] = []

    def generate(self, min_rooms: int = 8, max_rooms: int = 15) -> TileMap:
        """Generate a complete dungeon."""
        # Fill with walls
        self._fill("#")

        # Generate rooms
        self._generate_rooms(min_rooms, max_rooms)

        # Connect rooms with corridors
        self._connect_rooms()

        # Add features
        self._add_features()

        return self.tilemap

    def _fill(self, tile: str):
        for y in range(self.height):
            for x in range(self.width):
                self.tilemap.set_tile(x, y, tile)

    def _generate_rooms(self, min_rooms: int, max_rooms: int):
        """Generate random rooms."""
        num_rooms = self.rng.randint(min_rooms, max_rooms)
        attempts = 0
        max_attempts = 100

        while len(self.rooms) < num_rooms and attempts < max_attempts:
            attempts += 1

            room_w = self.rng.randint(4, 10)
            room_h = self.rng.randint(4, 8)
            room_x = self.rng.randint(2, self.width - room_w - 2)
            room_y = self.rng.randint(2, self.height - room_h - 2)

            room = {"x": room_x, "y": room_y, "w": room_w, "h": room_h}

            # Check overlap
            overlap = False
            for existing in self.rooms:
                if (room_x < existing["x"] + existing["w"] + 1 and
                    room_x + room_w + 1 > existing["x"] and
                    room_y < existing["y"] + existing["h"] + 1 and
                    room_y + room_h + 1 > existing["y"]):
                    overlap = True
                    break

            if not overlap:
                self._carve_room(room)
                self.rooms.append(room)

    def _carve_room(self, room: dict):
        """Carve out a room in the tilemap."""
        for y in range(room["y"], room["y"] + room["h"]):
            for x in range(room["x"], room["x"] + room["w"]):
                self.tilemap.set_tile(x, y, ".")

    def _connect_rooms(self):
        """Connect rooms with corridors."""
        for i in range(1, len(self.rooms)):
            r1 = self.rooms[i - 1]
            r2 = self.rooms[i]

            # Center points
            x1 = r1["x"] + r1["w"] // 2
            y1 = r1["y"] + r1["h"] // 2
            x2 = r2["x"] + r2["w"] // 2
            y2 = r2["y"] + r2["h"] // 2

            # L-shaped corridor
            if self.rng.random() < 0.5:
                self._carve_h_corridor(x1, x2, y1)
                self._carve_v_corridor(y1, y2, x2)
            else:
                self._carve_v_corridor(y1, y2, x1)
                self._carve_h_corridor(x1, x2, y2)

    def _carve_h_corridor(self, x1: int, x2: int, y: int):
        for x in range(min(x1, x2), max(x1, x2) + 1):
            if self.tilemap.get_tile(x, y) == "#":
                self.tilemap.set_tile(x, y, "=")

    def _carve_v_corridor(self, y1: int, y2: int, x: int):
        for y in range(min(y1, y2), max(y1, y2) + 1):
            if self.tilemap.get_tile(x, y) == "#":
                self.tilemap.set_tile(x, y, "=")

    def _add_features(self):
        """Add doors, crystals, enemies, etc."""
        if len(self.rooms) < 2:
            return

        # Place start in first room
        start_room = self.rooms[0]
        sx = start_room["x"] + start_room["w"] // 2
        sy = start_room["y"] + start_room["h"] // 2
        self.tilemap.set_tile(sx, sy, "S")

        # Place enemy spawn in last room
        end_room = self.rooms[-1]
        ex = end_room["x"] + end_room["w"] // 2
        ey = end_room["y"] + end_room["h"] // 2
        self.tilemap.set_tile(ex, ey, "E")

        # Place crystals in random rooms
        for room in self.rooms[1:-1]:
            if self.rng.random() < 0.4:
                cx = room["x"] + self.rng.randint(0, room["w"] - 1)
                cy = room["y"] + self.rng.randint(0, room["h"] - 1)
                if self.tilemap.is_walkable(cx, cy):
                    self.tilemap.set_tile(cx, cy, "D")

        # Place water in some rooms
        for room in self.rooms[2:]:
            if self.rng.random() < 0.3:
                wx = room["x"] + self.rng.randint(0, room["w"] - 2)
                wy = room["y"] + self.rng.randint(0, room["h"] - 2)
                for dx in range(2):
                    for dy in range(2):
                        if self.tilemap.is_walkable(wx + dx, wy + dy):
                            self.tilemap.set_tile(wx + dx, wy + dy, "~")

        # Place trees around edges
        for _ in range(self.rng.randint(5, 15)):
            tx = self.rng.randint(1, self.width - 2)
            ty = self.rng.randint(1, self.height - 2)
            if self.tilemap.get_tile(tx, ty) == "#":
                # Check adjacent to open space
                if (self.tilemap.is_walkable(tx+1, ty) or
                    self.tilemap.is_walkable(tx-1, ty) or
                    self.tilemap.is_walkable(tx, ty+1) or
                    self.tilemap.is_walkable(tx, ty-1)):
                    self.tilemap.set_tile(tx, ty, "T")


class Level:
    """
    A complete game level — tilemap + entities + lights.
    """

    def __init__(self, name: str = ""):
        self.name = name
        self.tilemap: Optional[TileMap] = None
        self.lights: list[dict] = []
        self.entity_spawns: list[dict] = []

    @classmethod
    def from_dungeon(cls, generator: DungeonGenerator, name: str = "") -> "Level":
        """Create a level from a generated dungeon."""
        level = cls(name)
        level.tilemap = generator.tilemap

        # Add lights for crystals
        for y in range(generator.tilemap.height):
            for x in range(generator.tilemap.width):
                if generator.tilemap.get_tile(x, y) == "D":
                    level.lights.append({
                        "x": x + 0.5, "y": y + 0.5,
                        "radius": 4.0, "intensity": 0.8, "color": "magenta",
                        "flicker": 0.3,
                    })

        # Add ambient light for start room
        if generator.rooms:
            start = generator.rooms[0]
            level.lights.append({
                "x": start["x"] + start["w"] / 2,
                "y": start["y"] + start["h"] / 2,
                "radius": 6.0, "intensity": 0.6, "color": "cyan",
                "flicker": 0.0,
            })

        return level

    def populate_world(self, world: "World") -> dict:
        """
        Populate an ECS world from this level.
        Returns entity references: {"player": Entity, ...}.
        """
        entities = {}
        tm = self.tilemap

        # Place wall entities
        for y in range(tm.height):
            for x in range(tm.width):
                tile = tm.get_tile(x, y)
                tile_def = TILES.get(tile, TILES["."])

                if tile_def.get("solid", False):
                    wall = world.create_entity(tag="wall")
                    from ..ecs.entity import Transform, Collider, Sprite
                    wall.add(Transform(x=float(x) + 0.5, y=float(y) + 0.5))
                    wall.add(Collider(shape="rect", width=1.0, height=1.0, solid=True))
                    wall.add(Sprite(char=tile_def["char"], color=tile_def["color"], layer=0))

                elif tile == "S":
                    # Player spawn
                    player = world.create_entity(tag="player")
                    from ..ecs.entity import (
                        Transform, Velocity, Sprite, Agent, Perception,
                        BehaviorState, CognitiveAction, Collider
                    )
                    player.add(Transform(x=float(x) + 0.5, y=float(y) + 0.5, rotation=0.0))
                    player.add(Velocity())
                    player.add(Sprite(char="@", color="bright_cyan", layer=10))
                    player.add(Collider(shape="circle", radius=0.4, solid=True, layer=1))

                    entities["player"] = player

                elif tile == "E":
                    # Enemy/NPC spawn
                    npc = world.create_entity(tag="npc_guardian")
                    from ..ecs.entity import (
                        Transform, Velocity, Sprite, Agent, Perception,
                        BehaviorState, CognitiveAction, Collider, RigidBody, Health
                    )
                    npc.add(Transform(x=float(x) + 0.5, y=float(y) + 0.5))
                    npc.add(Velocity())
                    npc.add(Sprite(char="W", color="bright_red", layer=5))
                    npc.add(Collider(shape="circle", radius=0.4, solid=True, layer=1))
                    npc.add(RigidBody(mass=2.0, drag=0.3))
                    npc.add(Agent(
                        identity="guardian", mood=0.3, awareness=0.7, intelligence=0.8
                    ))
                    npc.add(Perception(range_vision=12.0, range_hearing=18.0))
                    npc.add(BehaviorState(state="patrol"))
                    npc.add(CognitiveAction())
                    npc.add(Health(current=150.0, max=150.0))

                    entities.setdefault("npcs", []).append(npc)

                elif tile == "D":
                    # Crystal (interactive item)
                    crystal = world.create_entity(tag="memory_crystal")
                    from ..ecs.entity import Transform, Sprite, Timer
                    crystal.add(Transform(x=float(x) + 0.5, y=float(y) + 0.5))
                    crystal.add(Sprite(char="◆", color="bright_magenta", layer=2))
                    crystal.add(Timer(duration=2.0, remaining=0.0, loop=True))

        return entities
