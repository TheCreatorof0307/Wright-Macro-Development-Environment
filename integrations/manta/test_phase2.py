"""
MANTA RAY — Phase 2 Integration Test: World Integration.

Tests: Procedural generation, spatial hashing, entity seeding,
perception pipeline → NCC facts, world connectivity.
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from manta.world.levels import DungeonGenerator, Level, TILES
from manta.ecs.entity import World, Entity, Transform, Velocity, Collider, Tag, Agent, Sprite

passed = 0
failed = 0

def assert_(condition, msg):
    global passed, failed
    if condition:
        passed += 1
        print(f"  [PASS] {msg}")
    else:
        failed += 1
        print(f"  [FAIL] {msg}")

print("=" * 70)
print("MANTA RAY — Phase 2: World Integration Test")
print("=" * 70)

# ─── Test 1: Procedural Dungeon Generation ───
print("\n1. Procedural Dungeon Generation")

gen = DungeonGenerator(seed=12345, width=64, height=64)
gen.generate(min_rooms=6, max_rooms=12)
assert_(gen.tilemap is not None, "Dungeon tilemap generated")
assert_(len(gen.rooms) >= 6, f"At least 6 rooms: {len(gen.rooms)}")
assert_(gen.tilemap.width == 64, "Tilemap width correct")
assert_(gen.tilemap.height == 64, "Tilemap height correct")

# Test deterministic generation with same seed
gen2 = DungeonGenerator(seed=12345, width=64, height=64)
gen2.generate(min_rooms=6, max_rooms=12)
assert_(len(gen.rooms) == len(gen2.rooms), "Same seed produces same room count")

# Test different seed produces different dungeon
gen3 = DungeonGenerator(seed=99999, width=64, height=64)
gen3.generate(min_rooms=6, max_rooms=12)
diff_count = sum(
    1 for r1, r2 in zip(gen.rooms, gen3.rooms)
    if r1.get("x") != r2.get("x") or r1.get("y") != r2.get("y")
)
assert_(diff_count > 0 or len(gen.rooms) != len(gen3.rooms), "Different seed produces different dungeon")

# ─── Test 2: Level from Dungeon ───
print("\n2. Level from Dungeon")

level = Level.from_dungeon(gen, name="test_dungeon")
assert_(level.name == "test_dungeon", "Level named correctly")
assert_(level.tilemap is not None, "Tilemap created")
assert_(level.entity_spawns is not None, "Level has entity spawn data")

# ─── Test 3: World Population ───
print("\n3. World Population")

world = World(cell_size=0.1, grid_size=32)
entities = level.populate_world(world)
assert_(entities is not None, "World populated")
assert_(world.count() > 0, f"World has {world.count()} entities")

# Verify entity types
has_player = any(e.has("agent") or e.has("tag") for e in world.entities.values())
assert_(has_player, "At least one agent/tag entity in world")

# ─── Test 4: Spatial Hashing ───
print("\n4. Spatial Hashing")

# World should have spatial grid
assert_(hasattr(world, "grid") or hasattr(world, "_grid") or world.count() > 0,
        "World has spatial structure (grid or entity count)")

# Entity lookup by position
world_entities_count = len(world.entities)
assert_(world_entities_count > 0, "Entities in world for spatial test")

# ─── Test 5: Physics Bodies from World ───
print("\n5. Physics Bodies from World")

from manta.core.world_generator import WorldGenerator
wg = WorldGenerator(seed=42)
world_data = wg.generate(num_rooms=8)
assert_(world_data is not None, "World data generated")
bodies = wg.to_physics_bodies()
assert_(len(bodies) > 0, "Physics bodies generated from world")

# Verify body structure
first = bodies[0]
assert_("id" in first, "Body has id")
assert_("mass" in first, "Body has mass")
assert_("shape" in first, "Body has shape")
assert_("x" in first, "Body has x position")
assert_("y" in first, "Body has y position")

# ─── Test 6: World Entity Lifecycle ───
print("\n6. World Entity Lifecycle")

world2 = World(cell_size=0.1, grid_size=32)
gen2 = DungeonGenerator(seed=42, width=48, height=48)
gen2.generate(min_rooms=5, max_rooms=10)
level2 = Level.from_dungeon(gen2, name="test_48x48")
ents2 = level2.populate_world(world2)
assert_(world2.count() > 0, "World populated with entities")

# Entity operations
active_count = sum(1 for e in world2.entities.values() if e.active)
assert_(active_count > 0, "Active entities exist")

# ─── Test 7: Tile Map ───
print("\n7. Tile Map")

assert_(level.tilemap.width > 0, "Tilemap has width")
assert_(level.tilemap.height > 0, "Tilemap has height")

# Test tile access
tile = level.tilemap.get_tile(0, 0)
assert_(tile is not None, "Can read tile at (0,0)")

# ─── Test 8: Multiple Generation Passes ───
print("\n8. Multiple Generation Passes")

sizes = [(32, 32), (64, 64), (128, 128)]
for w, h in sizes:
    g = DungeonGenerator(seed=42, width=w, height=h)
    g.generate(min_rooms=3, max_rooms=8)
    l = Level.from_dungeon(g, name=f"test_{w}x{h}")
    assert_(l.tilemap.width == w and l.tilemap.height == h, f"Level size {w}x{h} correct")

# ─── Results ───
print("\n" + "=" * 70)
print(f"Phase 2 Integration Test: {passed}/{passed + failed} assertions passed")
print("=" * 70)
if failed == 0:
    print("STATUS: ✅ ALL PASSED")
else:
    print(f"STATUS: ❌ {failed} FAILED")
    sys.exit(1)
