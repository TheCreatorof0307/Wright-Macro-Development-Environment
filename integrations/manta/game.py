"""
MANTA Game — Main game class tying all systems together.
"""

import os
import sys
import time
import math
import ctypes
import urllib.parse
from typing import Optional

from .core.config import Config
from .core.engine_core import Clock, EventBus, SceneManager, Scene, ResourceManager
from .core.polyglot_bridge import (
    PolyglotBridge,
    CRendererBridge,
    BIT_TRANSFORM, BIT_VELOCITY, BIT_COLLIDER, BIT_AGENT, BIT_SPRITE,
    BIT_PERCEPTION, BIT_BEHAVIOR_STATE,
)
from .core.subsystems import (
    EventBus as GameEventBus, Event, SaveSystem, ModelLightingEvents, DebugInspector,
)
from .ecs.entity import World
from .renderer.engine import Renderer, Camera
from .physics.engine import PhysicsEngine
from .ai.engine import Pathfinder
from .cognitive.pipeline import CognitivePipeline, CognitiveState
from .cognitive.feedback_loop import CognitiveFeedbackBridge, ModelCognitiveState
from .npc.npc_system import NPCSystem
from .world.levels import DungeonGenerator, Level, TILES
from .security.tensa import TENSA
from .input.handler import InputHandler

# ── NEW: Compiled systems wiring ──
from .perception import PerceptionPipeline, PerceptionFrame

try:
    from manta_bridge import is_loaded as manta_bridge_loaded
except ImportError:
    def manta_bridge_loaded(): return False

# Network endpoints, overridable per deployment.
# MANTA_GATEWAY_URL points at the Manta-Ray Go telemetry gateway;
# MANTA_GO_URL points at the undisclosed proprietary model's Go-side HTTP services
# (the governance proxy that owns /tts_sync).
MANTA_GATEWAY_URL = os.environ.get("MANTA_GATEWAY_URL", "http://127.0.0.1:8794")
MANTA_GO_URL = os.environ.get("MANTA_GO_URL", "http://127.0.0.1:8766")


class Game:
    """
    MANTA main game class.
    Orchestrates all subsystems.
    """

    def __init__(self, config: Config = None):
        self.config = config or Config()
        self.running = False

        # Core systems
        self.clock = Clock()
        self.events = EventBus()
        self.scenes = SceneManager()
        self.resources = ResourceManager()

        # Game systems
        self.world = World(cell_size=self.config.physics.cell_size)
        self.renderer = Renderer(
            width=self.config.renderer.width,
            height=self.config.renderer.height,
        )
        self.physics = PhysicsEngine(
            gravity=self.config.physics.gravity,
            cell_size=self.config.physics.cell_size,
        )
        self.npc_system = NPCSystem()
        self.tensa = TENSA()
        self.input = InputHandler()

        # Cognitive
        self.cognitive = None
        if self.config.cognitive.enabled:
            self.cognitive = CognitivePipeline(
                db_path=self.config.cognitive.db_path
            )

        # the undisclosed proprietary model ↔ Manta feedback loop
        self.feedback_bridge = None
        if self.config.cognitive.enabled:
            self.feedback_bridge = CognitiveFeedbackBridge(
                model_db=self.config.cognitive.db_path,
                npc_scoring=self.npc_system.scoring,
            )

        # Engine subsystems
        self.event_bus = GameEventBus()
        self.save_system = SaveSystem()
        self.lighting_events = ModelLightingEvents(self.event_bus)
        self.debug = DebugInspector()

        # Rust pipeline (load distributor + data propagation)
        self.pipeline = None
        self.pipeline_lib = None
        self.perception = PerceptionPipeline()

        # Polyglot bridge (compiled libs primary) — FULL bridge
        self._init_polyglot()

        # Game state
        self.current_level: Level = None
        self.player = None
        self.tick_count = 0
        self.cognitive_state = CognitiveState()
        self._cognitive_timer = 0.0
        self._pipeline_facts = 0
        self._pipeline_pressure = 0.0
        self._pipeline_scale = 1.0

    def start(self):
        """Start the game."""
        self.running = True
        self.clock.start()

        # Build initial level
        self._build_level()

        # Connect the undisclosed proprietary model feedback bridge
        if self.feedback_bridge and not self.feedback_bridge.connected:
            if self.feedback_bridge.connect():
                print(f"  the undisclosed proprietary model feedback bridge: CONNECTED")
            else:
                print(f"  the undisclosed proprietary model feedback bridge: OFFLINE (DB not found)")

        # Initialize polyglot bridge (already done in __init__)

        # Register event handlers
        self._register_events()

        print("=" * 70)
        print("  MANTA — The Real World Perception/Gaming Engine")
        print("  the undisclosed proprietary model's Imagination Space")
        print("=" * 70)

        if self.cognitive and self.cognitive.connected:
            mem_count = self.cognitive.ncc.get_memory_count()
            conn_count = self.cognitive.ncc.get_connection_count()
            print(f"  the undisclosed proprietary model connected: {mem_count} memories, {conn_count} connections")
        else:
            print("  Cognitive pipeline: OFFLINE")

        print("  Controls: WASD=move Q/E=turn F=interact X=quit")
        print("=" * 70)

        # Clear screen
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()

        try:
            self._game_loop()
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def _build_level(self):
        """Generate dungeon and populate world."""
        gen = DungeonGenerator(seed=None, width=64, height=64)
        gen.generate(min_rooms=8, max_rooms=14)

        self.current_level = Level.from_dungeon(gen, name="dungeon_1")
        entities = self.current_level.populate_world(self.world)

        # Seed polyglot physics if available (Julia + Fortran)
        if self.use_julia_physics:
            bodies = gen.to_physics_bodies()
            for b in bodies:
                half_size = b.get("half_size", [b.get("radius", 0.05)] * 3)
                self.polyglot.julia.add_body(
                    id=b["id"], x=b["x"], y=b["y"], z=b.get("z", 0),
                    mass=b["mass"], shape=b["shape"],
                    radius=b.get("radius", 0.05),
                    half_size=half_size,
                    restitution=b.get("restitution", 0.3),
                    friction=b.get("friction", 0.5)
                )
            print(f"  Julia physics seeded with {len(bodies)} bodies")

        # Seed Rust ECS with entities from world
        if self.use_rust_ecs:
            entity_count = 0
            for entity in self.world.entities.values():
                if not entity.active:
                    continue
                bits = 0
                if entity.has("transform"):
                    bits |= BIT_TRANSFORM
                if entity.has("velocity"):
                    bits |= BIT_VELOCITY
                if entity.has("collider"):
                    bits |= BIT_COLLIDER
                if entity.has("agent"):
                    bits |= BIT_AGENT
                if entity.has("sprite"):
                    bits |= BIT_SPRITE
                if bits > 0:
                    tag_hash = hash(entity.tag) if entity.tag else 0
                    self.polyglot.rust.create_entity(bits, tag_hash)
                    entity_count += 1
            print(f"  Rust ECS seeded with {entity_count} entities")

        # Setup player and camera
        entities = {"player": self.player}
        self._setup_player_and_camera(entities)

    def _init_polyglot(self):
        """Initialize FULL polyglot bridge (Rust ECS + Julia Physics + C Renderer + Go Gateway)."""
        gateway = urllib.parse.urlparse(MANTA_GATEWAY_URL)
        cfg = {
            "ecs_cell_size": self.config.physics.cell_size,
            "ecs_grid_size": 32,
            "physics_gravity": self.config.physics.gravity,
            "physics_cell_size": self.config.physics.cell_size,
            "physics_grid_size": 32,
            "render_width": self.config.renderer.width,
            "render_height": self.config.renderer.height,
            "go_host": gateway.hostname or "127.0.0.1",
            "go_port": gateway.port or 8794,
        }
        self.polyglot = PolyglotBridge(cfg)

        # Track which backends are available
        self.use_rust_ecs = self.polyglot.rust.available
        self.use_julia_physics = self.polyglot.julia.available
        self.use_c_renderer = self.polyglot.c_renderer.available

        # Summary
        summary = self.polyglot.summary()
        print(f"  Polyglot backends:")
        print(f"    Rust ECS:      {'ON' if summary['rust_ecs'] else 'OFF (using Python ECS)'}")
        print(f"    Julia Physics: {'ON' if summary['julia_physics'] else 'OFF (using Python physics)'}")
        print(f"    C Renderer:    {'ON' if summary['c_renderer'] else 'OFF (using Python renderer)'}")
        print(f"    SDL2 Renderer: {'ON' if summary['sdl2_renderer'] else 'OFF'}")
        print(f"    SDL2 Audio:    {'ON' if summary['sdl2_audio'] else 'OFF'}")
        print(f"    Go Gateway:    {'ON' if summary['go_gateway'] else 'OFF (telemetry disabled)'}")
        print(f"    Fortran:       {'ON (via Julia)' if summary['fortran_via_julia'] else 'OFF'}")

        # ── NEW: Wire Rust pipeline ──
        self._init_pipeline()

    def _init_pipeline(self):
        """Initialize Rust load distributor pipeline."""
        lib_path = os.path.join(os.path.dirname(__file__), 'rust', 'target', 'release', 'libmanta_ecs.so')
        if not os.path.exists(lib_path):
            return

        self.pipeline_lib = ctypes.CDLL(os.path.realpath(lib_path))

        # Pipeline FFI
        self.pipeline_lib.manta_pipeline_new.argtypes = [ctypes.c_uint, ctypes.c_double]
        self.pipeline_lib.manta_pipeline_new.restype = ctypes.c_void_p
        self.pipeline_lib.manta_pipeline_add_entity.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64,
            ctypes.c_float, ctypes.c_float, ctypes.c_uint,
        ]
        self.pipeline_lib.manta_pipeline_run.argtypes = [ctypes.c_void_p, ctypes.c_double, ctypes.c_float]
        self.pipeline_lib.manta_pipeline_run.restype = ctypes.c_uint
        self.pipeline_lib.manta_pipeline_stats.argtypes = [ctypes.c_void_p]*5
        self.pipeline_lib.manta_pipeline_get_positions.argtypes = [ctypes.c_void_p]*5

        self.pipeline = self.pipeline_lib.manta_pipeline_new(500, 30.0)

    def _run_polyglot_render(self) -> Optional[str]:
        """Render using C terminal renderer bridge."""
        if not self.use_c_renderer or not self.polyglot:
            return None

        c_renderer = self.polyglot.c_renderer
        handle = c_renderer._handle
        if not handle:
            return None

        # Apply the undisclosed proprietary model lighting/events to world
        self.lighting_events.apply_from_world(self.world)

        # Clear renderer
        lighting = self.lighting_events.get_current_lighting()
        bg_r = int(10 * lighting.ambient)
        bg_g = int(10 * lighting.ambient)
        bg_b = int(20 * lighting.ambient)
        c_renderer.clear(handle, bg_r, bg_g, bg_b)

        # Render entities
        for entity in self.world.entities.values():
            if not entity.active:
                continue
            transform = entity.get("transform")
            sprite = entity.get("sprite")
            if not transform:
                continue

            x = max(0.0, min(1.0, transform.x / 64.0))
            y = max(0.0, min(1.0, transform.y / 64.0))

            char = sprite.char if sprite else "."
            rgb = self._color_to_rgb(sprite.color if sprite else "white")
            etype = 0 if entity.has("agent") else (1 if entity.has("collider") else 2)

            c_renderer.add_entity(
                handle, entity.id, x, y, transform.z,
                char, rgb[0], rgb[1], rgb[2], etype
            )

        c_renderer.detect_connections(handle, 0.15)
        return c_renderer.to_ascii(handle)

    def _render_sdl2_frame(self):
        """Render a frame using SDL2 graphical backend — dungeon + entities."""
        if not self.polyglot or not self.polyglot.sdl2_renderer.available:
            return

        sdl2 = self.polyglot.sdl2_renderer

        # Clear entities from previous frame
        sdl2.clear_entities()
        sdl2.clear_lights()

        # Apply the undisclosed proprietary model lighting
        self.lighting_events.apply_from_world(self.world)
        lighting = self.lighting_events.get_current_lighting()

        # Background — dark but visible
        sdl2.set_background(20, 20, 35)
        sdl2.set_ambient(max(0.3, lighting.ambient))

        # Camera: center the 64x64 dungeon in the 800x600 window
        # At zoom=10, the full 64-unit dungeon = 640px (fits in 800x600)
        cam_zoom = 10.0

        if self.player and self.player.has("transform"):
            pt = self.player.get("transform")
            # Center camera on player
            cam_x = pt.x - (sdl2.width / cam_zoom) / 2
            cam_y = pt.y - (sdl2.height / cam_zoom) / 2
        else:
            # Center on dungeon center (32, 32)
            cam_x = 32.0 - (sdl2.width / cam_zoom) / 2
            cam_y = 32.0 - (sdl2.height / cam_zoom) / 2

        sdl2.set_camera(cam_x, cam_y, cam_zoom)

        # Viewport culling: only render tiles/entities visible on screen
        vl = cam_x - 1
        vr = cam_x + (sdl2.width / cam_zoom) + 1
        vt = cam_y - 1
        vb = cam_y + (sdl2.height / cam_zoom) + 1

        # ── Render walkable tilemap (floor, corridor, door, start) ──
        # Walls are implicit as the dark background
        tile_colors = {
            ".": (140, 140, 160),  # floor — medium gray
            "=": (160, 130, 80),   # corridor — warm brown
            "+": (200, 160, 60),   # door — gold
            "S": (80, 200, 80),    # start — green
        }
        if hasattr(self, 'current_level') and self.current_level:
            tilemap = self.current_level.tilemap
            y_start = max(0, int(vt))
            y_end = min(tilemap.height, int(vb) + 1)
            x_start = max(0, int(vl))
            x_end = min(tilemap.width, int(vr) + 1)
            for y in range(y_start, y_end):
                for x in range(x_start, x_end):
                    tile = tilemap.get_tile(x, y)
                    if tile in tile_colors:
                        r, g, b = tile_colors[tile]
                        sdl2.add_rect_entity(
                            100000 + x * 1000 + y,
                            x + 0.5, y + 0.5, 0,
                            r, g, b, 255,
                            3, 1.0, 1.0, 0,
                        )

        # ── Render world entities (player, NPCs, crystals) ──
        entity_count = 0
        for entity in self.world.entities.values():
            if not entity.active:
                continue
            transform = entity.get("transform")
            if not transform:
                continue

            # Cull off-screen entities
            if not (vl <= transform.x <= vr and vt <= transform.y <= vb):
                continue

            is_player = entity.tag == "player"
            is_npc = entity.has("agent")
            is_crystal = entity.tag == "memory_crystal"

            if is_player:
                sdl2.add_entity(entity.id, transform.x, transform.y, transform.z,
                    0, 255, 255, 255, 0, 0.7, transform.rotation)
            elif is_npc:
                sdl2.add_entity(entity.id, transform.x, transform.y, transform.z,
                    255, 255, 0, 255, 0, 0.5, transform.rotation)
            elif is_crystal:
                sdl2.add_entity(entity.id, transform.x, transform.y, transform.z,
                    200, 0, 255, 255, 0, 0.4, transform.rotation)

            entity_count += 1
            if entity_count > 500:
                break

        # ── Render lights ──
        for light in self.renderer.lighting.lights:
            r, g, b = self._color_to_rgb(light.color)
            sdl2.add_light(light.x, light.y, light.radius,
                r, g, b, light.intensity, light.flicker)

        # Render + present
        sdl2.render()
        sdl2.present()

    @staticmethod
    def _color_to_rgb(color_name: str) -> tuple:
        colors = {
            "white": (255, 255, 255), "red": (255, 0, 0), "green": (0, 255, 0),
            "yellow": (255, 255, 0), "blue": (0, 0, 255), "magenta": (255, 0, 255),
            "cyan": (0, 255, 255), "gray": (128, 128, 128), "black": (0, 0, 0),
            "orange": (255, 165, 0),
        }
        return colors.get(color_name, (255, 255, 255))

    def _setup_player_and_camera(self, entities: dict):
        self.player = entities.get("player")

        # Set up camera to follow player
        if self.player:
            self.renderer.camera.follow(self.player, smoothness=0.08)
            self.renderer.camera.set_bounds(0, 0, 64, 64)

        # Set up renderer tile data
        tile_data = self.current_level.tilemap.to_tile_data()
        self.renderer.set_tile_data(tile_data)

        # Add lights from level
        for light_data in self.current_level.lights:
            self.renderer.lighting.add_light(
                x=light_data["x"], y=light_data["y"],
                radius=light_data["radius"], intensity=light_data["intensity"],
                color=light_data.get("color", "white"),
                flicker=light_data.get("flicker", 0.0),
            )

        # Set up physics collision callbacks
        self.physics.on_collision("player", "memory_crystal", self._on_crystal_pickup)
        self.physics.on_collision("player", "npc_guardian", self._on_npc_proximity)

        # Update pathfinder
        self.npc_system.pathfinder.set_from_world(self.world)

    def _register_events(self):
        """Register game event handlers."""
        self.events.on("quit", lambda d: self._request_stop())

    def _game_loop(self):
        """Main game loop — compiled libs PRIMARY, Python fallback."""
        target_frame_time = 1.0 / self.config.window.fps_cap

        # Determine which renderers are active
        use_sdl2 = self.use_c_renderer and self.polyglot.sdl2_renderer.available
        use_terminal = self.use_c_renderer and not use_sdl2

        while self.running:
            frame_start = time.perf_counter()

            delta = self.clock.tick()
            self.tick_count += 1

            # Input
            input_state = self.input.poll()
            self._process_input(input_state, delta)

            # Physics — Julia + Fortran PRIMARY, Python fallback
            if self.use_julia_physics:
                self.polyglot.julia.step(delta)
                self._sync_physics_positions()
            else:
                self.physics.step(self.world, delta)

            # Rust ECS integration
            if self.use_rust_ecs:
                self.polyglot.rust.integrate(delta)

            # Cognitive pipeline
            self._cognitive_timer += delta
            cognitive_interval = 1.0 / self.config.cognitive.cognitive_rate
            if self._cognitive_timer >= cognitive_interval and self.cognitive and self.cognitive.connected:
                self.cognitive_state = self.cognitive.cycle(self.world, self.tick_count)
                self._cognitive_timer = 0.0
                for key, score in self.cognitive.state.behavior_scores.items():
                    entity_id = int(key.split(":")[0]) if ":" in key else 0
                    self.tensa.detect_anomaly(entity_id, score)

            # NPC cognitive system
            self.npc_system.update(self.world, delta, self.tick_count)

            # Rust pipeline
            if self.pipeline:
                frame_elapsed = time.perf_counter() - frame_start
                self._run_pipeline_cycle(frame_elapsed)

            # Perception → NCC facts
            if self.tick_count % 10 == 0:
                self._run_perception_cycle()
                # Drain hot-path inbox every 10 ticks
                if self.feedback_bridge and manta_bridge_loaded():
                    self.feedback_bridge.flush_hot_to_model()

            # the undisclosed proprietary model feedback loop
            if self.feedback_bridge and self.feedback_bridge.connected and self.tick_count % 5 == 0:
                self._run_feedback_cycle()

            # Particles
            self.renderer.particles.update(delta)

            # Security
            if self.config.security.enabled:
                self.tensa.check_integrity(self.world)

            # ── RENDER: SDL2 PRIMARY, then terminal, then Python ──
            if use_sdl2:
                self._render_sdl2_frame()
                # Check if SDL2 window was closed (ESC or X button)
                if not self.polyglot.sdl2_renderer.is_running:
                    self.running = False
                frame_elapsed = time.perf_counter() - frame_start
                self.debug.record_tick(self.tick_count, frame_elapsed)
            elif use_terminal:
                polyglot_frame = self._run_polyglot_render()
                if polyglot_frame:
                    sys.stdout.write("\033[H")
                    sys.stdout.write(polyglot_frame)
                    sys.stdout.flush()
                frame_elapsed = time.perf_counter() - frame_start
                self.debug.record_tick(self.tick_count, frame_elapsed)
            else:
                # Python renderer fallback
                self.renderer.render(self.world)
                self._render_hud()
                output = self.renderer.output()
                sys.stdout.write("\033[H")
                sys.stdout.write(output)
                sys.stdout.flush()
                frame_elapsed = time.perf_counter() - frame_start
                self.debug.record_tick(self.tick_count, frame_elapsed)

            # Flush queued events
            self.event_bus.flush()

            # Frame timing
            frame_elapsed = time.perf_counter() - frame_start
            if self.tick_count % 100 == 0:
                perf = self.debug.get_performance()
                self.event_bus.emit("debug_stats", {
                    "perf": perf,
                    "lighting": self.lighting_events.get_stats(),
                    "entities": self.world.count(),
                })

            sleep_time = target_frame_time - frame_elapsed
            if sleep_time > 0:
                time.sleep(sleep_time)

    def _process_input(self, input_state, delta: float):
        """Process player input."""
        if not self.player or not self.player.has("transform"):
            return

        transform = self.player.get("transform")
        velocity = self.player.get("velocity")

        speed = 3.0
        move_x = 0.0
        move_y = 0.0

        if input_state.up:
            move_x += math.cos(transform.rotation) * speed
            move_y += math.sin(transform.rotation) * speed
        if input_state.down:
            move_x -= math.cos(transform.rotation) * speed
            move_y -= math.sin(transform.rotation) * speed
        if input_state.left:
            move_x += math.cos(transform.rotation - math.pi/2) * speed
            move_y += math.sin(transform.rotation - math.pi/2) * speed
        if input_state.right:
            move_x += math.cos(transform.rotation + math.pi/2) * speed
            move_y += math.sin(transform.rotation + math.pi/2) * speed

        if input_state.turn_left:
            transform.rotation -= 3.0 * delta
        if input_state.turn_right:
            transform.rotation += 3.0 * delta

        if move_x != 0 or move_y != 0:
            velocity.vx = move_x
            velocity.vy = move_y
        elif not input_state.up and not input_state.down and not input_state.left and not input_state.right:
            velocity.vx *= 0.8
            velocity.vy *= 0.8

        if input_state.quit:
            self._request_stop()

    def _render_hud(self):
        """Render HUD overlay on framebuffer."""
        fb = self.renderer.fb

        # Stats line at top
        stats = (
            f" MANTA | Tick:{self.tick_count} | "
            f"NPCs:{len(self.world.query('transform', 'agent'))} | "
            f"FPS:{self.clock.current_fps:.0f} | "
            f"Pipeline: p={self._pipeline_pressure:.2f} s={self._pipeline_scale:.2f} | "
            f"Facts:{self._pipeline_facts}"
        )
        if self.cognitive and self.cognitive.connected:
            stats += f" | Memories:{self.cognitive.ncc.get_memory_count()}"

        # Draw stats background
        for x in range(min(len(stats), fb.width)):
            if 0 < x < fb.width:
                fb.cells[0][x].char = stats[x] if x < len(stats) else " "
                fb.cells[0][x].fg_color = "cyan"
                fb.cells[0][x].bg_color = "black"

        # Controls hint at bottom
        if fb.height > 2:
            hint = " WASD:move  Q/E:turn  X:quit "
            for x in range(len(hint)):
                if 0 <= x < fb.width and fb.height - 1 < fb.height:
                    row = fb.height - 1
                    if row < fb.height:
                        fb.cells[row][x].char = hint[x]
                        fb.cells[row][x].fg_color = "gray"
                        fb.cells[row][x].bg_color = "black"

        # NPC states
        npcs = self.world.query("transform", "agent", "behavior_state")
        if npcs and fb.height > len(npcs) + 3:
            for i, npc in enumerate(npcs):
                behavior = npc.get("behavior_state")
                agent = npc.get("agent")
                y = fb.height - 3 - i
                if y > 1 and y < fb.height - 1:
                    state_text = f"  {npc.tag}: {behavior.state} (mood:{agent.mood:.2f})"
                    for x in range(min(len(state_text), fb.width - 20)):
                        fb.cells[y][x].char = state_text[x]
                        fb.cells[y][x].fg_color = "yellow"

    def _run_feedback_cycle(self):
        """Run the undisclosed proprietary model ↔ Manta feedback cycle."""
        if not self.feedback_bridge:
            return

        # Gather NPC action outcomes from scoring engine
        npc_actions = []
        for npc_id, instance in self.npc_system.instances.items():
            outcomes = self.npc_system.scoring.outcomes.get_outcomes_for(npc_id, limit=1)
            for outcome in outcomes:
                npc_actions.append({
                    "npc_id": npc_id,
                    "action": outcome.action_type,
                    "success": outcome.success,
                    "reward": outcome.reward,
                })

        # World events (simplified)
        world_events = [{"type": "tick", "tick": self.tick_count}]

        # Derive the undisclosed proprietary model cognitive state from actual cognitive pipeline
        cognitive = ModelCognitiveState()
        if self.cognitive and self.cognitive.connected:
            cognitive.mood = self.cognitive.state.moral_alignment
            cognitive.stress = 1.0 - self.cognitive.state.action_confidence
            total_hits = sum(self.cognitive.state.ncc_cluster_hits.values())
            cognitive.curiosity = min(1.0, total_hits / 20.0)
            cognitive.social_engagement = 0.5
            cognitive.moral_alignment = self.cognitive.state.moral_alignment

        result = self.feedback_bridge.full_cycle(
            self.world, self.tick_count, npc_actions, world_events, cognitive
        )

        if self.config.cognitive.verbose and result["facts_published"] > 0:
            print(f"  [FEEDBACK] tick={self.tick_count} facts={result['facts_published']} "
                  f"spawned={result['entities_spawned']} "
                  f"mood={result['model_state'].get('mood', 0):.2f}")

    def _run_pipeline_cycle(self, frame_time_ms: float):
        """Run Rust load distributor pipeline: Perceive → Reason → Act → Learn."""
        if not self.pipeline or not self.pipeline_lib:
            return

        # Seed entities from world into pipeline (every 60 ticks to avoid overhead)
        if self.tick_count % 60 == 0:
            for entity in self.world.query("transform", "agent"):
                transform = entity.get("transform")
                behavior = entity.get("behavior_state")
                behavior_code = 0
                if behavior:
                    behavior_code = {"idle": 0, "seek": 1, "flee": 2, "patrol": 3, "wander": 4}.get(behavior.state, 4)
                self.pipeline_lib.manta_pipeline_add_entity(
                    self.pipeline, entity.id,
                    transform.x, transform.y, behavior_code,
                )

        # Run full pipeline
        dt = 0.016  # Fixed timestep for pipeline
        self._pipeline_facts = self.pipeline_lib.manta_pipeline_run(
            self.pipeline, frame_time_ms * 1000, dt,
        )

        # Get pipeline stats
        pressure = ctypes.c_double(0)
        scale = ctypes.c_double(0)
        entities = ctypes.c_size_t(0)
        percepts = ctypes.c_size_t(0)
        self.pipeline_lib.manta_pipeline_stats(
            self.pipeline, ctypes.byref(pressure), ctypes.byref(scale),
            ctypes.byref(entities), ctypes.byref(percepts),
        )
        self._pipeline_pressure = pressure.value
        self._pipeline_scale = scale.value

        # Propagate pressure to Python governance proxy (throttled to every 30 ticks to avoid HTTP overhead)
        if self.tick_count % 30 == 0:
            import urllib.request
            import urllib.error
            import json
            
            payload = json.dumps({
                "pressure": self._pipeline_pressure,
                "budget_scale": self._pipeline_scale
            }).encode('utf-8')
            
            req = urllib.request.Request(
                f"{MANTA_GO_URL}/tts_sync",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            try:
                # Use a very short timeout (0.1s) to avoid blocking the main game loop
                with urllib.request.urlopen(req, timeout=0.1) as resp:
                    pass
            except Exception:
                # Silently ignore connection errors when proxy is not running or slow
                pass

    def _run_perception_cycle(self):
        """Run Python perception pipeline → NCC facts."""
        # Get current frame from renderer if available
        if hasattr(self.renderer, 'fb') and hasattr(self.renderer.fb, 'pixels'):
            frame = self.perception.process_frame(
                fb_pixels=self.renderer.fb.pixels,
                width=self.renderer.fb.width,
                height=self.renderer.fb.height,
                entities=self._get_entity_dicts(),
                listener_pos=self._get_player_pos(),
            )
            facts = frame.to_ncc_facts()
            # Feed to the undisclosed proprietary model if connected
            if self.cognitive and self.cognitive.connected and facts:
                # NCC ingestion would happen here via cognitive pipeline
                pass

    def _get_entity_dicts(self) -> list:
        """Get entity data for perception pipeline."""
        result = []
        for entity in self.world.query("transform"):
            transform = entity.get("transform")
            velocity = entity.get("velocity")
            result.append({
                'id': entity.id,
                'x': transform.x, 'y': transform.y, 'z': transform.z,
                'screen_x': transform.x, 'screen_y': transform.y,
                'size': 0.1,
                'color': (128, 128, 128),
                'vx': velocity.vx if velocity else 0,
                'vy': velocity.vy if velocity else 0,
            })
        return result

    def _get_player_pos(self) -> tuple:
        """Get player position for listener."""
        if self.player and self.player.has("transform"):
            t = self.player.get("transform")
            return (t.x, t.y)
        return (0, 0)

    def _on_crystal_pickup(self, crystal, player, contact):
        """Player picked up a memory crystal."""
        self.tensa.audit(self.tick_count, player.id, "pickup_crystal")

        # Emit particle effect
        transform = crystal.get("transform")
        if transform:
            self.renderer.particles.emit(
                transform.x, transform.y, count=8,
                vx_range=(-2, 2), vy_range=(-2, 2),
                char="✦", color="magenta", life_range=(0.5, 1.5),
            )

        # Add player light
        self.renderer.lighting.add_light(
            transform.x, transform.y, radius=5.0,
            intensity=0.6, color="magenta", flicker=0.2,
        )

        # Remove crystal after delay
        self.world.remove_entity(crystal.id)

    def _on_npc_proximity(self, npc, player, contact):
        """Player near NPC — audit the interaction."""
        self.tensa.audit(self.tick_count, player.id, f"near_{npc.tag}")

    def _request_stop(self):
        self.running = False

    def _sync_physics_positions(self):
        """Sync Julia physics positions back to Python ECS entities."""
        if not self.use_julia_physics:
            return

        positions = self.polyglot.julia.get_positions()
        for eid, pos in positions.items():
            entity = self.world.get_entity(eid)
            if entity and entity.has("transform"):
                transform = entity.get("transform")
                # pos is typically (x, y, z) or (x, y) from Julia
                if isinstance(pos, (list, tuple)) and len(pos) >= 2:
                    transform.x = float(pos[0])
                    transform.y = float(pos[1])
                    if len(pos) >= 3:
                        transform.z = float(pos[2])
                    # Update spatial index
                    self.world.update_spatial(eid, transform.x, transform.y)

    def stop(self):
        """Stop the game."""
        self.running = False
        self.input.cleanup()

        if self.cognitive:
            self.cognitive.close()

        if self.feedback_bridge:
            self.feedback_bridge.close()

        # Close full polyglot bridge (Rust + Julia + C + Go)
        if self.polyglot:
            self.polyglot.close()

        # Auto-save on exit
        state = {
            "tick": self.tick_count,
            "level": self.current_level.name if self.current_level else "",
            "player_pos": {"x": 0, "y": 0},
        }
        if self.player and self.player.has("transform"):
            t = self.player.get("transform")
            state["player_pos"] = {"x": t.x, "y": t.y}
        self.save_system.save(0, state, {"auto_save": True})

        print("\n\n  MANTA stopped.")
        print(f"  {self.tick_count} ticks elapsed")
        print(f"  Debug: avg frame {self.debug.get_performance()['avg_ms']:.1f}ms")
        print(f"  Lighting events applied: {self.lighting_events.applied_count}")

        if self.config.security.enabled:
            status = self.tensa.get_status()
            print(f"  TENSA: {status['violations']} violations, "
                  f"{status['audit_entries']} audit entries")

        print("  🌊 MANTA — Same pipeline. Different substrate.")
