"""
MANTA Software Renderer.
Full framebuffer-based renderer with:
- Camera system (follow, free, fixed)
- Tile-based rendering with layering
- Sprite rendering (ASCII/Unicode characters)
- Particle system
- Dynamic lighting (point lights, ambient)
- Minimap
- Depth sorting
"""

import math
from dataclasses import dataclass, field
from typing import Optional

from ..ecs.entity import World, Entity


# ──────────────────────────────────────────────────────────────
# COLORS — ANSI terminal color codes
# ──────────────────────────────────────────────────────────────

COLORS = {
    "black": "\033[30m", "red": "\033[31m", "green": "\033[32m",
    "yellow": "\033[33m", "blue": "\033[34m", "magenta": "\033[35m",
    "cyan": "\033[36m", "white": "\033[37m",
    "gray": "\033[90m", "bright_red": "\033[91m", "bright_green": "\033[92m",
    "bright_yellow": "\033[93m", "bright_blue": "\033[94m",
    "bright_magenta": "\033[95m", "bright_cyan": "\033[96m",
    "bright_white": "\033[97m",
    "reset": "\033[0m", "bold": "\033[1m", "dim": "\033[2m",
}

BG_COLORS = {
    "black": "\033[40m", "red": "\033[41m", "green": "\033[42m",
    "yellow": "\033[43m", "blue": "\033[44m", "magenta": "\033[45m",
    "cyan": "\033[46m", "white": "\033[47m", "reset": "\033[49m",
}


# ──────────────────────────────────────────────────────────────
# CAMERA
# ──────────────────────────────────────────────────────────────

class Camera:
    """
    Game camera — follows entities or free-roam.
    Supports clamping to world bounds.
    """

    def __init__(self, width: int = 160, height: int = 50):
        self.x = 0.0
        self.y = 0.0
        self.width = width
        self.height = height
        self.zoom = 1.0
        self.rotation = 0.0
        self.target: Optional[Entity] = None
        self._follow_smoothness = 0.1
        self._bounds: Optional[tuple[float, float, float, float]] = None

    def follow(self, entity: Entity, smoothness: float = 0.1):
        self.target = entity
        self._follow_smoothness = smoothness

    def set_bounds(self, x1: float, y1: float, x2: float, y2: float):
        self._bounds = (x1, y1, x2, y2)

    def update(self):
        if self.target and self.target.has("transform"):
            t = self.target.get("transform")
            target_x = t.x - self.width / 2
            target_y = t.y - self.height / 2

            # Smooth follow
            self.x += (target_x - self.x) * self._follow_smoothness
            self.y += (target_y - self.y) * self._follow_smoothness

            # Clamp to bounds
            if self._bounds:
                x1, y1, x2, y2 = self._bounds
                self.x = max(x1, min(self.x, x2 - self.width))
                self.y = max(y1, min(self.y, y2 - self.height))

    def world_to_screen(self, wx: float, wy: float) -> tuple[int, int]:
        """Convert world coordinates to screen coordinates."""
        sx = int((wx - self.x) / self.zoom)
        sy = int((wy - self.y) / self.zoom)
        return (sx, sy)

    def screen_to_world(self, sx: int, sy: int) -> tuple[float, float]:
        """Convert screen coordinates to world coordinates."""
        wx = sx * self.zoom + self.x
        wy = sy * self.zoom + self.y
        return (wx, wy)

    def is_visible(self, wx: float, wy: float, padding: int = 2) -> bool:
        """Check if a world position is visible on screen."""
        sx, sy = self.world_to_screen(wx, wy)
        return (-padding <= sx < self.width + padding and
                -padding <= sy < self.height + padding)


# ──────────────────────────────────────────────────────────────
# PARTICLE SYSTEM
# ──────────────────────────────────────────────────────────────

@dataclass
class Particle:
    """Single particle for effects."""
    x: float = 0.0
    y: float = 0.0
    vx: float = 0.0
    vy: float = 0.0
    life: float = 1.0
    max_life: float = 1.0
    char: str = "*"
    color: str = "white"
    size: int = 1


class ParticleSystem:
    """Manages particles for visual effects."""

    def __init__(self, max_particles: int = 500):
        self.max_particles = max_particles
        self.particles: list[Particle] = []

    def emit(self, x: float, y: float, count: int = 1,
             vx_range: tuple = (-1, 1), vy_range: tuple = (-1, 1),
             life_range: tuple = (0.5, 2.0), char: str = "*",
             color: str = "white"):
        """Emit particles."""
        import random
        for _ in range(count):
            if len(self.particles) >= self.max_particles:
                self.particles.pop(0)

            import random
            p = Particle(
                x=x + random.uniform(-0.3, 0.3),
                y=y + random.uniform(-0.3, 0.3),
                vx=random.uniform(*vx_range),
                vy=random.uniform(*vy_range),
                life=random.uniform(*life_range),
                max_life=life_range[1],
                char=char, color=color,
            )
            self.particles.append(p)

    def update(self, delta: float):
        """Update all particles."""
        alive = []
        for p in self.particles:
            p.x += p.vx * delta
            p.y += p.vy * delta
            p.life -= delta
            if p.life > 0:
                alive.append(p)
        self.particles = alive

    def clear(self):
        self.particles.clear()


# ──────────────────────────────────────────────────────────────
# LIGHTING
# ──────────────────────────────────────────────────────────────

@dataclass
class Light:
    """Point light for dynamic lighting."""
    x: float = 0.0
    y: float = 0.0
    radius: float = 5.0
    intensity: float = 1.0
    color: str = "white"
    flicker: float = 0.0  # 0 = stable, 1 = full flicker


class LightingEngine:
    """
    Simple 2D lighting — point lights with radial falloff.
    Applied as a post-process to the framebuffer.
    """

    def __init__(self, ambient: float = 0.3):
        self.ambient = ambient
        self.lights: list[Light] = []

    def add_light(self, x: float, y: float, radius: float = 5.0,
                  intensity: float = 1.0, color: str = "white",
                  flicker: float = 0.0):
        self.lights.append(Light(x, y, radius, intensity, color, flicker))

    def clear_lights(self):
        self.lights.clear()

    def get_brightness(self, x: float, y: float) -> float:
        """Calculate total brightness at a world position."""
        brightness = self.ambient

        for light in self.lights:
            dx = x - light.x
            dy = y - light.y
            dist = math.sqrt(dx * dx + dy * dy)

            if dist < light.radius:
                # Radial falloff with optional flicker
                falloff = 1.0 - (dist / light.radius)
                falloff = falloff ** 2  # Quadratic falloff

                if light.flicker > 0:
                    import random
                    falloff *= (1.0 - light.flicker + random.uniform(0, light.flicker))

                brightness = max(brightness, falloff * light.intensity)

        return min(brightness, 1.0)


# ──────────────────────────────────────────────────────────────
# FRAMEBUFFER
# ──────────────────────────────────────────────────────────────

@dataclass
class Cell:
    """Single framebuffer cell."""
    char: str = " "
    fg_color: str = "white"
    bg_color: str = ""
    brightness: float = 1.0


class Framebuffer:
    """
    Terminal framebuffer — 2D grid of cells with color and brightness.
    """

    def __init__(self, width: int = 160, height: int = 50):
        self.width = width
        self.height = height
        self.cells: list[list[Cell]] = []
        self.clear()

    def clear(self):
        self.cells = [[Cell() for _ in range(self.width)] for _ in range(self.height)]

    def set_char(self, x: int, y: int, char: str,
                 fg_color: str = "white", bg_color: str = ""):
        if 0 <= x < self.width and 0 <= y < self.height:
            self.cells[y][x].char = char
            self.cells[y][x].fg_color = fg_color
            self.cells[y][x].bg_color = bg_color

    def to_string(self, use_colors: bool = True) -> str:
        """Render framebuffer to ANSI terminal string."""
        lines = []
        for row in self.cells:
            line = ""
            for cell in row:
                brightness = cell.brightness
                # Simple brightness simulation via character selection
                if brightness < 0.2:
                    char = " "
                elif brightness < 0.4:
                    char = "." if cell.char == " " else cell.char
                else:
                    char = cell.char

                if use_colors and cell.fg_color in COLORS:
                    line += COLORS.get(cell.fg_color, "")
                    if cell.bg_color and cell.bg_color in BG_COLORS:
                        line += BG_COLORS[cell.bg_color]
                    line += char
                    line += COLORS["reset"]
                else:
                    line += char
            lines.append(line)
        return "\n".join(lines)


# ──────────────────────────────────────────────────────────────
# RENDERER — Main renderer
# ──────────────────────────────────────────────────────────────

class Renderer:
    """
    Full software renderer.
    Renders: background → tiles → entities → particles → lighting → UI
    """

    def __init__(self, width: int = 160, height: int = 50):
        self.camera = Camera(width, height)
        self.fb = Framebuffer(width, height)
        self.particles = ParticleSystem()
        self.lighting = LightingEngine()
        self.use_colors = True
        self._tile_data: dict = {}

    def set_tile_data(self, tilemap: dict):
        """
        Set tile data: {(x, y): {"char": c, "color": c, "layer": n}}.
        """
        self._tile_data = tilemap

    def render(self, world: World):
        """Full render pass."""
        self.fb.clear()
        self.camera.update()

        # Pass 1: Tiles
        self._render_tiles()

        # Pass 2: Entities (sorted by sprite layer)
        self._render_entities(world)

        # Pass 3: Particles
        self._render_particles()

        # Pass 4: Lighting
        self._apply_lighting()

        # Pass 5: HUD overlay
        self._render_hud(world)

    def _render_tiles(self):
        """Render tilemap layers."""
        for (tx, ty), tile in self._tile_data.items():
            sx, sy = self.camera.world_to_screen(tx, ty)
            if 0 <= sx < self.fb.width and 0 <= sy < self.fb.height:
                brightness = self.lighting.get_brightness(tx, ty)
                cell = self.fb.cells[sy][sx]
                cell.char = tile.get("char", " ")
                cell.fg_color = tile.get("color", "gray")
                cell.brightness = brightness

    def _render_entities(self, world: World):
        """Render all entities with sprites, sorted by layer."""
        entities = world.query("transform", "sprite")

        # Sort by layer
        entities.sort(key=lambda e: e.get("sprite").layer)

        for entity in entities:
            transform = entity.get("transform")
            sprite = entity.get("sprite")

            if not sprite.visible:
                continue

            sx, sy = self.camera.world_to_screen(transform.x, transform.y)

            if 0 <= sx < self.fb.width and 0 <= sy < self.fb.height:
                brightness = self.lighting.get_brightness(transform.x, transform.y)
                cell = self.fb.cells[sy][sx]
                cell.char = sprite.char
                cell.fg_color = sprite.color
                cell.bg_color = sprite.bg_color
                cell.brightness = brightness

    def _render_particles(self):
        """Render active particles."""
        for p in self.particles.particles:
            if not self.camera.is_visible(p.x, p.y):
                continue
            sx, sy = self.camera.world_to_screen(p.x, p.y)
            if 0 <= sx < self.fb.width and 0 <= sy < self.fb.height:
                alpha = p.life / p.max_life
                cell = self.fb.cells[sy][sx]
                cell.char = p.char
                cell.fg_color = p.color
                cell.brightness = alpha

    def _apply_lighting(self):
        """Apply lighting as post-process."""
        if not self.lighting.lights:
            return

        for y in range(self.fb.height):
            for x in range(self.fb.width):
                wx, wy = self.camera.screen_to_world(x, y)
                brightness = self.lighting.get_brightness(wx, wy)
                self.fb.cells[y][x].brightness *= brightness

    def _render_hud(self, world: World):
        """Render HUD overlay (minimap, stats)."""
        # Minimap in bottom-right
        if self.camera.width > 40 and self.camera.height > 20:
            self._render_minimap(world)

    def _render_minimap(self, world: World):
        """Render a small minimap in the corner."""
        mm_size = 16
        mm_x = self.fb.width - mm_size - 2
        mm_y = self.fb.height - mm_size - 2

        # Draw border
        for x in range(mm_x - 1, mm_x + mm_size + 1):
            if 0 <= x < self.fb.width:
                if 0 <= mm_y - 1 < self.fb.height:
                    self.fb.cells[mm_y - 1][x].char = "─"
                    self.fb.cells[mm_y - 1][x].fg_color = "gray"
                if 0 <= mm_y + mm_size < self.fb.height:
                    self.fb.cells[mm_y + mm_size][x].char = "─"
                    self.fb.cells[mm_y + mm_size][x].fg_color = "gray"

        for y in range(mm_y, mm_y + mm_size):
            if 0 <= y < self.fb.height:
                if 0 <= mm_x - 1 < self.fb.width:
                    self.fb.cells[y][mm_x - 1].char = "│"
                    self.fb.cells[y][mm_x - 1].fg_color = "gray"
                if 0 <= mm_x + mm_size < self.fb.width:
                    self.fb.cells[y][mm_x + mm_size].char = "│"
                    self.fb.cells[y][mm_x + mm_size].fg_color = "gray"

        # Plot entities on minimap
        scale_x = mm_size / max(self.camera.width, 1)
        scale_y = mm_size / max(self.camera.height, 1)

        for entity in world.query("transform"):
            t = entity.get("transform")
            rx = int((t.x - self.camera.x) * scale_x) + mm_x
            ry = int((t.y - self.camera.y) * scale_y) + mm_y

            if mm_x <= rx < mm_x + mm_size and mm_y <= ry < mm_y + mm_size:
                color = "green" if entity.has("agent") else "white"
                if entity.tag == "player":
                    color = "cyan"
                self.fb.cells[ry][rx].char = "●"
                self.fb.cells[ry][rx].fg_color = color

    def output(self) -> str:
        """Get the rendered frame as a string."""
        return self.fb.to_string(use_colors=self.use_colors)
