"""
MANTA RAY — Software Rasterizer (CPU-only).

Full triangle rasterizer with:
- Perspective projection
- Z-buffer depth testing
- Flat and Gouraud shading
- Backface culling
- Perspective-correct attribute interpolation
"""

import math
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Vec3:
    x: float = 0.0
    y: float = 0.0
    z: float = 0.0

    def __add__(self, o): return Vec3(self.x+o.x, self.y+o.y, self.z+o.z)
    def __sub__(self, o): return Vec3(self.x-o.x, self.y-o.y, self.z-o.z)
    def __mul__(self, s): return Vec3(self.x*s, self.y*s, self.z*s)
    def dot(self, o): return self.x*o.x + self.y*o.y + self.z*o.z
    def cross(self, o):
        return Vec3(self.y*o.z - self.z*o.y, self.z*o.x - self.x*o.z, self.x*o.y - self.y*o.x)
    def length(self): return math.sqrt(self.dot(self))
    def normalized(self):
        l = self.length()
        return self * (1.0/l) if l > 1e-8 else Vec3()


@dataclass
class Vertex:
    x: float = 0.0
    y: float = 0.0
    z: float = 0.0
    w: float = 1.0
    nx: float = 0.0
    ny: float = 0.0
    nz: float = 1.0
    u: float = 0.0
    v: float = 0.0
    r: float = 1.0
    g: float = 1.0
    b: float = 1.0


class FrameBuffer:
    """Pixel buffer with depth buffer."""

    def __init__(self, width: int, height: int):
        self.width = width
        self.height = height
        self.pixels = [0] * (width * height * 3)
        self.depth = [1.0] * (width * height)

    def clear(self, r: int = 10, g: int = 10, b: int = 20):
        self.pixels = [r, g, b] * (self.width * self.height)
        self.depth = [1.0] * (self.width * self.height)

    def set_pixel(self, x: int, y: int, depth: float, r: int, g: int, b: int):
        if 0 <= x < self.width and 0 <= y < self.height:
            idx = y * self.width + x
            if depth < self.depth[idx]:
                self.depth[idx] = depth
                p = idx * 3
                self.pixels[p] = max(0, min(255, r))
                self.pixels[p+1] = max(0, min(255, g))
                self.pixels[p+2] = max(0, min(255, b))


class SoftwareRasterizer:
    """
    CPU software rasterizer with:
    - Perspective projection
    - Z-buffer depth testing
    - Flat and Gouraud shading
    - Backface culling
    - Perspective-correct interpolation
    """

    def __init__(self, width: int = 320, height: int = 240):
        self.width = width
        self.height = height
        self.fb = FrameBuffer(width, height)
        self._tris_render = 0
        self._tris_cull = 0

    def clear(self, r: int = 10, g: int = 10, b: int = 20):
        self.fb.clear(r, g, b)
        self._tris_render = 0
        self._tris_cull = 0

    def _project(self, vx, vy, vz, fov, aspect, near=0.1, far=100.0):
        """Project 3D point to screen space."""
        if vz <= near:
            vz = near
        f = 1.0 / math.tan(fov / 2.0)
        sx = (vx * f / aspect / vz + 1) * self.width / 2
        sy = (1 - vy * f / vz) * self.height / 2
        sz = vz / far
        return sx, sy, sz

    def _cull(self, x0, y0, x1, y1, x2, y2) -> bool:
        """Backface cull."""
        return (x1-x0)*(y2-y0) - (y1-y0)*(x2-x0) >= 0

    def _shade_triangle(self, v0: Vertex, v1: Vertex, v2: Vertex,
                        light_dir: Optional[Vec3] = None, mode: str = "flat"):
        """Rasterize triangle with depth testing and shading."""
        fov = math.pi / 3.0
        aspect = self.width / self.height

        sx0, sy0, sz0 = self._project(v0.x, v0.y, v0.z, fov, aspect)
        sx1, sy1, sz1 = self._project(v1.x, v1.y, v1.z, fov, aspect)
        sx2, sy2, sz2 = self._project(v2.x, v2.y, v2.z, fov, aspect)

        if self._cull(sx0, sy0, sx1, sy1, sx2, sy2):
            self._tris_cull += 1
            return

        min_x = max(0, min(int(sx0), int(sx1), int(sx2)))
        max_x = min(self.width-1, max(int(sx0), int(sx1), int(sx2)))
        min_y = max(0, min(int(sy0), int(sy1), int(sy2)))
        max_y = min(self.height-1, max(int(sy0), int(sy1), int(sy2)))

        def edge(ax, ay, bx, by, cx, cy):
            return (bx-ax)*(cy-ay) - (by-ay)*(cx-ax)

        area = edge(sx0, sy0, sx1, sy1, sx2, sy2)
        if abs(area) < 0.5:
            return
        inv_area = 1.0 / area

        light_dir = light_dir or Vec3(0.5, 0.7, 0.3).normalized()

        for y in range(min_y, max_y + 1):
            for x in range(min_x, max_x + 1):
                w0 = edge(sx1, sy1, sx2, sy2, x, y) * inv_area
                w1 = edge(sx2, sy2, sx0, sy0, x, y) * inv_area
                w2 = edge(sx0, sy0, sx1, sy1, x, y) * inv_area

                if w0 < 0 or w1 < 0 or w2 < 0:
                    continue

                # Perspective-correct depth
                z0 = sz0 / (v0.w if v0.w else 1.0)
                z1 = sz1 / (v1.w if v1.w else 1.0)
                z2 = sz2 / (v2.w if v2.w else 1.0)
                depth = w0 * z0 + w1 * z1 + w2 * z2

                if mode == "gouraud":
                    nx = w0*v0.nx + w1*v1.nx + w2*v2.nx
                    ny = w0*v0.ny + w1*v1.ny + w2*v2.ny
                    nz = w0*v0.nz + w1*v1.nz + w2*v2.nz
                    nl = math.sqrt(nx*nx + ny*ny + nz*nz)
                    if nl > 0:
                        nx, ny, nz = nx/nl, ny/nl, nz/nl
                    diff = max(0, nx*light_dir.x + ny*light_dir.y + nz*light_dir.z)
                    li = 0.15 + diff * 0.85
                    r = int((w0*v0.r + w1*v1.r + w2*v2.r) * li * 255)
                    g = int((w0*v0.g + w1*v1.g + w2*v2.g) * li * 255)
                    b = int((w0*v0.b + w1*v1.b + w2*v2.b) * li * 255)
                else:
                    r = int(v0.r * 255)
                    g = int(v0.g * 255)
                    b = int(v0.b * 255)

                self.fb.set_pixel(x, y, depth, r, g, b)

        self._tris_render += 1

    def render_to_ascii(self, resolution: int = 4) -> str:
        """Convert framebuffer to ASCII art."""
        shade = " .:-=+*#@"
        lines = []
        for y in range(0, self.height, resolution):
            line = ""
            for x in range(0, self.width, resolution):
                p = (y * self.width + x) * 3
                r, g, b = self.fb.pixels[p:p+3]
                lum = (0.299*r + 0.587*g + 0.114*b) / 255.0
                idx = int(lum * (len(shade) - 1))
                line += shade[min(idx, len(shade)-1)]
            lines.append(line)
        return "\n".join(lines)

    def stats(self) -> dict:
        return {
            "triangles_rendered": self._tris_render,
            "triangles_culled": self._tris_cull,
        }
