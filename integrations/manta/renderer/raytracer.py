"""
MANTA RAY — CPU Ray Tracer.

Simple CPU ray tracer for 3D perception training.
Not for pretty pictures — for the undisclosed proprietary model to learn spatial relationships,
depth perception, occlusion, and material properties.
"""

import math
from dataclasses import dataclass, field
from typing import Optional, Callable


# ──────────────────────────────────────────────────────────────
# VECTOR MATH
# ──────────────────────────────────────────────────────────────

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
        return Vec3(self.y*o.z - self.z*o.y,
                    self.z*o.x - self.x*o.z,
                    self.x*o.y - self.y*o.x)
    def length(self): return math.sqrt(self.x**2 + self.y**2 + self.z**2)
    def normalized(self):
        l = self.length()
        if l < 1e-10: return Vec3()
        return self * (1.0 / l)


# ──────────────────────────────────────────────────────────────
# RAY
# ──────────────────────────────────────────────────────────────

@dataclass
class Ray:
    origin: Vec3 = field(default_factory=Vec3)
    direction: Vec3 = field(default_factory=Vec3)


# ──────────────────────────────────────────────────────────────
# HIT RECORD
# ──────────────────────────────────────────────────────────────

@dataclass
class HitRecord:
    t: float = float('inf')
    point: Vec3 = field(default_factory=Vec3)
    normal: Vec3 = field(default_factory=Vec3)
    color: tuple = (128, 128, 128)
    material: str = "diffuse"
    object_id: str = ""


# ──────────────────────────────────────────────────────────────
# PRIMITIVES
# ──────────────────────────────────────────────────────────────

class Sphere:
    """Ray-traceable sphere."""

    def __init__(self, center: Vec3, radius: float,
                 color: tuple = (200, 100, 100), material: str = "diffuse",
                 object_id: str = ""):
        self.center = center
        self.radius = radius
        self.color = color
        self.material = material
        self.object_id = object_id

    def hit(self, ray: Ray, t_min: float, t_max: float) -> Optional[HitRecord]:
        oc = ray.origin - self.center
        a = ray.direction.dot(ray.direction)
        b = oc.dot(ray.direction)
        c = oc.dot(oc) - self.radius * self.radius
        discriminant = b*b - a*c

        if discriminant < 0:
            return None

        sqrt_disc = math.sqrt(discriminant)
        t = (-b - sqrt_disc) / a

        if t < t_min or t > t_max:
            t = (-b + sqrt_disc) / a
            if t < t_min or t > t_max:
                return None

        rec = HitRecord()
        rec.t = t
        rec.point = ray.origin + ray.direction * t
        rec.normal = (rec.point - self.center).normalized()
        rec.color = self.color
        rec.material = self.material
        rec.object_id = self.object_id
        return rec


class Plane:
    """Ray-traceable infinite plane."""

    def __init__(self, point: Vec3, normal: Vec3,
                 color: tuple = (80, 80, 100), material: str = "diffuse",
                 object_id: str = "ground"):
        self.point = point
        self.normal = normal.normalized()
        self.color = color
        self.material = material
        self.object_id = object_id

    def hit(self, ray: Ray, t_min: float, t_max: float) -> Optional[HitRecord]:
        denom = self.normal.dot(ray.direction)
        if abs(denom) < 1e-10:
            return None
        t = (self.point - ray.origin).dot(self.normal) / denom
        if t < t_min or t > t_max:
            return None

        rec = HitRecord()
        rec.t = t
        rec.point = ray.origin + ray.direction * t
        rec.normal = self.normal
        # Checkerboard pattern
        px, pz = rec.point.x, rec.point.z
        checker = 1.0 if (int(px) + int(pz)) % 2 == 0 else 0.7
        rec.color = tuple(int(c * checker) for c in self.color)
        rec.material = self.material
        rec.object_id = self.object_id
        return rec


# ──────────────────────────────────────────────────────────────
# LIGHT
# ──────────────────────────────────────────────────────────────

@dataclass
class Light:
    position: Vec3 = field(default_factory=lambda: Vec3(5, 10, 5))
    color: tuple = (255, 255, 255)
    intensity: float = 1.0


# ──────────────────────────────────────────────────────────────
# RAY TRACER
# ──────────────────────────────────────────────────────────────

class RayTracer:
    """
    CPU ray tracer for perceptual training.
    Not photorealistic — designed to give the undisclosed proprietary model spatial understanding.
    """

    def __init__(self, width: int = 160, height: int = 120,
                 max_depth: int = 2, samples: int = 1):
        self.width = width
        self.height = height
        self.max_depth = max_depth
        self.samples = samples  # Samples per pixel for anti-aliasing
        self._objects: list = []
        self._lights: list = [Light()]
        self._camera_origin = Vec3(0, 2, 5)
        self._camera_target = Vec3(0, 0, 0)
        self._fov = math.pi / 4  # 45 degrees
        self._rays_cast = 0
        self._hits = 0

    def add_object(self, obj):
        self._objects.append(obj)

    def add_light(self, light: Light):
        self._lights.append(light)

    def set_camera(self, origin: Vec3, target: Vec3, fov: float = None):
        self._camera_origin = origin
        self._camera_target = target
        if fov:
            self._fov = fov

    def clear(self):
        self._objects.clear()
        self._rays_cast = 0
        self._hits = 0

    def _get_ray(self, x: int, y: int) -> Ray:
        """Generate ray through pixel."""
        aspect = self.width / self.height
        focal_length = 1.0 / math.tan(self._fov / 2)

        # Camera basis
        w = (self._camera_origin - self._camera_target).normalized()
        u = Vec3(0, 1, 0).cross(w).normalized()
        v = w.cross(u)

        # Pixel direction
        px = (2.0 * (x + 0.5) / self.width - 1.0) / (aspect * focal_length)
        py = (1.0 - 2.0 * (y + 0.5) / self.height) / focal_length

        direction = (u * px + v * py + w * -1.0).normalized()
        return Ray(origin=self._camera_origin, direction=direction)

    def _trace(self, ray: Ray, depth: int) -> tuple:
        """Trace ray through scene, return RGB."""
        self._rays_cast += 1

        if depth >= self.max_depth:
            return (0, 0, 0)

        # Find closest hit
        closest_t = float('inf')
        closest_rec = None

        for obj in self._objects:
            rec = obj.hit(ray, 0.001, 1000.0)
            if rec and rec.t < closest_t:
                closest_t = rec.t
                closest_rec = rec

        if closest_rec is None:
            # Sky gradient
            t = 0.5 * (ray.direction.y + 1.0)
            r = int(255 * (1.0 - t) * 0.3)
            g = int(255 * (1.0 - t) * 0.4)
            b = int(255 * (0.7 + t * 0.3))
            return (r, g, b)

        self._hits += 1

        # Shade
        color = [0, 0, 0]

        for light in self._lights:
            # Shadow ray
            to_light = light.position - closest_rec.point
            light_dist = to_light.length()
            light_dir = to_light.normalized()

            shadowed = False
            for obj in self._objects:
                shadow_rec = obj.hit(Ray(closest_rec.point + closest_rec.normal * 0.01, light_dir), 0.01, light_dist)
                if shadow_rec:
                    shadowed = True
                    break

            if not shadowed:
                # Diffuse
                diff = max(0, closest_rec.normal.dot(light_dir))
                li = light.intensity * diff
                for i in range(3):
                    color[i] += int(closest_rec.color[i] * li)

                # Specular (Blinn-Phong)
                if closest_rec.material == "metallic":
                    view = -ray.direction
                    half_vec = (light_dir + view).normalized()
                    spec = max(0, closest_rec.normal.dot(half_vec)) ** 32
                    for i in range(3):
                        color[i] += int(light.color[i] * spec * 0.5)

        # Clamp
        color = tuple(min(255, max(0, c)) for c in color)
        return color

    def render(self) -> list:
        """
        Render scene to pixel buffer.
        Returns list of rows, each row is list of (r, g, b) tuples.
        """
        pixels = []
        for y in range(self.height):
            row = []
            for x in range(self.width):
                ray = self._get_ray(x, y)
                color = self._trace(ray, 0)
                row.append(color)
            pixels.append(row)
        return pixels

    def render_to_ascii(self, resolution: int = 4) -> str:
        """Render and convert to ASCII."""
        pixels = self.render()
        shade = " .:-=+*#@"
        lines = []
        for y in range(0, self.height, resolution):
            line = ""
            for x in range(0, self.width, resolution):
                r, g, b = pixels[y][x]
                lum = (0.299*r + 0.587*g + 0.114*b) / 255.0
                idx = int(lum * (len(shade) - 1))
                line += shade[min(idx, len(shade)-1)]
            lines.append(line)
        return "\n".join(lines)

    def render_to_ppm(self) -> bytes:
        """Render and export as PPM binary image."""
        pixels = self.render()
        header = f"P6 {self.width} {self.height} 255\n".encode()
        pixel_data = bytes(b for row in pixels for r, g, b in row for b in (r, g, b))
        return header + pixel_data

    def stats(self) -> dict:
        return {
            "rays_cast": self._rays_cast,
            "hits": self._hits,
            "hit_rate": self._hits / self._rays_cast if self._rays_cast > 0 else 0,
            "objects": len(self._objects),
            "lights": len(self._lights),
        }
