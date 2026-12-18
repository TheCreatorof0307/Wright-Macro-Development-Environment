"""
MANTA RAY — Polyglot Subsystem Bridge.

Compiled libraries are PRIMARY. Python implementations are FALLBACK.

  - Rust ECS (libmanta_ecs.so) → primary; Python ECS → fallback
  - Julia Physics (MantaPhysics.jl) → primary; Python physics → fallback
  - Fortran Numerics (libmanta_numerics.so) → primary; Julia fallback → Python
  - C Terminal Renderer (libmanta_renderer.so) → primary; Python renderer → fallback
  - SDL2 Renderer (libmanta_sdl2.so) → planned; C terminal → fallback
  - Go Gateway (manta-gateway) → telemetry/streaming; no-op if unavailable

Architecture: PolyglotBridge aggregates all sub-bridges.
GameLoop uses the bridge to drive the game at compiled-library speed.
"""

import os
import sys
import time
import json
import ctypes
import platform
import urllib.request
from dataclasses import dataclass, field
from typing import Optional, Any

from ..ecs.entity import World, Entity, Transform, Velocity, Collider, Tag, Agent, Sprite
from ..physics.engine import PhysicsEngine as PythonPhysics
from ..renderer.engine import Renderer as PythonRenderer
from ..world.levels import DungeonGenerator, Level, TILES


# ──────────────────────────────────────────────────────────────
# UTILITIES
# ──────────────────────────────────────────────────────────────

def _find_lib(name: str, search_paths: list) -> Optional[str]:
    """Find a shared library by name across search paths."""
    ext = "so" if platform.system() != "Windows" else "dll"
    for path in search_paths:
        full = os.path.join(path, f"{name}.{ext}")
        if os.path.exists(full):
            return full
    return None


def _load_lib(path: Optional[str]) -> Optional[ctypes.CDLL]:
    """Load a shared library if it exists."""
    if path and os.path.exists(path):
        try:
            return ctypes.cdll.LoadLibrary(path)
        except Exception:
            return None
    return None


MANTA_BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CARGO_TARGET_DIR = os.environ.get("CARGO_TARGET_DIR", "/mnt/kira1/build/cargo")
LIB_PATHS = list(dict.fromkeys([
    os.path.join(MANTA_BASE, "rust", "target", "release"),
    os.path.join(_CARGO_TARGET_DIR, "release"),
    os.path.join(MANTA_BASE, "c", "build"),
    os.path.join(MANTA_BASE, "fortran", "build"),
    os.path.join(MANTA_BASE, "build"),
    MANTA_BASE,
]))


# ──────────────────────────────────────────────────────────────
# COMPONENT BIT FLAGS (must match Rust lib.rs)
# ──────────────────────────────────────────────────────────────

BIT_TRANSFORM      = 1 << 0
BIT_VELOCITY       = 1 << 1
BIT_ACCELERATION   = 1 << 2
BIT_SPRITE         = 1 << 3
BIT_COLLIDER       = 1 << 4
BIT_RIGIDBODY      = 1 << 5
BIT_AGENT          = 1 << 6
BIT_PERCEPTION     = 1 << 7
BIT_BEHAVIOR_STATE = 1 << 8
BIT_COGNITIVE_ACTION = 1 << 9
BIT_HEALTH         = 1 << 10
BIT_INVENTORY      = 1 << 11
BIT_TAG            = 1 << 12
BIT_TIMER          = 1 << 13


# ──────────────────────────────────────────────────────────────
# RUST ECS BRIDGE — Primary
# ──────────────────────────────────────────────────────────────

class RustECSBridge:
    """Rust ECS via ctypes — PRIMARY entity system."""

    def __init__(self, cell_size: float = 0.1, grid_size: int = 32):
        lib_path = _find_lib("libmanta_ecs", LIB_PATHS)
        self._lib = _load_lib(lib_path)
        self._handle: Optional[ctypes.c_void_p] = None
        self.available = self._lib is not None

        if self.available:
            # Set up proper ctypes signatures
            self._lib.manta_world_new.argtypes = [ctypes.c_double, ctypes.c_int]
            self._lib.manta_world_new.restype = ctypes.c_void_p
            self._handle = self._lib.manta_world_new(
                ctypes.c_double(cell_size), ctypes.c_int(grid_size)
            )
            # Configure other FFI signatures
            self._lib.manta_world_free.argtypes = [ctypes.c_void_p]
            self._lib.manta_world_free.restype = None
            self._lib.manta_create_entity.argtypes = [ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_ulonglong]
            self._lib.manta_create_entity.restype = ctypes.c_ulonglong
            self._lib.manta_remove_entity.argtypes = [ctypes.c_void_p, ctypes.c_ulonglong]
            self._lib.manta_remove_entity.restype = ctypes.c_int
            self._lib.manta_entity_count.argtypes = [ctypes.c_void_p]
            self._lib.manta_entity_count.restype = ctypes.c_int
            self._lib.manta_integrate.argtypes = [ctypes.c_void_p, ctypes.c_double]
            self._lib.manta_integrate.restype = None

    def create_entity(self, component_bits: int, tag_hash: int = 0) -> int:
        if not self.available or not self._handle:
            return -1
        eid = self._lib.manta_create_entity(
            self._handle,
            ctypes.c_ulonglong(component_bits),
            ctypes.c_ulonglong(tag_hash)
        )
        if eid == 0xFFFFFFFFFFFFFFFF:
            return -1
        return eid

    def remove_entity(self, entity_id: int):
        if self.available and self._handle:
            self._lib.manta_remove_entity(self._handle, ctypes.c_ulonglong(entity_id))

    def entity_count(self) -> int:
        if self.available and self._handle:
            return self._lib.manta_entity_count(self._handle)
        return 0

    def integrate(self, delta: float):
        if self.available and self._handle:
            self._lib.manta_integrate(self._handle, ctypes.c_double(delta))

    def query_nearby(self, x: float, y: float, radius: float,
                     component_bits: int, max_results: int = 64):
        if not self.available or not self._handle:
            return []
        # Set up FFI signature on first call (lazy to avoid overhead in init)
        if not hasattr(self, '_query_setup'):
            self._lib.manta_query_nearby.argtypes = [
                ctypes.c_void_p, ctypes.c_double, ctypes.c_double, ctypes.c_double,
                ctypes.c_ulonglong,
                ctypes.POINTER(ctypes.c_ulonglong),
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
                ctypes.c_int,
            ]
            self._lib.manta_query_nearby.restype = ctypes.c_int
            self._query_setup = True
        ids = (ctypes.c_ulonglong * max_results)()
        xs = (ctypes.c_double * max_results)()
        ys = (ctypes.c_double * max_results)()
        count = self._lib.manta_query_nearby(
            self._handle,
            ctypes.c_double(x), ctypes.c_double(y), ctypes.c_double(radius),
            ctypes.c_ulonglong(component_bits),
            ids, xs, ys, ctypes.c_int(max_results)
        )
        if count < 0:
            return []
        return [(ids[i], xs[i], ys[i]) for i in range(count)]

    def close(self):
        if self.available and self._handle:
            self._lib.manta_world_free(self._handle)
            self._handle = None
            self.available = False


# ──────────────────────────────────────────────────────────────
# FORTRAN NUMERICS BRIDGE — Direct ctypes (Python 3.14 safe)
# ──────────────────────────────────────────────────────────────

class FortranNumericsBridge:
    """Direct ctypes bridge to Fortran numerics (libmanta_numerics.so) and manifold geometry."""

    def __init__(self):
        lib_path = _find_lib("libmanta_numerics", LIB_PATHS)
        self._lib = _load_lib(lib_path)
        self.lib_path = lib_path
        self.available = self._lib is not None

        if self.available:
            self._lib.manta_cg_solve.argtypes = [
                ctypes.c_int,
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
                ctypes.c_double,
                ctypes.c_int,
                ctypes.POINTER(ctypes.c_int),
                ctypes.POINTER(ctypes.c_int),
            ]
            self._lib.manta_cg_solve.restype = None

            self._lib.manta_solve_contacts.argtypes = [
                ctypes.c_int, ctypes.c_int,
                ctypes.POINTER(ctypes.c_double), ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double), ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
                ctypes.POINTER(ctypes.c_double), ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double), ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double), ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double), ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
                ctypes.c_double, ctypes.c_double, ctypes.c_double, ctypes.c_double,
            ]
            self._lib.manta_solve_contacts.restype = None

        manifold_path = _find_lib("libmanifold_geometry", LIB_PATHS)
        self._manifold_lib = _load_lib(manifold_path)
        self.manifold_available = self._manifold_lib is not None

    def cg_solve(self, a_col_major: list[float], b: list[float],
                 tol: float = 1e-8, max_iter: int = 50) -> tuple[list[float], int, bool]:
        """Solve A*x = b using the Fortran Conjugate Gradient solver."""
        if not self.available:
            return [], 0, False
        n = len(b)
        if n == 0 or len(a_col_major) != n * n:
            return [], 0, False
        a_arr = (ctypes.c_double * (n * n))(*a_col_major)
        b_arr = (ctypes.c_double * n)(*b)
        x_arr = (ctypes.c_double * n)()
        iters = ctypes.c_int(0)
        conv = ctypes.c_int(0)
        self._lib.manta_cg_solve(
            ctypes.c_int(n), a_arr, b_arr, x_arr,
            ctypes.c_double(tol), ctypes.c_int(max_iter),
            ctypes.byref(iters), ctypes.byref(conv),
        )
        return [float(x_arr[i]) for i in range(n)], int(iters.value), conv.value != 0


# ──────────────────────────────────────────────────────────────
# JULIA PHYSICS BRIDGE — Primary (with Python 3.14+ safe fallback)
# ──────────────────────────────────────────────────────────────

class JuliaPhysicsBridge:
    """Julia Physics via PyCall — PRIMARY physics engine when PyCall is compatible.

    IMPORTANT: Julia/PyCall does NOT support Python 3.14+ (or Julia envs lacking PyCall).
    This bridge uses LAZY initialization on compatible Python versions, and falls
    back cleanly to PythonPhysics + direct Fortran numerics on Python 3.14+.
    """

    # PyCall compatible Python versions — update as Julia/PyCall releases support newer versions
    _PYCALL_COMPATIBLE = {(3, 10), (3, 11), (3, 12), (3, 13)}

    def __init__(self, gravity: float = -5.0, cell_size: float = 0.1, grid_size: int = 32):
        self.available = False
        self._world: Any = None
        self._mp: Any = None
        self._jl_loaded = False
        self._pending_init = False
        self._init_params = (gravity, cell_size, grid_size)
        self._py_fallback = PythonPhysics(gravity=gravity, cell_size=cell_size)
        self.fortran_available = _find_lib("libmanta_numerics", LIB_PATHS) is not None
        self._fallback_bodies: dict[int, dict[str, Any]] = {}

        # Check Python version compatibility — skip PyCall cleanly on Python 3.14+
        py_ver = (sys.version_info.major, sys.version_info.minor)
        if py_ver not in self._PYCALL_COMPATIBLE:
            return

        # Lazy init: attempt Julia loading on first actual use, not at __init__ time
        self._pending_init = True

    def _ensure_julia_loaded(self):
        """Lazy-load Julia on first use. Returns True if Julia is available."""
        if self._jl_loaded:
            return self.available

        if not getattr(self, '_pending_init', False):
            return False  # Version incompatible or already failed

        self._pending_init = False

        try:
            from julia.api import Julia
            jl = Julia(compiled_modules=False)
            from julia import MantaPhysics as mp

            fortran_lib = _find_lib("libmanta_numerics", LIB_PATHS)
            if fortran_lib:
                mp.set_fortran_lib(fortran_lib)

            self._mp = mp
            self._world = mp.PhysicsWorld(
                gravity=self._init_params[0],
                cell_size=self._init_params[1],
                grid_size=self._init_params[2],
            )
            self.available = True
            self._jl_loaded = True
            return True
        except Exception:
            # Julia failed to load — Python fallback stays active
            return False

    def add_body(self, id: int, x: float, y: float, z: float,
                 mass: float, shape: str, radius: float, half_size: list,
                 restitution: float, friction: float):
        self._ensure_julia_loaded()
        if self.available and self._mp:
            body = self._mp.make_body(
                id, mass, shape, radius,
                [float(h) for h in half_size],
                restitution, friction
            )
            self._mp.add_body_f(self._world, body)
            if x != 0 or y != 0 or z != 0:
                body.position[0] = x
                body.position[1] = y
                body.position[2] = z
        else:
            self._fallback_bodies[id] = {
                "pos": [float(x), float(y), float(z)],
                "vel": [0.0, 0.0, 0.0],
                "mass": float(mass),
            }

    def step(self, dt: float):
        self._ensure_julia_loaded()
        if self.available and self._world and self._mp:
            self._mp.step_f(self._world, dt)
        elif self._fallback_bodies and dt > 0:
            g = self._init_params[0]
            for b in self._fallback_bodies.values():
                if b["mass"] > 0.0:
                    b["vel"][1] += g * dt
                    b["pos"][0] += b["vel"][0] * dt
                    b["pos"][1] += b["vel"][1] * dt
                    b["pos"][2] += b["vel"][2] * dt

    def get_positions(self) -> dict:
        self._ensure_julia_loaded()
        if self.available and self._world and self._mp:
            return self._mp.positions_f(self._world)
        return {bid: tuple(b["pos"]) for bid, b in self._fallback_bodies.items()}

    def get_contacts(self) -> list:
        self._ensure_julia_loaded()
        if self.available and self._world and self._mp:
            return self._mp.contacts_f(self._world)
        return getattr(self._py_fallback, 'contacts', [])

    def get_stats(self) -> dict:
        self._ensure_julia_loaded()
        if self.available and self._world and self._mp:
            return self._mp.world_stats(self._world)
        return {
            "backend": "python_fortran" if self.fortran_available else "python",
            "julia_available": False,
            "fortran_available": self.fortran_available,
            "bodies": len(self._fallback_bodies),
            "contacts": len(self.get_contacts()),
        }


# ──────────────────────────────────────────────────────────────
# C TERMINAL RENDERER BRIDGE — Primary
# ──────────────────────────────────────────────────────────────

class CRendererBridge:
    """C Terminal Renderer via ctypes — PRIMARY terminal rendering."""

    def __init__(self, width: int = 80, height: int = 24):
        lib_path = _find_lib("libmanta_renderer", LIB_PATHS)
        self._lib = _load_lib(lib_path)
        self._handle: Optional[ctypes.c_void_p] = None
        self.available = self._lib is not None

        if self.available:
            self._lib.manta_renderer_create.argtypes = [ctypes.c_int, ctypes.c_int]
            self._lib.manta_renderer_create.restype = ctypes.c_void_p
            self._handle = self._lib.manta_renderer_create(
                ctypes.c_int(width), ctypes.c_int(height)
            )
            self._lib.manta_renderer_free.argtypes = [ctypes.c_void_p]
            self._lib.manta_renderer_free.restype = None
            self._lib.manta_renderer_clear.argtypes = [ctypes.c_void_p, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint8]
            self._lib.manta_renderer_clear.restype = None
            self._lib.manta_renderer_add_entity.argtypes = [
                ctypes.c_void_p, ctypes.c_int, ctypes.c_float, ctypes.c_float, ctypes.c_float,
                ctypes.c_char, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_int
            ]
            self._lib.manta_renderer_add_entity.restype = ctypes.c_int
            self._lib.manta_renderer_detect_connections.argtypes = [ctypes.c_void_p, ctypes.c_float]
            self._lib.manta_renderer_detect_connections.restype = None
            self._lib.manta_renderer_to_ascii.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
            self._lib.manta_renderer_to_ascii.restype = ctypes.c_char_p
            self.width = width
            self.height = height

    def create(self, width: int, height: int) -> ctypes.c_void_p:
        if self.available:
            return self._lib.manta_renderer_create(
                ctypes.c_int(width), ctypes.c_int(height)
            )
        return ctypes.c_void_p(0)

    def clear(self, renderer: ctypes.c_void_p, r: int = 10, g: int = 10, b: int = 20):
        if self.available and renderer:
            self._lib.manta_renderer_clear(renderer, r, g, b)

    def add_entity(self, renderer: ctypes.c_void_p, eid: int, x: float, y: float, z: float,
                   glyph: str, cr: int, cg: int, cb: int, etype: int = 0):
        if not self.available or not renderer:
            return
        char = glyph[0].encode('ascii') if glyph else b'.'
        self._lib.manta_renderer_add_entity(
            renderer,
            ctypes.c_int(eid),
            ctypes.c_float(x), ctypes.c_float(y), ctypes.c_float(z),
            char,
            ctypes.c_uint8(cr), ctypes.c_uint8(cg), ctypes.c_uint8(cb),
            ctypes.c_int(etype)
        )

    def detect_connections(self, renderer: ctypes.c_void_p, threshold: float = 0.15):
        if self.available and renderer:
            self._lib.manta_renderer_detect_connections(
                renderer, ctypes.c_float(threshold)
            )

    def to_ascii(self, renderer: ctypes.c_void_p) -> str:
        if not self.available or not renderer:
            return ""
        out_len = ctypes.c_int(0)
        ptr = self._lib.manta_renderer_to_ascii(renderer, ctypes.byref(out_len))
        if ptr:
            return ptr.decode('ascii', errors='replace')[:out_len.value]
        return ""

    def close(self, renderer: ctypes.c_void_p):
        if self.available and renderer:
            self._lib.manta_renderer_free(renderer)

    def close_all(self):
        if self.available and self._handle:
            self._lib.manta_renderer_free(self._handle)
            self._handle = None
            self.available = False


# ──────────────────────────────────────────────────────────────
# SDL2 RENDERER BRIDGE — Graphical backend
# ──────────────────────────────────────────────────────────────

class SDL2RendererBridge:
    """SDL2 Graphical Renderer via ctypes — hardware-accelerated 2D rendering."""

    def __init__(self, width: int = 800, height: int = 600, title: str = "MANTA RAY"):
        lib_path = _find_lib("libmanta_sdl2", LIB_PATHS)
        self._lib = _load_lib(lib_path)
        self._handle: Optional[ctypes.c_void_p] = None
        self.available = self._lib is not None

        if self.available:
            title_bytes = title.encode('utf-8') if title else b'MANTA RAY'
            self._lib.manta_sdl2_renderer_create.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
            self._lib.manta_sdl2_renderer_create.restype = ctypes.c_void_p
            self._handle = self._lib.manta_sdl2_renderer_create(
                ctypes.c_int(width), ctypes.c_int(height), title_bytes
            )
            self.available = self._handle is not None and self._handle != 0

            if self.available:
                # Configure FFI signatures
                self._lib.manta_sdl2_renderer_free.argtypes = [ctypes.c_void_p]
                self._lib.manta_sdl2_renderer_set_camera.argtypes = [ctypes.c_void_p, ctypes.c_float, ctypes.c_float, ctypes.c_float]
                self._lib.manta_sdl2_renderer_set_camera_target.argtypes = [ctypes.c_void_p, ctypes.c_float, ctypes.c_float, ctypes.c_float]
                self._lib.manta_sdl2_renderer_set_background.argtypes = [ctypes.c_void_p, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint8]
                self._lib.manta_sdl2_renderer_set_ambient.argtypes = [ctypes.c_void_p, ctypes.c_float]
                self._lib.manta_sdl2_renderer_add_light.argtypes = [ctypes.c_void_p, ctypes.c_float, ctypes.c_float, ctypes.c_float, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_float, ctypes.c_float]
                self._lib.manta_sdl2_renderer_clear_lights.argtypes = [ctypes.c_void_p]
                self._lib.manta_sdl2_renderer_add_entity.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_float, ctypes.c_float, ctypes.c_float, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_int, ctypes.c_float, ctypes.c_float]
                self._lib.manta_sdl2_renderer_add_entity.restype = ctypes.c_int
                self._lib.manta_sdl2_renderer_add_rect_entity.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_float, ctypes.c_float, ctypes.c_float, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_int, ctypes.c_float, ctypes.c_float, ctypes.c_float]
                self._lib.manta_sdl2_renderer_add_rect_entity.restype = ctypes.c_int
                self._lib.manta_sdl2_renderer_remove_entity.argtypes = [ctypes.c_void_p, ctypes.c_int]
                self._lib.manta_sdl2_renderer_clear_entities.argtypes = [ctypes.c_void_p]
                self._lib.manta_sdl2_renderer_render.argtypes = [ctypes.c_void_p]
                self._lib.manta_sdl2_renderer_present.argtypes = [ctypes.c_void_p]
                self._lib.manta_sdl2_renderer_is_running.argtypes = [ctypes.c_void_p]
                self._lib.manta_sdl2_renderer_is_running.restype = ctypes.c_int
                self._lib.manta_sdl2_renderer_get_entity_count.argtypes = [ctypes.c_void_p]
                self._lib.manta_sdl2_renderer_get_entity_count.restype = ctypes.c_int
                self.width = width
                self.height = height

    def set_camera(self, x: float, y: float, zoom: float = 1.0):
        if self.available and self._handle:
            self._lib.manta_sdl2_renderer_set_camera(self._handle, ctypes.c_float(x), ctypes.c_float(y), ctypes.c_float(zoom))

    def set_camera_target(self, tx: float, ty: float, smooth: float = 0.1):
        if self.available and self._handle:
            self._lib.manta_sdl2_renderer_set_camera_target(self._handle, ctypes.c_float(tx), ctypes.c_float(ty), ctypes.c_float(smooth))

    def set_background(self, r: int, g: int, b: int):
        if self.available and self._handle:
            self._lib.manta_sdl2_renderer_set_background(self._handle, ctypes.c_uint8(r), ctypes.c_uint8(g), ctypes.c_uint8(b))

    def set_ambient(self, ambient: float):
        if self.available and self._handle:
            self._lib.manta_sdl2_renderer_set_ambient(self._handle, ctypes.c_float(ambient))

    def add_light(self, x: float, y: float, radius: float, r: int, g: int, b: int, intensity: float, flicker: float):
        if self.available and self._handle:
            self._lib.manta_sdl2_renderer_add_light(self._handle, ctypes.c_float(x), ctypes.c_float(y), ctypes.c_float(radius), ctypes.c_uint8(r), ctypes.c_uint8(g), ctypes.c_uint8(b), ctypes.c_float(intensity), ctypes.c_float(flicker))

    def clear_lights(self):
        if self.available and self._handle:
            self._lib.manta_sdl2_renderer_clear_lights(self._handle)

    def add_entity(self, entity_id: int, x: float, y: float, z: float,
                   r: int, g: int, b: int, a: int, entity_type: int, size: float, rotation: float):
        if self.available and self._handle:
            return self._lib.manta_sdl2_renderer_add_entity(self._handle, ctypes.c_int(entity_id),
                ctypes.c_float(x), ctypes.c_float(y), ctypes.c_float(z),
                ctypes.c_uint8(r), ctypes.c_uint8(g), ctypes.c_uint8(b), ctypes.c_uint8(a),
                ctypes.c_int(entity_type), ctypes.c_float(size), ctypes.c_float(rotation))
        return -1

    def add_rect_entity(self, entity_id: int, x: float, y: float, z: float,
                        r: int, g: int, b: int, a: int, entity_type: int,
                        w: float, h: float, rotation: float):
        if self.available and self._handle:
            return self._lib.manta_sdl2_renderer_add_rect_entity(self._handle, ctypes.c_int(entity_id),
                ctypes.c_float(x), ctypes.c_float(y), ctypes.c_float(z),
                ctypes.c_uint8(r), ctypes.c_uint8(g), ctypes.c_uint8(b), ctypes.c_uint8(a),
                ctypes.c_int(entity_type), ctypes.c_float(w), ctypes.c_float(h), ctypes.c_float(rotation))
        return -1

    def remove_entity(self, entity_id: int):
        if self.available and self._handle:
            self._lib.manta_sdl2_renderer_remove_entity(self._handle, ctypes.c_int(entity_id))

    def clear_entities(self):
        if self.available and self._handle:
            self._lib.manta_sdl2_renderer_clear_entities(self._handle)

    def render(self):
        if self.available and self._handle:
            self._lib.manta_sdl2_renderer_render(self._handle)

    def present(self) -> bool:
        if self.available and self._handle:
            self._lib.manta_sdl2_renderer_present(self._handle)
            return self._lib.manta_sdl2_renderer_is_running(self._handle) != 0
        return False

    @property
    def is_running(self) -> bool:
        if self.available and self._handle:
            return self._lib.manta_sdl2_renderer_is_running(self._handle) != 0
        return False

    @property
    def entity_count(self) -> int:
        if self.available and self._handle:
            return self._lib.manta_sdl2_renderer_get_entity_count(self._handle)
        return 0

    def close(self):
        if self.available and self._handle:
            self._lib.manta_sdl2_renderer_free(self._handle)
            self._handle = None
            self.available = False


# ──────────────────────────────────────────────────────────────
# GO GATEWAY BRIDGE — Telemetry
# ──────────────────────────────────────────────────────────────

class GoGatewayBridge:
    """Go Gateway for HTTP/WebSocket telemetry."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8794):
        self.host = host
        self.port = port
        self.base_url = f"http://{host}:{port}"
        self.ws_url = f"ws://{host}:{port}/ws"
        self.available = self._check()
        self._ws_connected = False

    def _check(self) -> bool:
        try:
            req = urllib.request.Request(f"{self.base_url}/api/health")
            with urllib.request.urlopen(req, timeout=0.5) as resp:
                return resp.status == 200
        except Exception:
            return False

    def post_telemetry(self, data: dict):
        if not self.available:
            return
        try:
            body = json.dumps(data).encode()
            req = urllib.request.Request(
                f"{self.base_url}/sim/telemetry",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=0.1):
                pass
        except Exception:
            pass

    def send_ws(self, data: dict) -> bool:
        """Send data via WebSocket. Gracefully degrades if ws not available."""
        if not self._ws_connected:
            self._ws_connected = self._try_ws()
        if not self._ws_connected:
            return False
        # WebSocket send would go here — for now, fall back to HTTP
        return False

    def _try_ws(self) -> bool:
        """Try to establish WebSocket connection (placeholder)."""
        return False  # Requires websockets library


# ──────────────────────────────────────────────────────────────
# POLYGLOT BRIDGE — Aggregates all sub-bridges
# ──────────────────────────────────────────────────────────────

class PolyglotBridge:
    """
    Master bridge to all compiled subsystems.
    Each sub-bridge reports .available so GameLoop knows what's primary vs fallback.
    """

    def __init__(self, config: Any):
        # Rust ECS
        self.rust = RustECSBridge(
            cell_size=config.get("ecs_cell_size", 0.1),
            grid_size=config.get("ecs_grid_size", 32),
        )

        # Fortran Numerics (direct ctypes, works on Python 3.14+)
        self.fortran = FortranNumericsBridge()

        # Julia Physics
        self.julia = JuliaPhysicsBridge(
            gravity=config.get("physics_gravity", -5.0),
            cell_size=config.get("physics_cell_size", 0.1),
            grid_size=config.get("physics_grid_size", 32),
        )

        # C Terminal Renderer
        self.c_renderer = CRendererBridge(
            width=config.get("render_width", 80),
            height=config.get("render_height", 24),
        )

        # SDL2 Graphical Renderer
        self.sdl2_renderer = SDL2RendererBridge(
            width=config.get("sdl2_width", 800),
            height=config.get("sdl2_height", 600),
            title=config.get("sdl2_title", "MANTA RAY"),
        )

        # SDL2 Audio
        self.audio = SDL2AudioBridge(
            frequency=config.get("audio_frequency", 44100),
            channels=config.get("audio_channels", 2),
            chunk_size=config.get("audio_chunk_size", 2048),
        )

        # Go Gateway (telemetry)
        self.go = GoGatewayBridge(
            host=config.get("go_host", "127.0.0.1"),
            port=config.get("go_port", 8794),
        )

    def summary(self) -> dict:
        return {
            "rust_ecs": self.rust.available,
            "julia_physics": self.julia.available,
            "fortran_numerics": self.fortran.available,
            "c_renderer": self.c_renderer.available,
            "sdl2_renderer": self.sdl2_renderer.available,
            "sdl2_audio": self.audio.available,
            "go_gateway": self.go.available,
            "fortran_via_julia": self.julia.available,
        }

    def close(self):
        self.rust.close()
        self.c_renderer.close_all()
        self.sdl2_renderer.close()
        if hasattr(self, 'audio') and self.audio:
            self.audio.close()


# ──────────────────────────────────────────────────────────────
# SDL2 AUDIO BRIDGE — Positional audio via SDL2_mixer
# ──────────────────────────────────────────────────────────────

class SDL2AudioBridge:
    """SDL2_mixer Audio via ctypes — positional audio engine."""

    def __init__(self, frequency: int = 44100, channels: int = 2, chunk_size: int = 2048):
        lib_path = _find_lib("libmanta_audio", LIB_PATHS)
        self._lib = _load_lib(lib_path)
        self.available = self._lib is not None

        if self.available:
            self._lib.manta_audio_init.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int]
            self._lib.manta_audio_init.restype = ctypes.c_int
            # SDL2_mixer format: AUDIO_S16SYS = 32784
            result = self._lib.manta_audio_init(ctypes.c_int(frequency), ctypes.c_int(32784),
                                                 ctypes.c_int(channels), ctypes.c_int(chunk_size))
            self.available = result == 0

            if self.available:
                # Configure FFI signatures
                self._lib.manta_audio_load_sound.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
                self._lib.manta_audio_load_sound.restype = ctypes.c_int
                self._lib.manta_audio_load_music.argtypes = [ctypes.c_char_p]
                self._lib.manta_audio_load_music.restype = ctypes.c_int
                self._lib.manta_audio_play.argtypes = [ctypes.c_int, ctypes.c_int]
                self._lib.manta_audio_play.restype = ctypes.c_int
                self._lib.manta_audio_play_music.argtypes = [ctypes.c_int]
                self._lib.manta_audio_stop.argtypes = [ctypes.c_int]
                self._lib.manta_audio_stop_music.argtypes = []
                self._lib.manta_audio_set_source_volume.argtypes = [ctypes.c_int, ctypes.c_float]
                self._lib.manta_audio_set_music_volume.argtypes = [ctypes.c_float]
                self._lib.manta_audio_set_master_volume.argtypes = [ctypes.c_float]
                self._lib.manta_audio_set_source_position.argtypes = [ctypes.c_int, ctypes.c_float, ctypes.c_float, ctypes.c_float]
                self._lib.manta_audio_set_listener_position.argtypes = [ctypes.c_float, ctypes.c_float, ctypes.c_float]
                self._lib.manta_audio_update_positions.argtypes = []
                self._lib.manta_audio_quit.argtypes = []
                self._frequency = frequency
                self._channels = channels

    def load_sound(self, name: str, path: str) -> int:
        if not self.available:
            return -1
        return self._lib.manta_audio_load_sound(name.encode(), path.encode())

    def load_music(self, path: str) -> int:
        if not self.available:
            return -1
        return self._lib.manta_audio_load_music(path.encode())

    def play_sound(self, source_idx: int, loops: int = 0) -> int:
        if not self.available:
            return -1
        return self._lib.manta_audio_play(ctypes.c_int(source_idx), ctypes.c_int(loops))

    def play_music(self, loops: int = -1):
        if self.available:
            self._lib.manta_audio_play_music(ctypes.c_int(loops))

    def stop_sound(self, source_idx: int):
        if self.available:
            self._lib.manta_audio_stop(ctypes.c_int(source_idx))

    def stop_music(self):
        if self.available:
            self._lib.manta_audio_stop_music()

    def set_volume(self, source_idx: int, volume: float):
        if self.available:
            self._lib.manta_audio_set_source_volume(ctypes.c_int(source_idx), ctypes.c_float(volume))

    def set_music_volume(self, volume: float):
        if self.available:
            self._lib.manta_audio_set_music_volume(ctypes.c_float(volume))

    def set_master_volume(self, volume: float):
        if self.available:
            self._lib.manta_audio_set_master_volume(ctypes.c_float(volume))

    def set_source_position(self, source_idx: int, x: float, y: float, z: float):
        if self.available:
            self._lib.manta_audio_set_source_position(ctypes.c_int(source_idx),
                ctypes.c_float(x), ctypes.c_float(y), ctypes.c_float(z))

    def set_listener_position(self, x: float, y: float, z: float):
        if self.available:
            self._lib.manta_audio_set_listener_position(ctypes.c_float(x), ctypes.c_float(y), ctypes.c_float(z))

    def update_positions(self):
        if self.available:
            self._lib.manta_audio_update_positions()

    def close(self):
        if self.available:
            self._lib.manta_audio_quit()
            self.available = False


# ──────────────────────────────────────────────────────────────
# GAME LOOP — Uses bridge to drive the game
# ──────────────────────────────────────────────────────────────

class GameLoop:
    """
    Main game loop — compiled libs primary, Python fallback.

    Drives:
    - Rust ECS for entity management and physics integration
    - Julia Physics + Fortran contact solver
    - C Terminal Renderer for topological output
    - Go Gateway for telemetry streaming
    """

    def __init__(self, config: Optional[dict] = None):
        self.config = config or {}
        self.bridge = PolyglotBridge(self.config)
        self.tick = 0
        self.frame_times: list[float] = []
        self.running = False

        # Python fallbacks
        self.py_world: Optional[World] = None
        self.py_physics: Optional[PythonPhysics] = None
        self.py_renderer: Optional[PythonRenderer] = None
        self._c_renderer_handle = None

        # World generation
        self.world_gen: Optional[DungeonGenerator] = None
        self.world_data: Optional[Level] = None

        self._init_fallbacks()
        self._init_polyglot()

    def _init_fallbacks(self):
        """Initialize Python fallbacks in case compiled libs aren't available."""
        self.py_world = World(
            cell_size=self.config.get("ecs_cell_size", 0.1),
            grid_size=self.config.get("ecs_grid_size", 32),
        )
        self.py_physics = PythonPhysics(
            gravity=self.config.get("physics_gravity", -5.0),
            cell_size=self.config.get("physics_cell_size", 0.1),
        )
        self.py_renderer = PythonRenderer(
            width=self.config.get("render_width", 80),
            height=self.config.get("render_height", 24),
        )

    def _init_polyglot(self):
        """Seed compiled subsystems from generated world."""
        self._c_renderer_handle = self.bridge.c_renderer.create(
            self.config.get("render_width", 80),
            self.config.get("render_height", 24),
        )

    def generate_world(self, seed: Optional[int] = None,
                       width: int = 64, height: int = 64,
                       min_rooms: int = 8, max_rooms: int = 14):
        """Generate dungeon and seed ECS and physics bodies."""
        self.world_gen = DungeonGenerator(seed=seed, width=width, height=height)
        self.world_gen.generate(min_rooms=min_rooms, max_rooms=max_rooms)
        self.world_data = Level.from_dungeon(self.world_gen, name="dungeon_1")

        # Populate Python ECS fallback
        self.world_data.populate_world(self.py_world)

        # Seed Rust ECS entities so entity_count and integration stay synchronized
        if self.bridge.rust.available:
            for entity in self.py_world.entities.values():
                bits = 0
                if entity.has("transform"):
                    bits |= BIT_TRANSFORM
                if entity.has("velocity"):
                    bits |= BIT_VELOCITY
                if entity.has("sprite"):
                    bits |= BIT_SPRITE
                if entity.has("collider"):
                    bits |= BIT_COLLIDER
                if entity.has("rigidbody"):
                    bits |= BIT_RIGIDBODY
                if entity.has("agent"):
                    bits |= BIT_AGENT
                if bits > 0:
                    tag_hash = hash(entity.tag) & 0xFFFFFFFFFFFFFFFF if entity.tag else 0
                    self.bridge.rust.create_entity(bits, tag_hash)

        # Seed Julia physics bodies when available
        if self.bridge.julia.available:
            if hasattr(self.world_gen, "to_physics_bodies"):
                bodies = self.world_gen.to_physics_bodies()
            else:
                bodies = []
                for entity in self.py_world.entities.values():
                    t = entity.get("transform")
                    if t:
                        bodies.append({
                            "id": entity.id,
                            "x": t.x / max(width, 1),
                            "y": t.y / max(height, 1),
                            "z": t.z,
                            "mass": 0.0 if entity.tag == "wall" else 1.0,
                            "shape": "box" if entity.tag == "wall" else "sphere",
                            "radius": 0.05,
                        })
            for b in bodies:
                half_size = b.get("half_size", [b.get("radius", 0.05)] * 3)
                self.bridge.julia.add_body(
                    id=b["id"], x=b["x"], y=b["y"], z=b.get("z", 0),
                    mass=b["mass"], shape=b["shape"],
                    radius=b.get("radius", 0.05),
                    half_size=half_size,
                    restitution=b.get("restitution", 0.3),
                    friction=b.get("friction", 0.5)
                )

    def step(self) -> str:
        """Run one game tick. Returns rendered frame string."""
        t0 = time.perf_counter()

        # Physics step (Julia + Fortran primary, Python fallback)
        if self.bridge.julia.available:
            self.bridge.julia.step(0.016)
        else:
            self.py_physics.step(self.py_world, 0.016)

        # Rust ECS integration
        if self.bridge.rust.available:
            self.bridge.rust.integrate(0.016)

        # Render
        frame = self._render()

        # Telemetry
        ecs_status = self.bridge.summary()
        if self.bridge.julia.available:
            physics_stats = self.bridge.julia.get_stats()
        else:
            physics_stats = {
                "backend": "python_fortran" if self.bridge.fortran.available else "python",
                "bodies": self.py_world.count() if self.py_world else 0,
                "contacts": len(self.py_physics.contacts) if self.py_physics else 0,
            }
        self._stream_telemetry(ecs_status, physics_stats, frame)

        self.tick += 1
        self.frame_times.append(time.perf_counter() - t0)
        return frame

    def _render(self) -> str:
        """Render using C renderer primary, Python world / renderer fallback."""
        if not self.bridge.c_renderer.available:
            if self.py_renderer and self.py_world:
                self.py_renderer.render(self.py_world)
                return self.py_renderer.output()
            return ""
        if not self._c_renderer_handle:
            self._c_renderer_handle = self.bridge.c_renderer.create(
                self.config.get("render_width", 80),
                self.config.get("render_height", 24),
            )

        self.bridge.c_renderer.clear(self._c_renderer_handle, 10, 10, 20)

        # Get positions: Julia physics primary, Python ECS world fallback, Rust ECS fallback
        positions = {}
        entity_meta = {}
        if self.bridge.julia.available:
            positions = self.bridge.julia.get_positions()
        elif self.py_world and self.py_world.count() > 0:
            w = float(self.world_gen.width) if self.world_gen else 1.0
            h = float(self.world_gen.height) if self.world_gen else 1.0
            for eid, entity in self.py_world.entities.items():
                t = entity.get("transform")
                if not t:
                    continue
                nx = max(0.0, min(1.0, t.x / w if t.x > 1.0 or w > 1.0 else t.x))
                ny = max(0.0, min(1.0, t.y / h if t.y > 1.0 or h > 1.0 else t.y))
                positions[eid] = (nx, ny, t.z)
                entity_meta[eid] = entity.tag
        elif self.bridge.rust.available:
            results = self.bridge.rust.query_nearby(
                0.5, 0.5, 1.0, BIT_TRANSFORM, max_results=128
            )
            positions = {eid: (x, y, 0.0) for eid, x, y in results}

        # Color map for different body types (only if generator exposes to_physics_bodies)
        body_colors = {}
        if self.world_gen and hasattr(self.world_gen, "to_physics_bodies"):
            bodies = self.world_gen.to_physics_bodies()
            for b in bodies:
                body_colors[b["id"]] = b.get("color", (150, 150, 150))

        # Render bodies/entities as topological glyphs (capped at C renderer capacity)
        rendered_any = False
        for eid, (x, y, z) in positions.items():
            tag = entity_meta.get(eid, "")
            cr, cg, cb = body_colors.get(eid, (150, 150, 150))
            if tag == "player":
                glyph = "@"
                cr, cg, cb = 100, 255, 255
            elif tag.startswith("npc"):
                glyph = "W"
                cr, cg, cb = 255, 100, 100
            elif tag == "wall":
                glyph = "#"
                cr, cg, cb = 100, 100, 120
            elif tag == "memory_crystal":
                glyph = "*"
                cr, cg, cb = 255, 120, 255
            elif eid == 0:
                glyph = "-"  # floor
                cr, cg, cb = 80, 80, 100
            elif eid < 50:
                glyph = "#"  # wall
                cr, cg, cb = 100, 100, 120
            else:
                glyph = "*"  # dynamic object or agent
            self.bridge.c_renderer.add_entity(
                self._c_renderer_handle, int(eid), float(x), float(y), float(z),
                glyph, int(cr), int(cg), int(cb), 0)
            rendered_any = True

        # Connections via spatial proximity
        if rendered_any:
            self.bridge.c_renderer.detect_connections(self._c_renderer_handle, 0.25)

        return self.bridge.c_renderer.to_ascii(self._c_renderer_handle)

    def _stream_telemetry(self, ecs: dict, physics: dict, render: str):
        """Stream frame telemetry to Go gateway."""
        if not self.bridge.go.available:
            return
        try:
            data = json.dumps({
                "type": "frame", "tick": self.tick,
                "ecs": ecs, "physics": physics,
                "frame_ms": round(self.frame_times[-1] * 1000, 1) if self.frame_times else 0,
            }).encode()
            req = urllib.request.Request(
                f"{self.bridge.go.base_url}/sim/telemetry",
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=0.1):
                pass
        except Exception:
            pass  # Go gateway may not be running or endpoint may not exist

    def run(self, max_ticks: int = 0):
        """Run the game loop."""
        self.running = True
        try:
            while self.running:
                frame = self.step()
                if frame:
                    print(f"\033[H\033[J{frame}", end="", flush=True)
                if max_ticks > 0 and self.tick >= max_ticks:
                    break
                time.sleep(0.05)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def stop(self):
        self.running = False
        self.bridge.close()
        if self._c_renderer_handle:
            self.bridge.c_renderer.close(self._c_renderer_handle)
            self._c_renderer_handle = None
