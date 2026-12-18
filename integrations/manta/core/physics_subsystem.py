"""
MANTA Physics Subsystem — thin Julia bridge.

This module doesn't wrap or manage anything. It just provides
a clean channel to call Julia physics functions.

Design principles:
- No wrapping: Julia runs physics, Python sends commands, data flows
- Input validation: reject bad values before they hit Julia FFI
- Graceful degradation: fail with clear errors, not segfaults
- Thread-aware: Julia/PyCall is single-threaded; document this

Usage:
    import manta.core.physics_subsystem as phys
    phys.init(gravity=-5.0)
    phys.add_body(id=0, x=0.5, y=0.9, mass=1.0)
    phys.step(0.016)
    positions = phys.get_positions()  # {id: (x,y,z)}
"""

import math
import os

_initialized = False
_fortran_path = None

# ── Constants ──
_MIN_MASS = 0.0      # 0 = static body, >0 = dynamic
_MIN_RADIUS = 1e-6   # below this causes division by zero in inertia
_MAX_BODIES = 10000  # soft limit to prevent memory explosion
_COORD_BOUNDS = (-10.0, 10.0)  # positions outside this range are rejected


def _validate_coord(value: float, name: str):
    """Validate a coordinate is finite and in bounds."""
    if not math.isfinite(value):
        raise ValueError(f"{name} must be finite, got {value}")
    lo, hi = _COORD_BOUNDS
    if value < lo or value > hi:
        raise ValueError(f"{name}={value} out of bounds [{lo}, {hi}]")


def _validate_finite(value: float, name: str, lo: float = float("-inf"), hi: float = float("inf")):
    """Validate a scalar is finite and within optional range."""
    if not math.isfinite(value):
        raise ValueError(f"{name} must be finite, got {value}")
    if value < lo or value > hi:
        raise ValueError(f"{name}={value} out of range [{lo}, {hi}]")


def init(gravity: float = -9.81, cell_size: float = 1.0, grid_size: int = 128,
         fortran_path: str = None):
    """Initialize the physics subsystem. Call once.

    Args:
        gravity: Y-axis gravity (negative = downward)
        cell_size: Spatial hash cell size
        grid_size: Spatial hash grid dimensions
        fortran_path: Path to Fortran constraint solver .so
    """
    global _initialized, _fortran_path
    if _initialized:
        return

    _validate_finite(gravity, "gravity")
    _validate_finite(cell_size, "cell_size", lo=1e-6)
    _validate_finite(grid_size, "grid_size", lo=4, hi=1024)

    from julia import Main

    jl_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "julia", "src", "MantaPhysics.jl"
    )
    if not os.path.exists(jl_path):
        raise FileNotFoundError(f"Julia physics module not found: {jl_path}")

    Main.include(jl_path)
    Main.eval("using .MantaPhysics")

    # Store world in MantaPhysics module so all calls go through it
    Main.MantaPhysics.world = Main.MantaPhysics.PhysicsWorld(gravity, cell_size, grid_size)
    _fortran_path = fortran_path

    if fortran_path and os.path.exists(fortran_path):
        Main.MantaPhysics.set_fortran_lib(fortran_path)
    elif fortran_path:
        import warnings
        warnings.warn(f"Fortran library not found: {fortran_path}, using Julia fallback")

    _initialized = True


def reset(gravity: float = -9.81, cell_size: float = 1.0, grid_size: int = 128):
    """Reset the physics world."""
    global _fortran_path
    if not _initialized:
        raise RuntimeError("Call phys.init() before reset()")
    _validate_finite(gravity, "gravity")
    _validate_finite(cell_size, "cell_size", lo=1e-6)
    from julia import Main
    Main.MantaPhysics.world = Main.MantaPhysics.PhysicsWorld(gravity, cell_size, grid_size)
    if _fortran_path:
        Main.MantaPhysics.set_fortran_lib(_fortran_path)


def add_body(id: int, x: float, y: float, z: float = 0.0,
             vx: float = 0.0, vy: float = 0.0, vz: float = 0.0,
             mass: float = 1.0, shape: str = "sphere",
             radius: float = 0.1, half_size: list = None,
             restitution: float = 0.0, friction: float = 0.5):
    """Add a physics body.

    All inputs are validated before crossing the FFI boundary.
    Raises ValueError for invalid inputs, not silent corruption.
    """
    if not _initialized:
        raise RuntimeError("Call phys.init() before add_body()")

    # Validate
    _validate_finite(id, "id", lo=0, hi=_MAX_BODIES)
    _validate_coord(x, "x")
    _validate_coord(y, "y")
    _validate_coord(z, "z")
    _validate_coord(vx, "vx")
    _validate_coord(vy, "vy")
    _validate_coord(vz, "vz")
    _validate_finite(mass, "mass", lo=_MIN_MASS)
    if shape not in ("sphere", "box", "compound"):
        raise ValueError(f"shape must be 'sphere', 'box', or 'compound', got '{shape}'")
    _validate_finite(radius, "radius", lo=_MIN_RADIUS)
    _validate_finite(restitution, "restitution", lo=0.0, hi=1.0)
    _validate_finite(friction, "friction", lo=0.0, hi=1.0)

    if half_size is None:
        half_size = [radius, radius, radius]
    for i, v in enumerate(half_size):
        _validate_finite(v, f"half_size[{i}]", lo=_MIN_RADIUS)

    from julia import Main

    body = Main.MantaPhysics.make_body(
        int(id), float(mass), str(shape), float(radius),
        [float(v) for v in half_size], float(restitution), float(friction)
    )
    body.position[0] = float(x)
    body.position[1] = float(y)
    body.position[2] = float(z)
    body.velocity[0] = float(vx)
    body.velocity[1] = float(vy)
    body.velocity[2] = float(vz)

    Main.MantaPhysics.add_body_f(Main.MantaPhysics.world, body)


def step(dt: float):
    """Step physics: gravity → collision → resolve → integrate.

    Args:
        dt: Time step in seconds. Must be positive and finite.
    """
    if not _initialized:
        return
    _validate_finite(dt, "dt", lo=1e-6, hi=1.0)
    from julia import Main
    Main.MantaPhysics.step_f(Main.MantaPhysics.world, float(dt))


def get_positions() -> dict:
    """Get positions: {id: (x, y, z)}."""
    if not _initialized:
        return {}
    from julia import Main
    return dict(Main.MantaPhysics.positions_f(Main.MantaPhysics.world))


def get_velocities() -> dict:
    """Get velocities: {id: (vx, vy, vz)}."""
    if not _initialized:
        return {}
    from julia import Main
    return dict(Main.MantaPhysics.velocities_f(Main.MantaPhysics.world))


def get_contacts() -> list:
    """Get contact points."""
    if not _initialized:
        return []
    from julia import Main
    results = Main.MantaPhysics.contacts_result(Main.MantaPhysics.world)
    return [
        {"a": int(c.a_id), "b": int(c.b_id),
         "depth": float(c.depth),
         "normal": [float(c.nx), float(c.ny), float(c.nz)]}
        for c in results
    ]


def stats() -> dict:
    """Get world stats."""
    if not _initialized:
        return {"bodies": 0, "contacts": 0, "sleeping": 0,
                "fortran": False, "broad_pairs": 0}
    from julia import Main
    s = Main.MantaPhysics.world_stats(Main.MantaPhysics.world)
    return {
        "bodies": int(s.get("bodies", 0)),
        "contacts": int(s.get("contacts", 0)),
        "sleeping": int(s.get("sleeping", 0)),
        "fortran": bool(s.get("fortran_active", False)),
        "broad_pairs": int(s.get("broad_phase_pairs", 0)),
    }
