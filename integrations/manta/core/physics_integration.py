"""
MANTA Physics Integration — connects GameLoop ↔ physics_subsystem.

This is NOT a wrapper. It's the integration layer that:
1. Seeds the physics world with bodies from game entities
2. Steps physics each frame
3. Reads positions back for the renderer

The physics_subsystem does the actual Julia/FFI work.
"""

import os
from manta.core import physics_subsystem as phys


class PhysicsIntegration:
    """Thin integration layer — seeds bodies, steps, reads positions."""

    def __init__(self, gravity: float = -5.0, cell_size: float = 0.1, grid_size: int = 32):
        self.gravity = gravity
        self.cell_size = cell_size
        self.grid_size = grid_size

        # Find Fortran
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        fortran_lib = os.path.join(base, "fortran", "build", "libmanta_numerics.so")
        if not os.path.exists(fortran_lib):
            fortran_lib = None

        if phys._initialized:
            # Warn if called with different params than already initialized
            import warnings
            warnings.warn(
                "Physics already initialized — gravity/cell_size/grid_size "
                "parameters will be ignored. Call phys.reset() first.",
                UserWarning
            )
        else:
            phys.init(gravity=gravity, cell_size=cell_size, grid_size=grid_size,
                      fortran_path=fortran_lib)

    @property
    def available(self) -> bool:
        return phys._initialized

    # Direct pass-through to physics_subsystem — no wrapping
    add_body = staticmethod(phys.add_body)
    step = staticmethod(phys.step)
    get_positions = staticmethod(phys.get_positions)
    get_velocities = staticmethod(phys.get_velocities)
    get_contacts = staticmethod(phys.get_contacts)
    get_stats = staticmethod(phys.stats)
    reset = staticmethod(phys.reset)
