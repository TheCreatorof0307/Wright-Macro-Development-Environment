#!/usr/bin/env python3
"""Manta -> Wright MDE Intelligent World Modelling bridge.

Converts Manta's deterministic procedural world model (WorldGenerator:
rooms, corridors, objects in normalized world space) into a Wright CAD
world plan: a JSON document of primitive bodies with millimetre dimensions,
translations, rotations, and colors. Wright's kernel applies the plan as
authenticated CAD bodies in one transaction.

Usage:
    python3 manta/wright_world.py --seed 42 --rooms 8 --size-m 80

All units emitted to Wright are millimetres. World coordinates are centered
at the origin, with ground top at z = 0. Deterministic for a given seed.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from typing import Any

MANTA_PARENT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if MANTA_PARENT not in sys.path:
    sys.path.insert(0, MANTA_PARENT)

from manta.core.world_generator import WorldGenerator  # noqa: E402

MAX_BODIES = 512
MAX_DIM_MM = 100000.0

BUILDING_COLORS = [
    "#8a9bb0", "#a89478", "#7f9a8c", "#9a839f", "#b39b7a", "#7e8aa8",
]
ROAD_COLOR = "#565d69"
GROUND_COLOR = "#3f6b4a"
TRUNK_COLOR = "#5b4636"


def _clamp(v: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, v))


def _hex(rgb: tuple[int, int, int]) -> str:
    return "#{:02x}{:02x}{:02x}".format(
        int(_clamp(rgb[0], 0, 255)),
        int(_clamp(rgb[1], 0, 255)),
        int(_clamp(rgb[2], 0, 255)),
    )


def _rounded(v: float) -> float:
    return round(float(v), 3)


def build_plan(seed: int = 42, rooms: int = 8, size_m: float = 80.0) -> dict[str, Any]:
    """Generate a deterministic Wright CAD world plan from Manta."""
    seed = int(_clamp(int(seed), 0, 1_000_000))
    rooms = int(_clamp(int(rooms), 3, 24))
    size_m = _clamp(float(size_m), 20.0, 100.0)
    size_mm = size_m * 1000.0

    # Scale room footprint targets with requested room count so the Manta
    # generator reliably fits the full layout inside normalized world space.
    pack = math.sqrt(0.28 / rooms)
    max_size = max(0.06, min(0.25, pack))
    min_size = max(0.035, max_size * 0.55)
    gap = max(0.015, min(0.05, max_size * 0.22))
    world = WorldGenerator(seed=seed).generate(
        num_rooms=rooms,
        min_size=min_size,
        max_size=max_size,
        min_gap=gap,
    )
    bodies: list[dict[str, Any]] = []

    def add(name: str, shape: str, params: dict[str, float], color: str,
            translate: tuple[float, float, float] = (0.0, 0.0, 0.0),
            rotate: tuple[float, float, float] = (0.0, 0.0, 0.0)) -> None:
        if len(bodies) >= MAX_BODIES:
            raise ValueError(f"world plan exceeds Wright body limit ({MAX_BODIES})")
        def encode_param(key: str, value: float) -> float | int:
            if key == "segments" or key.endswith("_segments"):
                return int(round(value))
            return _rounded(value)

        body: dict[str, Any] = {
            "name": name,
            "shape": shape,
            "params": {k: encode_param(k, v) for k, v in params.items()},
            "color": color,
            "translate": [_rounded(v) for v in translate],
        }
        if any(abs(v) > 1e-9 for v in rotate):
            body["rotate_deg"] = [_rounded(v) for v in rotate]
        bodies.append(body)

    # Ground slab: top surface at z = 0.
    slab_t = 400.0
    add(
        "Manta Ground",
        "box",
        {"size_x": size_mm, "size_y": size_mm, "size_z": slab_t},
        GROUND_COLOR,
        (0.0, 0.0, -slab_t / 2.0),
    )

    # Rooms become buildings with wedge roofs.
    for idx, room in enumerate(world.rooms):
        cx = (room.x + room.w / 2.0 - 0.5) * size_mm
        cy = (room.y + room.h / 2.0 - 0.5) * size_mm
        bw = max(1400.0, min(room.w * size_mm * 0.82, MAX_DIM_MM))
        bd = max(1400.0, min(room.h * size_mm * 0.82, MAX_DIM_MM))
        floors = 2 + ((seed * 131 + idx * 7919) % 4)
        bh = 2800.0 * floors
        color = BUILDING_COLORS[(seed + idx) % len(BUILDING_COLORS)]
        add(
            f"Manta Building R{idx}",
            "box",
            {"size_x": bw, "size_y": bd, "size_z": bh},
            color,
            (cx, cy, bh / 2.0),
        )
        roof_h = 900.0 + ((seed + idx * 37) % 4) * 250.0
        add(
            f"Manta Roof R{idx}",
            "wedge",
            {"size_x": min(bw * 1.08, MAX_DIM_MM),
             "size_y": min(bd * 1.08, MAX_DIM_MM),
             "size_z": roof_h},
            color,
            (cx, cy, bh + roof_h / 2.0 - 80.0),
        )

    # Manta corridors become road strips (split when longer than 90 m).
    road_index = 0
    for corridor in world.corridors:
        x1 = (corridor.x1 - 0.5) * size_mm
        y1 = (corridor.y1 - 0.5) * size_mm
        x2 = (corridor.x2 - 0.5) * size_mm
        y2 = (corridor.y2 - 0.5) * size_mm
        dx, dy = x2 - x1, y2 - y1
        length = math.hypot(dx, dy)
        if length < 100.0:
            continue
        width_mm = max(2400.0, min(corridor.width * size_mm, 9000.0))
        angle = math.degrees(math.atan2(dy, dx))
        segments = max(1, int(math.ceil(length / 90000.0)))
        seg_len = length / segments
        ux, uy = dx / length, dy / length
        for seg in range(segments):
            mid_t = (seg + 0.5) * seg_len
            mx = x1 + ux * mid_t
            my = y1 + uy * mid_t
            add(
                f"Manta Road {road_index}",
                "box",
                {"size_x": seg_len, "size_y": width_mm, "size_z": 120.0},
                ROAD_COLOR,
                (mx, my, 60.0),
                (0.0, 0.0, angle),
            )
            road_index += 1

    # Manta objects become trees (sphere) and crates (box).
    for idx, obj in enumerate(world.objects):
        ox = (obj.x - 0.5) * size_mm
        oy = (obj.y - 0.5) * size_mm
        radius_mm = _clamp(obj.radius * size_mm, 500.0, 3600.0)
        obj_color = _hex(obj.color)
        if obj.shape == "sphere":
            trunk_h = max(1200.0, radius_mm * 1.25)
            trunk_r = max(140.0, radius_mm * 0.14)
            add(
                f"Manta Tree {idx} Trunk",
                "cylinder",
                {"radius": trunk_r, "height": trunk_h, "segments": 12},
                TRUNK_COLOR,
                (ox, oy, trunk_h / 2.0),
            )
            add(
                f"Manta Tree {idx} Canopy",
                "sphere",
                {"radius": radius_mm, "lat_segments": 10, "lon_segments": 14},
                obj_color,
                (ox, oy, trunk_h + radius_mm * 0.65),
            )
        else:
            box_size = max(700.0, radius_mm * 1.8)
            add(
                f"Manta Crate {idx}",
                "box",
                {"size_x": box_size, "size_y": box_size, "size_z": box_size},
                obj_color,
                (ox, oy, box_size / 2.0),
            )

    return {
        "generator": "manta-worldgen-v1",
        "source": "manta.core.world_generator.WorldGenerator",
        "seed": seed,
        "rooms": len(world.rooms),
        "corridors": len(world.corridors),
        "objects": len(world.objects),
        "size_m": size_m,
        "bounds_mm": [size_mm, size_mm],
        "body_count": len(bodies),
        "bodies": bodies,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--rooms", type=int, default=8)
    parser.add_argument("--size-m", type=float, default=80.0)
    args = parser.parse_args(argv)
    plan = build_plan(seed=args.seed, rooms=args.rooms, size_m=args.size_m)
    json.dump(plan, sys.stdout, separators=(",", ":"), sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
