"""
MANTA Phase 8 — Sensory Rendering Module.

Generates rendered sensory data from the ECS world state:
  1. Depth map — distance from viewer to each visible entity
  2. Semantic segmentation — entity type classification in view
  3. Motion saliency — what's moving or changing

Feeds into the perception pipeline and NCC fact generation.
All CPU-only, designed for 23GB RAM laptop.
"""

import math
import time
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class SensoryViewConfig:
    """Configuration for sensory rendering."""
    fov_degrees: float = 90.0
    view_distance: float = 0.5  # 0-1 world coordinate distance
    resolution: int = 32  # angular resolution (bins)
    min_depth: float = 0.001
    max_depth: float = 1.0
    motion_history_frames: int = 5


@dataclass
class DepthSample:
    """Depth reading for a single angular bin."""
    angle: float = 0.0
    distance: float = 0.0
    entity_id: int = -1
    entity_type: str = "empty"


@dataclass
class SemanticLabel:
    """Entity type classification."""
    label: str = "void"  # void, wall, agent, crystal, obstacle, item, unknown
    entity_id: int = -1
    confidence: float = 0.0


@dataclass
class MotionSaliency:
    """Motion saliency for a region."""
    region_x: float = 0.0
    region_y: float = 0.0
    velocity_magnitude: float = 0.0
    direction: float = 0.0  # radians
    entity_id: int = -1


@dataclass
class RenderedView:
    """Complete rendered sensory view from a position."""
    viewer_x: float = 0.0
    viewer_y: float = 0.0
    viewer_angle: float = 0.0  # radians
    depth_map: list[DepthSample] = field(default_factory=list)
    semantic_segments: list[SemanticLabel] = field(default_factory=list)
    motion_saliency: list[MotionSaliency] = field(default_factory=list)
    timestamp: float = 0.0
    entity_count_visible: int = 0
    agent_count_visible: int = 0


def _get_entity_type(entity) -> str:
    """Classify an entity by its tags/components."""
    try:
        if entity.has("tag"):
            tag_name = entity.get("tag").name
            if "memory_crystal" in tag_name:
                return "crystal"
            if "obstacle" in tag_name:
                return "obstacle"
            if "encounter" in tag_name:
                return "agent"
            if "healing" in tag_name:
                return "item"
            if "challenge" in tag_name:
                return "item"
            if "wall" in tag_name:
                return "wall"
        if entity.has("agent"):
            return "agent"
    except Exception:
        pass
    return "unknown"


class SensoryRenderer:
    """
    Renders sensory data from the ECS world state.

    For a given viewer position and facing angle, generates:
    - Depth map (angular sweep, ray-like distance sampling)
    - Semantic segmentation (entity type labels)
    - Motion saliency (velocity-based attention)

    This is what replaces direct ECS queries in the perception pipeline.
    """

    def __init__(self, config: Optional[SensoryViewConfig] = None):
        self.config = config or SensoryViewConfig()
        self._position_history: dict[int, list[tuple[float, float, float]]] = {}
        self._render_count = 0

    def render(self, world, viewer_x: float, viewer_y: float,
               viewer_angle: float = 0.0) -> RenderedView:
        """
        Render a full sensory view from the given position.

        Args:
            world: ECS World instance
            viewer_x, viewer_y: Viewer position (0-1 coords)
            viewer_angle: Facing direction in radians (0 = right, pi/2 = up)

        Returns:
            RenderedView with depth map, segments, and saliency
        """
        self._render_count += 1
        view = RenderedView(
            viewer_x=viewer_x,
            viewer_y=viewer_y,
            viewer_angle=viewer_angle,
            timestamp=time.time(),
        )

        entities = list(world.entities.values())
        if not entities:
            return view

        visible = self._filter_visible(entities, viewer_x, viewer_y, viewer_angle)
        view.entity_count_visible = len(visible)
        view.agent_count_visible = sum(
            1 for e in visible if _get_entity_type(e) == "agent"
        )

        view.depth_map = self._compute_depth_map(
            visible, viewer_x, viewer_y, viewer_angle
        )
        view.semantic_segments = self._compute_semantic_segments(
            visible, viewer_x, viewer_y, viewer_angle, view.depth_map
        )
        view.motion_saliency = self._compute_motion_saliency(
            visible, viewer_x, viewer_y
        )

        return view

    def render_entity_view(self, world, entity) -> Optional[RenderedView]:
        """Render from the perspective of a game entity."""
        try:
            if entity.has("transform"):
                t = entity.get("transform")
                angle = 0.0
                if entity.has("velocity"):
                    v = entity.get("velocity")
                    if v.vx != 0 or v.vy != 0:
                        angle = math.atan2(v.vy, v.vx)
                return self.render(world, t.x, t.y, angle)
        except Exception:
            pass
        return None

    def to_ncc_facts(self, view: RenderedView, npc_id: str = "",
                     tick: int = 0) -> list[dict]:
        """
        Convert rendered view into NCC fact descriptors.

        Each fact is a dict with: fact, category, confidence, source.

        These feed into MCPFactPublisher.publish_batch().
        """
        facts = []

        for seg in view.semantic_segments:
            if seg.confidence > 0.3:
                facts.append({
                    "fact": f"Manta NPC {npc_id} sees: {seg.label} entity {seg.entity_id} "
                            f"(conf={seg.confidence:.2f})",
                    "category": "perception",
                    "confidence": seg.confidence,
                    "source": "manta_sensory",
                })

        for mot in view.motion_saliency:
            if mot.velocity_magnitude > 0.01:
                facts.append({
                    "fact": f"Manta NPC {npc_id} detects motion: "
                            f"entity {mot.entity_id} moving at {mot.velocity_magnitude:.3f} "
                            f"heading {mot.direction:.2f} rad",
                    "category": "perception",
                    "confidence": min(1.0, mot.velocity_magnitude * 10.0),
                    "source": "manta_sensory",
                })

        return facts

    def _filter_visible(self, entities: list, vx: float, vy: float,
                        angle: float) -> list:
        """Filter entities within view distance and field of view."""
        visible = []
        half_fov = math.radians(self.config.fov_degrees / 2.0)
        max_d = self.config.view_distance

        for e in entities:
            try:
                if not e.has("transform"):
                    continue
                t = e.get("transform")
                dx = t.x - vx
                dy = t.y - vy
                dist = math.sqrt(dx * dx + dy * dy)
                if dist > max_d:
                    continue
                if dist < self.config.min_depth:
                    continue

                to_entity = math.atan2(dy, dx)
                angle_diff = (to_entity - angle + math.pi) % (2 * math.pi) - math.pi
                if abs(angle_diff) <= half_fov:
                    visible.append(e)
            except Exception:
                pass

        return visible

    def _compute_depth_map(self, entities: list, vx: float, vy: float,
                           angle: float) -> list[DepthSample]:
        """Sweep angular bins to build depth map."""
        samples = []
        res = self.config.resolution
        half_fov = math.radians(self.config.fov_degrees / 2.0)

        for i in range(res):
            frac = i / (res - 1) - 0.5
            bin_angle = angle + frac * half_fov * 2.0

            closest_dist = self.config.max_depth
            closest_id = -1
            closest_type = "empty"

            for e in entities:
                try:
                    t = e.get("transform")
                    dx = t.x - vx
                    dy = t.y - vy
                    dist = math.sqrt(dx * dx + dy * dy)
                    to_entity = math.atan2(dy, dx)
                    ad = (to_entity - bin_angle + math.pi) % (2 * math.pi) - math.pi
                    angular_error = abs(ad)

                    if angular_error < (math.pi / res) and dist < closest_dist:
                        closest_dist = dist
                        closest_id = e.id
                        closest_type = _get_entity_type(e)
                except Exception:
                    pass

            samples.append(DepthSample(
                angle=bin_angle,
                distance=closest_dist,
                entity_id=closest_id,
                entity_type=closest_type,
            ))

        return samples

    def _compute_semantic_segments(self, entities: list, vx: float, vy: float,
                                   angle: float,
                                   depth_map: list[DepthSample]) -> list[SemanticLabel]:
        """Label visible entities with type and confidence."""
        segments = []
        for e in entities:
            try:
                t = e.get("transform")
                dx = t.x - vx
                dy = t.y - vy
                dist = math.sqrt(dx * dx + dy * dy)
                etype = _get_entity_type(e)

                confidence = max(0.1, 1.0 - dist / self.config.view_distance)
                if etype in ("agent", "crystal", "obstacle"):
                    confidence *= 1.2

                segments.append(SemanticLabel(
                    label=etype,
                    entity_id=e.id,
                    confidence=min(1.0, confidence),
                ))
            except Exception:
                pass

        return segments

    def _compute_motion_saliency(self, entities: list, vx: float, vy: float) -> list[MotionSaliency]:
        """Detect motion from entity position history."""
        now = time.time()
        saliency = []

        for e in entities:
            try:
                if not e.has("transform") or not e.has("velocity"):
                    continue

                t = e.get("transform")
                vel = e.get("velocity")
                mag = math.sqrt(vel.vx * vel.vx + vel.vy * vel.vy)

                if mag < 0.001:
                    continue

                direction = math.atan2(vel.vy, vel.vx)

                history = self._position_history.get(e.id, [])
                history.append((t.x, t.y, now))
                if len(history) > self.config.motion_history_frames:
                    history.pop(0)
                self._position_history[e.id] = history

                recent_motion = 0.0
                if len(history) >= 2:
                    prev_x, prev_y, prev_t = history[-2]
                    dt = now - prev_t
                    if dt > 0:
                        ddx = t.x - prev_x
                        ddy = t.y - prev_y
                        recent_motion = math.sqrt(ddx * ddx + ddy * ddy) / dt

                saliency.append(MotionSaliency(
                    region_x=t.x,
                    region_y=t.y,
                    velocity_magnitude=mag,
                    direction=direction,
                    entity_id=e.id,
                ))
            except Exception:
                pass

        return saliency

    def reset(self):
        """Clear position history between runs."""
        self._position_history.clear()
        self._render_count = 0

    def get_stats(self) -> dict:
        return {
            "renders": self._render_count,
            "tracked_entities": len(self._position_history),
            "config": {
                "fov": self.config.fov_degrees,
                "resolution": self.config.resolution,
                "view_distance": self.config.view_distance,
            },
        }