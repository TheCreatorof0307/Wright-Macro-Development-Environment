"""
MANTA RAY — Perception Module.

Turns rendered frames into structured perception data for the undisclosed proprietary model.
This is the eyes and ears of the cognitive sandbox.

Perception pipeline:
1. Visual processing — detect objects, colors, motion in frame
2. Auditory processing — detect sound events, direction, volume
3. Spatial reasoning — understand layout, distances, occlusion
4. Event detection — recognize patterns (collision, proximity, change)

Output: PerceptionFrame → to_ncc_facts() → the undisclosed proprietary model ingestion
"""

import math
import time
from dataclasses import dataclass, field
from typing import Optional


# ──────────────────────────────────────────────────────────────
# VISUAL PERCEPTION
# ──────────────────────────────────────────────────────────────

@dataclass
class PerceivedObject:
    """An object detected in the visual field."""
    entity_id: int = 0
    screen_x: float = 0.0
    screen_y: float = 0.0
    depth: float = 1.0  # 0=near, 1=far
    size: float = 0.0  # Normalized screen size
    color: tuple = (128, 128, 128)
    velocity: tuple = (0.0, 0.0)  # Screen-space velocity
    visible: bool = True
    occluded: bool = False
    confidence: float = 1.0


@dataclass
class VisualField:
    """Complete visual perception for one frame."""
    frame_time: float = 0.0
    objects: list = field(default_factory=list)
    dominant_color: tuple = (0, 0, 0)
    brightness: float = 0.0
    motion_energy: float = 0.0  # Total pixel change from last frame
    scene_complexity: float = 0.0  # Shannon entropy approximation
    occlusion_rate: float = 0.0  # % of objects partially hidden

    def analyze_from_framebuffer(self, fb_pixels: list, width: int, height: int,
                                  prev_pixels: Optional[list] = None):
        """Extract visual stats from raw framebuffer."""
        if not fb_pixels:
            return

        total_r, total_g, total_b = 0, 0, 0
        pixel_count = len(fb_pixels) // 3

        # Sample for dominant color + brightness
        step = max(1, pixel_count // 100)  # Sample ~100 pixels
        samples = 0
        for i in range(0, pixel_count, step):
            p = i * 3
            r, g, b = fb_pixels[p], fb_pixels[p+1], fb_pixels[p+2]
            total_r += r
            total_g += g
            total_b += b
            samples += 1

        if samples > 0:
            self.dominant_color = (
                total_r // samples,
                total_g // samples,
                total_b // samples,
            )
            self.brightness = (total_r + total_g + total_b) / (samples * 3 * 255)

        # Motion energy (compare with previous frame)
        if prev_pixels and len(prev_pixels) == len(fb_pixels):
            diff_sum = 0
            diff_samples = 0
            for i in range(0, pixel_count, step * 4):  # Even sparser for speed
                p = i * 3
                dr = fb_pixels[p] - prev_pixels[p]
                dg = fb_pixels[p+1] - prev_pixels[p+1]
                db = fb_pixels[p+2] - prev_pixels[p+2]
                diff_sum += abs(dr) + abs(dg) + abs(db)
                diff_samples += 1
            if diff_samples > 0:
                self.motion_energy = diff_sum / (diff_samples * 3 * 255)


# ──────────────────────────────────────────────────────────────
# AUDITORY PERCEPTION
# ──────────────────────────────────────────────────────────────

@dataclass
class SoundEvent:
    """A detected sound event."""
    source_entity: int = 0
    direction: float = 0.0  # Angle in radians, 0 = front
    distance: float = 1.0
    volume: float = 0.0  # 0-1
    frequency: float = 440.0  # Dominant frequency
    duration: float = 0.1
    category: str = "ambient"  # ambient, impact, voice, mechanical


@dataclass
class AuditoryField:
    """Complete auditory perception."""
    frame_time: float = 0.0
    events: list = field(default_factory=list)
    ambient_level: float = 0.0
    directionality: float = 0.0  # How directional the sound field is

    def detect_sounds(self, entities: list, listener_pos: tuple):
        """Generate sound events from entity physics state."""
        self.events.clear()
        for ent in entities:
            speed = math.sqrt(ent.get('vx', 0)**2 + ent.get('vy', 0)**2)
            if speed > 0.5:  # Moving entities produce sound
                dx = ent.get('x', 0) - listener_pos[0]
                dy = ent.get('y', 0) - listener_pos[1]
                dist = math.sqrt(dx*dx + dy*dy) + 0.1
                volume = min(1.0, speed / (dist * 2))

                self.events.append(SoundEvent(
                    source_entity=ent.get('id', 0),
                    direction=math.atan2(dy, dx),
                    distance=dist,
                    volume=volume,
                    frequency=200 + speed * 50,
                    duration=0.1,
                    category="mechanical" if speed > 2 else "ambient",
                ))

        self.ambient_level = sum(e.volume for e in self.events) / max(1, len(self.events))


# ──────────────────────────────────────────────────────────────
# SPATIAL REASONING
# ──────────────────────────────────────────────────────────────

@dataclass
class SpatialMap:
    """Understanding of the 3D layout of the scene."""
    room_bounds: tuple = ((-10, -10), (10, 10))  # (min_x, min_z), (max_x, max_z)
    object_clusters: list = field(default_factory=list)  # Groups of nearby objects
    navigable_area: float = 0.0
    congestion: float = 0.0  # How crowded the space is
    nearest_object_dist: float = float('inf')
    avg_object_spacing: float = 0.0

    def analyze_layout(self, objects: list):
        """Compute spatial statistics from object positions."""
        if len(objects) < 2:
            self.congestion = 0.0
            self.avg_object_spacing = 0.0
            return

        # Pairwise distances
        distances = []
        for i in range(len(objects)):
            for j in range(i+1, len(objects)):
                dx = objects[i].screen_x - objects[j].screen_x
                dy = objects[i].screen_y - objects[j].screen_y
                distances.append(math.sqrt(dx*dx + dy*dy))

        if distances:
            self.avg_object_spacing = sum(distances) / len(distances)
            self.nearest_object_dist = min(distances)
            # Congestion: inverse of avg spacing, normalized
            self.congestion = 1.0 / (1.0 + self.avg_object_spacing)

        # Simple clustering: objects within threshold distance
        threshold = self.avg_object_spacing * 0.5
        self.object_clusters = self._cluster(objects, threshold)

    def _cluster(self, objects, threshold):
        """Simple distance-based clustering."""
        clusters = []
        assigned = set()

        for i, obj in enumerate(objects):
            if i in assigned:
                continue
            cluster = [obj.entity_id]
            assigned.add(i)
            for j, other in enumerate(objects):
                if j in assigned:
                    continue
                dx = obj.screen_x - other.screen_x
                dy = obj.screen_y - other.screen_y
                if math.sqrt(dx*dx + dy*dy) < threshold:
                    cluster.append(other.entity_id)
                    assigned.add(j)
            if len(cluster) > 1:
                clusters.append(cluster)

        return clusters


# ──────────────────────────────────────────────────────────────
# EVENT DETECTION
# ──────────────────────────────────────────────────────────────

@dataclass
class DetectedEvent:
    """A significant event detected in the scene."""
    event_type: str = ""  # collision, proximity, visibility_change, motion_burst
    entities: list = field(default_factory=list)
    intensity: float = 0.0
    timestamp: float = 0.0
    description: str = ""


class EventDetector:
    """Detects significant events from perception data."""

    def __init__(self):
        self._prev_positions = {}
        self._events: list = []

    def detect(self, visual: VisualField, spatial: SpatialMap,
               auditory: AuditoryField, entities: list, dt: float) -> list:
        """Run all event detectors, return list of DetectedEvent."""
        self._events.clear()

        # Collision detection (objects very close)
        if spatial.nearest_object_dist < 0.3 and spatial.nearest_object_dist != float('inf'):
            self._events.append(DetectedEvent(
                event_type="proximity",
                intensity=1.0 - spatial.nearest_object_dist,
                timestamp=time.time(),
                description=f"Objects within {spatial.nearest_object_dist:.2f} units",
            ))

        # Motion burst detection
        if visual.motion_energy > 0.3:
            self._events.append(DetectedEvent(
                event_type="motion_burst",
                intensity=visual.motion_energy,
                timestamp=time.time(),
                description=f"High motion energy: {visual.motion_energy:.2f}",
            ))

        # Loud sound event
        for sound in auditory.events:
            if sound.volume > 0.7:
                self._events.append(DetectedEvent(
                    event_type="loud_sound",
                    entities=[sound.source_entity],
                    intensity=sound.volume,
                    timestamp=time.time(),
                    description=f"Loud {sound.category} sound from entity {sound.source_entity}",
                ))

        # High congestion
        if spatial.congestion > 0.7:
            self._events.append(DetectedEvent(
                event_type="crowding",
                intensity=spatial.congestion,
                timestamp=time.time(),
                description=f"Scene congestion: {spatial.congestion:.2f}",
            ))

        return self._events