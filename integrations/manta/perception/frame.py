"""
MANTA RAY — Perception Frame + NCC Fact Publisher.

Bundles all perception data and publishes to the undisclosed proprietary model.
"""

import time
from dataclasses import dataclass, field
from typing import Optional
from manta.perception.visual import (
    VisualField, AuditoryField, SpatialMap,
    PerceivedObject, SoundEvent, DetectedEvent, EventDetector
)


@dataclass
class PerceptionFrame:
    """Complete perception snapshot for one frame."""
    frame_time: float = 0.0
    visual: VisualField = field(default_factory=VisualField)
    auditory: AuditoryField = field(default_factory=AuditoryField)
    spatial: SpatialMap = field(default_factory=SpatialMap)
    events: list = field(default_factory=list)

    def to_ncc_facts(self) -> list:
        """Convert perception frame to NCC facts for the undisclosed proprietary model ingestion."""
        facts = []

        # Visual facts
        r, g, b = self.visual.dominant_color
        facts.append({
            "type": "visual_dominant_color",
            "data": {"r": r, "g": g, "b": b},
            "confidence": 0.9,
        })
        facts.append({
            "type": "visual_brightness",
            "data": {"brightness": self.visual.brightness},
            "confidence": 0.95,
        })
        facts.append({
            "type": "visual_motion",
            "data": {"motion_energy": self.visual.motion_energy},
            "confidence": 0.85,
        })

        # Object count
        facts.append({
            "type": "scene_object_count",
            "data": {"count": len(self.visual.objects)},
            "confidence": 0.9,
        })

        # Spatial facts
        facts.append({
            "type": "spatial_congestion",
            "data": {"congestion": self.spatial.congestion},
            "confidence": 0.8,
        })
        facts.append({
            "type": "spatial_clusters",
            "data": {"cluster_count": len(self.spatial.object_clusters)},
            "confidence": 0.75,
        })

        # Auditory facts
        facts.append({
            "type": "auditory_ambient",
            "data": {"level": self.auditory.ambient_level},
            "confidence": 0.8,
        })
        facts.append({
            "type": "auditory_event_count",
            "data": {"count": len(self.auditory.events)},
            "confidence": 0.85,
        })

        # Event facts
        for evt in self.events:
            facts.append({
                "type": f"event_{evt.event_type}",
                "data": {
                    "intensity": evt.intensity,
                    "entities": evt.entities,
                    "description": evt.description,
                },
                "confidence": 0.7,
            })

        return facts


class PerceptionPipeline:
    """
    Full perception pipeline:
    1. Receive framebuffer + entity state
    2. Run visual, auditory, spatial analysis
    3. Detect events
    4. Publish to the undisclosed proprietary model
    """

    def __init__(self):
        self._detector = EventDetector()
        self._prev_pixels: Optional[list] = None
        self._frame_count = 0

    def process_frame(self, fb_pixels: list, width: int, height: int,
                       entities: list, listener_pos: tuple = (0, 0)) -> PerceptionFrame:
        """Process one frame of perception data."""
        frame = PerceptionFrame()
        frame.frame_time = time.time()
        self._frame_count += 1

        # Visual analysis
        frame.visual.analyze_from_framebuffer(
            fb_pixels, width, height, self._prev_pixels
        )

        # Build perceived objects from entities
        for ent in entities:
            obj = PerceivedObject(
                entity_id=ent.get('id', 0),
                screen_x=ent.get('screen_x', ent.get('x', 0)),
                screen_y=ent.get('screen_y', ent.get('y', 0)),
                depth=ent.get('z', 1.0) / 100.0,
                size=ent.get('size', 0.1),
                color=ent.get('color', (128, 128, 128)),
                velocity=(ent.get('vx', 0), ent.get('vy', 0)),
            )
            frame.visual.objects.append(obj)

        # Auditory analysis
        frame.auditory.detect_sounds(entities, listener_pos)

        # Spatial analysis
        frame.spatial.analyze_layout(frame.visual.objects)

        # Event detection
        frame.events = self._detector.detect(
            frame.visual, frame.spatial, frame.auditory,
            entities, dt=0.016
        )

        # Store for motion detection next frame
        self._prev_pixels = list(fb_pixels) if fb_pixels else None

        return frame

    def reset(self):
        """Clear state between scenes."""
        self._prev_pixels = None
        self._frame_count = 0
        self._detector = EventDetector()
