"""
MANTA Perception Pipeline — Feature extraction → the undisclosed proprietary model encoding.

Takes physics positions and converts them into structured percepts:
1. Feature extraction — what's where, spatial relationships
2. Object classification — walls vs objects vs agents
3. Event detection — collisions, proximity changes
4. NCC encoding — feed features into the undisclosed proprietary model's Neural Cognitive Cloud

Output: Perception report → feeds the undisclosed proprietary model's memory/knowledge graph.
"""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class PerceptObject:
    """A perceived object in the world."""
    id: int
    type: str        # "wall", "object", "agent", "floor"
    position: tuple  # (x, y, z)
    velocity: Optional[tuple] = None
    color: tuple = (150, 150, 150)
    glyph: str = "?"
    label: str = ""
    mass: float = 1.0
    shape: str = "sphere"
    sleeping: bool = False
    confidence: float = 1.0


@dataclass
class PerceptEvent:
    """A detected event in the perception stream."""
    type: str         # "collision", "proximity", "movement_start", "sleep"
    body_a: int
    body_b: int
    details: dict = field(default_factory=dict)
    timestamp: float = 0.0


@dataclass
class PerceptionFrame:
    """Complete perception snapshot for one frame."""
    tick: int = 0
    objects: list = field(default_factory=list)
    events: list = field(default_factory=list)
    spatial_hash: dict = field(default_factory=dict)
    room_map: dict = field(default_factory=dict)
    agent_count: int = 0
    object_count: int = 0
    wall_count: int = 0
    contact_count: int = 0
    summary: str = ""

    def to_ncc_facts(self) -> list:
        """Convert this frame to NCC-ingestible facts.

        SAFETY: All facts are validated before output. Facts with
        confidence below threshold are rejected. Duplicate facts
        (same position + type within same tick) are deduplicated.

        These facts can be fed into the undisclosed proprietary model's Neural Cognitive Cloud
        via ncc_ingest(), but should pass through a validation gate
        on the the undisclosed proprietary model side as well.

        Returns:
            List of validated fact dicts ready for ingestion.
        """
        CONFIDENCE_THRESHOLD = 0.5
        MAX_FACTS_PER_FRAME = 50  # Prevent memory flooding

        facts = []
        seen = set()  # Deduplicate within frame

        def _add(fact_str, category, confidence):
            """Add fact only if above threshold and not duplicate."""
            if confidence < CONFIDENCE_THRESHOLD:
                return
            if len(facts) >= MAX_FACTS_PER_FRAME:
                return
            key = (fact_str, category)
            if key in seen:
                return
            seen.add(key)
            facts.append({
                "fact": fact_str,
                "category": category,
                "confidence": confidence,
                "source": "manta_perception",
                "tick": self.tick
            })

        # Object facts (only moving/sleeping objects, not static walls)
        for obj in self.objects:
            if obj.type in ("object", "agent"):
                # Validate position is reasonable
                px, py, pz = obj.position
                if not (0.0 <= px <= 1.0 and 0.0 <= py <= 1.0):
                    continue  # Reject out-of-bounds positions
                state = "sleeping" if obj.sleeping else "moving"
                _add(
                    f"Object {obj.id} ({obj.type}) at "
                    f"({px:.2f},{py:.2f}) {state}",
                    "perception", obj.confidence
                )

        # Room facts
        for room_name in set(self.room_map.values()):
            objects_in_room = [oid for oid, rn in self.room_map.items()
                              if rn == room_name]
            _add(
                f"Room {room_name} contains {len(objects_in_room)} objects",
                "perception", 0.9
            )

        # Collision events (high confidence — directly from physics)
        for event in self.events:
            if event.type == "collision":
                depth = event.details.get("depth", 0)
                if depth > 0:  # Valid collision only
                    _add(
                        f"Collision between body {event.body_a} and {event.body_b} "
                        f"depth={depth:.4f}",
                        "perception", 0.95
                    )

        return facts


class PerceptionPipeline:
    """
    Converts physics world state into the undisclosed proprietary model percepts.

    This is what the undisclosed proprietary model "sees" — not raw positions, but structured
    understanding of what's happening in the simulated world.

    Usage:
        pipeline = PerceptionPipeline()
        frame = pipeline.process(
            positions={...}, velocities={...},
            contacts=[...], stats={...},
            tick=42
        )
        # frame.summary → "4 agents in 4 rooms, 3 collisions detected"
        # frame.objects → list of perceived objects
        # frame.events → collision events, proximity alerts
    """

    def __init__(self, proximity_threshold: float = 0.15):
        self.proximity_threshold = proximity_threshold
        self._previous_positions = {}
        self._previous_sleeping = set()
        self.tick = 0

    def process(self, positions: dict, velocities: dict,
                contacts: list, stats: dict, tick: int = 0,
                world_data=None) -> PerceptionFrame:
        """Process physics state into a perception frame."""
        self.tick = tick
        frame = PerceptionFrame(tick=tick)

        # Phase 1: Classify objects
        self._classify_objects(frame, positions, velocities, stats)

        # Phase 2: Detect events
        self._detect_events(frame, positions, contacts)

        # Phase 3: Build spatial map
        self._build_spatial_map(frame, positions)

        # Phase 4: Room association
        if world_data:
            self._map_to_rooms(frame, world_data)

        # Phase 5: Generate summary
        frame.summary = self._generate_summary(frame)

        # Cache positions for next frame
        self._previous_positions = dict(positions)
        return frame

    def _classify_objects(self, frame: PerceptionFrame,
                          positions: dict, velocities: dict, stats: dict):
        """Classify each physics body into perceptual categories."""
        # Use actual wall count from world gen instead of magic number 50
        wall_count = 0
        if hasattr(self, '_world_data') and self._world_data:
            wall_count = getattr(self._world_data, 'wall_count', 0)

        for eid, pos in positions.items():
            vel = velocities.get(eid, (0.0, 0.0, 0.0))

            if eid == 0:
                obj_type = "floor"
                glyph = "-"
            elif wall_count > 0 and eid <= wall_count:
                obj_type = "wall"
                glyph = "#"
                frame.wall_count += 1
            else:
                obj_type = "object"
                glyph = "*"
                frame.object_count += 1

            # Check if it's an agent (from world gen labels)
            if hasattr(self, '_world_data') and self._world_data:
                for obj in getattr(self._world_data, 'objects', []):
                    if abs(obj.x - pos[0]) < 1e-4 and abs(obj.y - pos[1]) < 1e-4:
                        obj_type = "agent"  # Was "object" — fix agent classification
                        glyph = "@"
                        break

            sleeping = eid in self._previous_sleeping
            if vel and (abs(vel[0]) < 0.001 and abs(vel[1]) < 0.001):
                self._previous_sleeping.add(eid)
                sleeping = True
            else:
                self._previous_sleeping.discard(eid)

            frame.objects.append(PerceptObject(
                id=eid, type=obj_type, position=pos, velocity=vel,
                glyph=glyph, sleeping=sleeping
            ))

        frame.agent_count = sum(1 for o in frame.objects if o.type == "agent")
        # contact_count set after _detect_events runs

    def _detect_events(self, frame: PerceptionFrame,
                       positions: dict, contacts: list):
        """Detect significant events in the perception stream."""
        self._contacts = contacts
        frame.contact_count = len(contacts)  # Set contact_count here, not in _classify_objects

        # Collision events
        for contact in contacts:
            event = PerceptEvent(
                type="collision",
                body_a=contact.get("a", 0),
                body_b=contact.get("b", 0),
                details={
                    "depth": contact.get("depth", 0),
                    "normal": contact.get("normal", [0, 1, 0])
                },
                timestamp=self.tick * 0.016
            )
            frame.events.append(event)

        # Movement start detection (was sleeping, now moving)
        for eid, pos in positions.items():
            prev = self._previous_positions.get(eid)
            if prev and eid in self._previous_sleeping:
                dx = pos[0] - prev[0]
                dy = pos[1] - prev[1]
                if abs(dx) > 0.001 or abs(dy) > 0.001:
                    frame.events.append(PerceptEvent(
                        type="movement_start",
                        body_a=eid, body_b=-1,
                        details={"delta": (dx, dy)},
                        timestamp=self.tick * 0.016
                    ))

        # Proximity alerts via spatial hash (O(n) instead of O(n²))
        cell_size = self.proximity_threshold
        grid = {}
        for eid, pos in positions.items():
            cx = int(pos[0] / cell_size)
            cy = int(pos[1] / cell_size)
            # Check this cell and 8 neighbors
            checked_pairs = set()
            for dx in (-1, 0, 1):
                for dy in (-1, 0, 1):
                    nc = (cx + dx, cy + dy)
                    if nc in grid:
                        for other_id in grid[nc]:
                            pair = (min(eid, other_id), max(eid, other_id))
                            if pair in checked_pairs:
                                continue
                            checked_pairs.add(pair)
                            opos = positions.get(other_id)
                            if opos is None:
                                continue
                            ddx = pos[0] - opos[0]
                            ddy = pos[1] - opos[1]
                            dist = (ddx*ddx + ddy*ddy) ** 0.5
                            if dist < self.proximity_threshold and dist > 0.01:
                                frame.events.append(PerceptEvent(
                                    type="proximity",
                                    body_a=eid, body_b=other_id,
                                    details={"distance": round(dist, 4)},
                                    timestamp=self.tick * 0.016
                                ))
            # Insert into grid
            key = (cx, cy)
            if key not in grid:
                grid[key] = []
            grid[key].append(eid)

    def _build_spatial_map(self, frame: PerceptionFrame, positions: dict):
        """Build a coarse spatial hash for quick lookup."""
        cell_size = 0.1
        for eid, pos in positions.items():
            cx = int(pos[0] / cell_size)
            cy = int(pos[1] / cell_size)
            cell = (cx, cy)
            if cell not in frame.spatial_hash:
                frame.spatial_hash[cell] = []
            frame.spatial_hash[cell].append(eid)

    def _map_to_rooms(self, frame: PerceptionFrame, world_data):
        """Associate objects with their containing rooms."""
        for obj in frame.objects:
            px, py = obj.position[0], obj.position[1]
            for room in world_data.rooms:
                if (room.x <= px <= room.x + room.w and
                    room.y <= py <= room.y + room.h):
                    frame.room_map[obj.id] = room.name
                    break

    def _generate_summary(self, frame: PerceptionFrame) -> str:
        """Generate a human-readable perception summary."""
        parts = []
        rooms = len(set(frame.room_map.values())) if frame.room_map else "?"
        parts.append(f"Tick {frame.tick}")
        parts.append(f"{frame.object_count} objects")
        parts.append(f"{frame.wall_count} walls")
        if frame.agent_count:
            parts.append(f"{frame.agent_count} agents")
        if frame.contact_count:
            parts.append(f"{frame.contact_count} contacts")

        # Event highlights
        collisions = sum(1 for e in frame.events if e.type == "collision")
        movements = sum(1 for e in frame.events if e.type == "movement_start")
        if collisions:
            parts.append(f"{collisions} collisions")
        if movements:
            parts.append(f"{movements} movements")

        return " | ".join(parts)
