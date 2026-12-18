"""
MANTA RAY — WorldStateEmitter (Phase 0)

Emits world state changes as events to the SynapticBus.
Provides structured world snapshots for Dict Engine integration.

Architecture:
  WorldStateEmitter → SynapticBus → Dict Engine (feedback loop)
"""

import time
import json
from dataclasses import dataclass, field
from typing import Optional, Any
from collections import defaultdict


@dataclass
class WorldStateEvent:
    """A world state change event."""
    event_type: str  # entity_spawn, entity_destroy, state_change, perception, action
    entity_id: str = ""
    entity_type: str = ""  # npc, object, environment
    data: dict = field(default_factory=dict)
    tick: int = 0
    timestamp: float = field(default_factory=time.time)
    source: str = "world"
    priority: int = 0  # Higher = more important

    def to_dict(self) -> dict:
        return {
            "event_type": self.event_type,
            "entity_id": self.entity_id,
            "entity_type": self.entity_type,
            "data": self.data,
            "tick": self.tick,
            "timestamp": self.timestamp,
            "source": self.source,
            "priority": self.priority,
        }


@dataclass
class WorldSnapshot:
    """Complete world state at a point in time."""
    tick: int
    timestamp: float
    entities: list[dict] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)
    metrics: dict = field(default_factory=dict)
    npc_states: list[dict] = field(default_factory=list)
    environment: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "tick": self.tick,
            "timestamp": self.timestamp,
            "entities": self.entities,
            "events": self.events,
            "metrics": self.metrics,
            "npc_states": self.npc_states,
            "environment": self.environment,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict())


class WorldStateEmitter:
    """
    Emits world state changes as events.

    Collects:
    - Entity spawns/destruction
    - State changes (position, health, inventory)
    - NPC actions and perceptions
    - Environment changes
    - World metrics (entity count, avg health, etc.)

    Provides:
    - Event emission to SynapticBus
    - World snapshots for Dict Engine
    - Event history for replay
    """

    def __init__(self, max_events: int = 1000, snapshot_interval: int = 10):
        self.max_events = max_events
        self.snapshot_interval = snapshot_interval

        self._events: list[WorldStateEvent] = []
        self._snapshots: list[WorldSnapshot] = []
        self._current_tick = 0
        self._entity_count = 0
        self._npc_count = 0

        self._event_stats: dict[str, int] = defaultdict(int)
        self._listeners: list = []

        self._last_snapshot_tick = 0

    def add_listener(self, callback):
        """Add listener for world state events."""
        self._listeners.append(callback)

    def emit_event(self, event: WorldStateEvent):
        """Emit a world state event."""
        event.tick = self._current_tick
        self._events.append(event)
        self._event_stats[event.event_type] += 1

        # Trim events
        if len(self._events) > self.max_events:
            self._events = self._events[-self.max_events:]

        # Notify listeners
        for listener in self._listeners:
            try:
                listener(event)
            except Exception:
                pass

    def emit_entity_spawn(self, entity_id: str, entity_type: str, data: dict = None):
        """Emit entity spawn event."""
        self._entity_count += 1
        if entity_type == "npc":
            self._npc_count += 1
        self.emit_event(WorldStateEvent(
            event_type="entity_spawn",
            entity_id=entity_id,
            entity_type=entity_type,
            data=data or {},
            priority=2,
        ))

    def emit_entity_destroy(self, entity_id: str, entity_type: str, data: dict = None):
        """Emit entity destroy event."""
        self._entity_count = max(0, self._entity_count - 1)
        if entity_type == "npc":
            self._npc_count = max(0, self._npc_count - 1)
        self.emit_event(WorldStateEvent(
            event_type="entity_destroy",
            entity_id=entity_id,
            entity_type=entity_type,
            data=data or {},
            priority=2,
        ))

    def emit_state_change(self, entity_id: str, entity_type: str, changes: dict):
        """Emit entity state change."""
        self.emit_event(WorldStateEvent(
            event_type="state_change",
            entity_id=entity_id,
            entity_type=entity_type,
            data=changes,
            priority=1,
        ))

    def emit_perception(self, entity_id: str, perception: dict):
        """Emit NPC perception event."""
        self.emit_event(WorldStateEvent(
            event_type="perception",
            entity_id=entity_id,
            entity_type="npc",
            data=perception,
            priority=3,
        ))

    def emit_action(self, entity_id: str, action: dict):
        """Emit NPC action event."""
        self.emit_event(WorldStateEvent(
            event_type="action",
            entity_id=entity_id,
            entity_type="npc",
            data=action,
            priority=3,
        ))

    def emit_environment_change(self, change_type: str, data: dict):
        """Emit environment change event."""
        self.emit_event(WorldStateEvent(
            event_type="environment_change",
            entity_type="environment",
            data={"change_type": change_type, **data},
            priority=2,
        ))

    def tick(self, entities: list = None, npc_states: list = None, environment: dict = None):
        """Advance world state, emit snapshot if interval reached."""
        self._current_tick += 1

        # Take snapshot at interval
        if self._current_tick - self._last_snapshot_tick >= self.snapshot_interval:
            snapshot = self.create_snapshot(entities or [], npc_states or [], environment or {})
            self._snapshots.append(snapshot)
            self._last_snapshot_tick = self._current_tick

            # Trim snapshots
            if len(self._snapshots) > 100:
                self._snapshots = self._snapshots[-100:]

    def create_snapshot(self, entities: list, npc_states: list, environment: dict) -> WorldSnapshot:
        """Create a world snapshot."""
        return WorldSnapshot(
            tick=self._current_tick,
            timestamp=time.time(),
            entities=[e.to_dict() if hasattr(e, 'to_dict') else e for e in entities],
            npc_states=npc_states,
            environment=environment,
            metrics={
                "entity_count": self._entity_count,
                "npc_count": self._npc_count,
                "event_count": len(self._events),
                "event_stats": dict(self._event_stats),
            },
        )

    def get_recent_events(self, count: int = 10) -> list[dict]:
        """Get recent events as dicts."""
        return [e.to_dict() for e in self._events[-count:]]

    def get_latest_snapshot(self) -> Optional[dict]:
        """Get latest world snapshot."""
        if self._snapshots:
            return self._snapshots[-1].to_dict()
        return None

    def get_state_for_dict_engine(self) -> dict:
        """Get world state formatted for Dict Engine."""
        latest = self.get_latest_snapshot()
        env = latest.get("environment", {}) if latest else {}
        metrics = latest.get("metrics", {}) if latest else {}

        return {
            "tick": self._current_tick,
            "entities": self._entity_count,
            "npcs": self._npc_count,
            "recent_events": self.get_recent_events(5),
            "environment": env,
            "metrics": metrics,
        }

    @property
    def event_count(self) -> int:
        return len(self._events)

    @property
    def snapshot_count(self) -> int:
        return len(self._snapshots)

    @property
    def current_tick(self) -> int:
        return self._current_tick
