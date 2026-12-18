"""
MANTA RAY — SynapticBus (Phase 0)

Event bus for routing world state between Manta-Ray and Dict Engine.
Handles bidirectional communication with priority queues.

Architecture:
  WorldStateEmitter → SynapticBus → Dict Engine (feedback)
  Dict Engine → SynapticBus → WorldManipulator (injections)
"""

import time
import json
from dataclasses import dataclass, field
from typing import Optional, Any, Callable
from collections import defaultdict
from queue import PriorityQueue
import threading


@dataclass
class SynapticEvent:
    """An event on the SynapticBus."""
    event_type: str
    data: dict = field(default_factory=dict)
    source: str = ""  # manta, dict_engine, external
    target: str = ""  # manta, dict_engine, all
    priority: int = 0  # Higher = more important
    timestamp: float = field(default_factory=time.time)
    tick: int = 0
    id: str = ""

    def __lt__(self, other):
        return self.priority > other.priority  # Higher priority first

    def to_dict(self) -> dict:
        return {
            "event_type": self.event_type,
            "data": self.data,
            "source": self.source,
            "target": self.target,
            "priority": self.priority,
            "timestamp": self.timestamp,
            "tick": self.tick,
            "id": self.id,
        }


class SynapticBus:
    """
    Bidirectional event bus for Manta-Ray ↔ Dict Engine.

    Features:
    - Priority queue ordering
    - Source/target routing
    - Event history and replay
    - Statistics tracking
    - Thread-safe operations
    """

    def __init__(self, max_queue_size: int = 1000, max_history: int = 500):
        self.max_queue_size = max_queue_size
        self.max_history = max_history

        self._queue = PriorityQueue(maxsize=max_queue_size)
        self._history: list[SynapticEvent] = []
        self._listeners: dict[str, list[Callable]] = defaultdict(list)
        self._global_listeners: list[Callable] = []

        self._event_count = 0
        self._dispatch_count = 0
        self._drop_count = 0

        self._lock = threading.Lock()
        self._running = False

        self._event_stats: dict[str, int] = defaultdict(int)
        self._source_stats: dict[str, int] = defaultdict(int)

    def emit(self, event: SynapticEvent):
        """Emit an event to the bus."""
        with self._lock:
            try:
                self._queue.put_nowait(event)
                self._event_count += 1
                self._event_stats[event.event_type] += 1
                self._source_stats[event.source] += 1
            except Exception:
                self._drop_count += 1

    def emit_simple(self, event_type: str, data: dict = None, source: str = "",
                    target: str = "all", priority: int = 0):
        """Emit a simple event."""
        self.emit(SynapticEvent(
            event_type=event_type,
            data=data or {},
            source=source,
            target=target,
            priority=priority,
        ))

    def on(self, event_type: str, callback: Callable):
        """Register listener for specific event type."""
        self._listeners[event_type].append(callback)

    def on_all(self, callback: Callable):
        """Register listener for all events."""
        self._global_listeners.append(callback)

    def remove_listener(self, callback: Callable):
        """Remove a listener."""
        for event_type in list(self._listeners.keys()):
            if callback in self._listeners[event_type]:
                self._listeners[event_type].remove(callback)
        if callback in self._global_listeners:
            self._global_listeners.remove(callback)

    def dispatch(self, max_events: int = 100):
        """Dispatch events from queue to listeners."""
        dispatched = 0
        while not self._queue.empty() and dispatched < max_events:
            try:
                event = self._queue.get_nowait()

                # Check routing — empty target means broadcast to all
                if event.target and event.target not in ("all", "manta", "dict_engine"):
                    continue

                # Store in history
                self._history.append(event)
                if len(self._history) > self.max_history:
                    self._history = self._history[-self.max_history:]

                # Dispatch to type listeners
                for callback in self._listeners.get(event.event_type, []):
                    try:
                        callback(event)
                    except Exception:
                        pass

                # Dispatch to global listeners
                for callback in self._global_listeners:
                    try:
                        callback(event)
                    except Exception:
                        pass

                self._dispatch_count += 1
                dispatched += 1

            except Exception:
                break

        return dispatched

    def get_history(self, count: int = 10, event_type: str = None) -> list[dict]:
        """Get recent events from history."""
        events = self._history
        if event_type:
            events = [e for e in events if e.event_type == event_type]
        return [e.to_dict() for e in events[-count:]]

    def get_stats(self) -> dict:
        """Get bus statistics."""
        return {
            "event_count": self._event_count,
            "dispatch_count": self._dispatch_count,
            "drop_count": self._drop_count,
            "queue_size": self._queue.qsize(),
            "history_size": len(self._history),
            "event_stats": dict(self._event_stats),
            "source_stats": dict(self._source_stats),
        }

    def clear(self):
        """Clear queue and history."""
        with self._lock:
            while not self._queue.empty():
                try:
                    self._queue.get_nowait()
                except Exception:
                    break
            self._history.clear()

    def start(self):
        """Start the bus dispatch loop."""
        self._running = True

    def stop(self):
        """Stop the bus dispatch loop."""
        self._running = False

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def queue_size(self) -> int:
        return self._queue.qsize()

    @property
    def history_size(self) -> int:
        return len(self._history)


class MantaDictBridge:
    """
    Bridge between Manta-Ray WorldStateEmitter and Dict Engine.

    Routes:
    - Manta world events → Dict Engine (for context-aware generation)
    - Dict Engine responses → Manta world modifications
    """

    def __init__(self, bus: SynapticBus, world_emitter=None):
        self.bus = bus
        self.world_emitter = world_emitter

        self._last_world_state = {}
        self._injections = []

        # Register listeners
        self.bus.on("world_state_update", self._on_world_state)
        self.bus.on("dict_response", self._on_dict_response)

    def _on_world_state(self, event: SynapticEvent):
        """Handle world state update from Manta."""
        self._last_world_state = event.data

        # Forward to Dict Engine
        self.bus.emit_simple(
            "context_update",
            data=self._format_for_dict_engine(event.data),
            source="manta",
            target="dict_engine",
            priority=1,
        )

    def _on_dict_response(self, event: SynapticEvent):
        """Handle response from Dict Engine."""
        response = event.data

        # Check for world injections
        if "injections" in response:
            for injection in response["injections"]:
                self._apply_injection(injection)

        # Store for Manta consumption
        self._injections.append(response)
        if len(self._injections) > 100:
            self._injections = self._injections[-100:]

    def _format_for_dict_engine(self, world_state: dict) -> dict:
        """Format world state for Dict Engine consumption."""
        return {
            "entities": world_state.get("entity_count", 0),
            "npcs": world_state.get("npc_count", 0),
            "events": world_state.get("recent_events", []),
            "environment": world_state.get("environment", {}),
            "metrics": world_state.get("metrics", {}),
        }

    def _apply_injection(self, injection: dict):
        """Apply a world injection from Dict Engine."""
        # Emit event for Manta to process
        self.bus.emit_simple(
            "world_injection",
            data=injection,
            source="dict_engine",
            target="manta",
            priority=2,
        )

    def get_world_context(self) -> dict:
        """Get current world context for generation."""
        return self._last_world_state

    def get_pending_injections(self) -> list[dict]:
        """Get pending world injections."""
        injections = self._injections.copy()
        self._injections.clear()
        return injections
