"""
MANTA RAY — Engine Subsystems.

Event bus, save/load, lighting/events system, debug tools.
All designed to work with both compiled-library and Python-fallback modes.
"""

import os
import time
import json
import random
from dataclasses import dataclass, field
from typing import Optional, Any, Callable
from collections import defaultdict


# ──────────────────────────────────────────────────────────────
# EVENT BUS — Type-safe, priority-ordered
# ──────────────────────────────────────────────────────────────

@dataclass
class Event:
    """Base event."""
    type: str = "event"
    data: dict = field(default_factory=dict)
    timestamp: float = field(default_factory=time.perf_counter)
    source: str = ""

    def __repr__(self):
        return f"Event({self.type}, {self.data})"


class EventBus:
    """
    Priority event bus with synchronous and queued dispatch.
    """

    def __init__(self):
        self._listeners: dict[str, list[tuple[int, Callable]]] = defaultdict(list)
        self._queue: list[tuple[Event, int]] = []  # (event, priority)
        self._event_count = 0

    def on(self, event_type: str, callback: Callable, priority: int = 0):
        """Register listener. Higher priority fires first."""
        self._listeners[event_type].append((priority, callback))
        self._listeners[event_type].sort(key=lambda x: -x[0])

    def once(self, event_type: str, callback: Callable, priority: int = 0):
        """One-shot listener."""
        def wrapper(evt):
            callback(evt)
            lsts = self._listeners.get(event_type, [])
            if (priority, wrapper) in lsts:
                lsts.remove((priority, wrapper))
        self.on(event_type, wrapper, priority)

    def emit(self, event_type: str, data: dict = None, source: str = "") -> Event:
        """Fire event immediately (synchronous)."""
        evt = Event(type=event_type, data=data or {}, source=source)
        self._event_count += 1
        for _priority, callback in self._listeners.get(event_type, []):
            callback(evt)
        return evt

    def queue(self, event_type: str, data: dict = None, source: str = "", priority: int = 0):
        """Queue event for end-of-frame processing."""
        evt = Event(type=event_type, data=data or {}, source=source)
        self._queue.append((evt, priority))

    def flush(self):
        """Process all queued events."""
        self._queue.sort(key=lambda x: -x[1])
        for evt, _priority in self._queue:
            self._event_count += 1
            for _prio, callback in self._listeners.get(evt.type, []):
                callback(evt)
        self._queue.clear()

    def clear(self, event_type: Optional[str] = None):
        if event_type:
            self._listeners.pop(event_type, None)
        else:
            self._listeners.clear()

    @property
    def event_count(self) -> int:
        return self._event_count


# ──────────────────────────────────────────────────────────────
# SAVE/LOAD SYSTEM
# ──────────────────────────────────────────────────────────────

@dataclass
class SaveSlot:
    """Metadata for a save slot."""
    slot: int
    tick: int = 0
    timestamp: float = 0.0
    metadata: dict = field(default_factory=dict)
    size_bytes: int = 0

    @property
    def time_str(self) -> str:
        if self.timestamp:
            return time.strftime("%Y-%m-%d %H:%M", time.localtime(self.timestamp))
        return "Empty"


class SaveSystem:
    """
    Save/load game state with JSON + SQLite backend + compression.

    Backends:
    - JSON: Small saves, human-readable
    - SQLite: Large saves, binary blobs, compressed
    """

    def __init__(self, save_dir: str = ""):
        if not save_dir:
            save_dir = os.path.expanduser("~/.manta/saves")
        self.save_dir = save_dir
        os.makedirs(save_dir, exist_ok=True)
        self._use_sqlite = False
        self._sqlite_conn = None
        self._compression_threshold = 10 * 1024  # Compress saves > 10KB

    def _slot_path(self, slot: int) -> str:
        return os.path.join(self.save_dir, f"save_{slot}.json")

    def _compress(self, data: bytes) -> bytes:
        import zlib
        return zlib.compress(data, level=6)

    def _decompress(self, data: bytes) -> bytes:
        import zlib
        return zlib.decompress(data)

    def save(self, slot: int, state: dict, metadata: dict = None) -> bool:
        """Save game state to a slot. Uses compression for large saves."""
        try:
            data = {
                "slot": slot,
                "tick": state.get("tick", 0),
                "timestamp": time.time(),
                "metadata": metadata or {},
                "state": state,
            }
            raw = json.dumps(data, indent=2).encode("utf-8")

            # Compress if large
            if len(raw) > self._compression_threshold:
                compressed = self._compress(raw)
                save_path = self._slot_path(slot) + ".gz"
                with open(save_path, "wb") as f:
                    f.write(compressed)
                # Also write a small pointer file
                with open(self._slot_path(slot), "w") as f:
                    json.dump({"compressed": True, "size": len(compressed)}, f)
            else:
                # Small save, plain JSON
                save_path = self._slot_path(slot)
                with open(save_path, "wb") as f:
                    f.write(raw)
                # Remove compressed if exists
                gz_path = save_path + ".gz"
                if os.path.exists(gz_path):
                    os.remove(gz_path)
            return True
        except Exception:
            return False

    def load(self, slot: int) -> Optional[dict]:
        """Load game state from a slot. Auto-detects compression."""
        # Check for compressed version
        gz_path = self._slot_path(slot) + ".gz"
        if os.path.exists(gz_path):
            try:
                with open(gz_path, "rb") as f:
                    compressed = f.read()
                raw = self._decompress(compressed)
                data = json.loads(raw.decode("utf-8"))
                return data.get("state", data)
            except Exception:
                return None

        # Plain JSON
        path = self._slot_path(slot)
        if not os.path.exists(path):
            return None
        try:
            with open(path) as f:
                data = json.load(f)
            return data.get("state", data)
        except Exception:
            return None

    def get_slots(self) -> list[SaveSlot]:
        """List all save slots."""
        slots = []
        for i in range(1, 10):  # Slots 1-9
            path = self._slot_path(i)
            gz_path = path + ".gz"
            has_save = os.path.exists(path) or os.path.exists(gz_path)
            if has_save:
                try:
                    if os.path.exists(gz_path):
                        size = os.path.getsize(gz_path)
                        with open(gz_path, "rb") as f:
                            compressed = f.read()
                        raw = self._decompress(compressed)
                        data = json.loads(raw.decode("utf-8"))
                    else:
                        size = os.path.getsize(path)
                        with open(path) as f:
                            data = json.load(f)
                    slots.append(SaveSlot(
                        slot=i,
                        tick=data.get("tick", 0),
                        timestamp=data.get("timestamp", 0),
                        metadata=data.get("metadata", {}),
                        size_bytes=size,
                    ))
                except Exception:
                    slots.append(SaveSlot(slot=i))
            else:
                slots.append(SaveSlot(slot=i))
        return slots

    def delete(self, slot: int) -> bool:
        path = self._slot_path(slot)
        gz_path = path + ".gz"
        deleted = False
        if os.path.exists(path):
            os.remove(path)
            deleted = True
        if os.path.exists(gz_path):
            os.remove(gz_path)
            deleted = True
        return deleted

    def has_save(self, slot: int) -> bool:
        return os.path.exists(self._slot_path(slot)) or os.path.exists(self._slot_path(slot) + ".gz")


# ──────────────────────────────────────────────────────────────
# LIGHTING + EVENTS FROM MODEL INJECTION
# ──────────────────────────────────────────────────────────────

@dataclass
class LightConfig:
    """Lighting configuration from the undisclosed proprietary model cognitive state."""
    ambient: float = 0.3
    warmth: float = 0.5  # 0=cool, 1=warm
    brightness: float = 1.0
    flicker: float = 0.0
    color: str = "white"


@dataclass
class WorldEvent:
    """Event triggered by the undisclosed proprietary model cognitive state."""
    type: str  # insight_manifestation, mood_shift, encounter, etc.
    intensity: float = 1.0
    category: str = ""
    params: dict = field(default_factory=dict)


class ModelLightingEvents:
    """
    Reads world._manta_meta for model-injected lighting and events.
    Applies lighting changes to the renderer, triggers event bus events.
    """

    def __init__(self, event_bus: Optional[EventBus] = None):
        self.event_bus = event_bus
        self.current_lighting = LightConfig()
        self.pending_events: list[WorldEvent] = []
        self.applied_count = 0

    def apply_from_world(self, world: Any) -> bool:
        """
        Read world._manta_meta and apply lighting/events.
        Returns True if any changes were applied.
        """
        meta = getattr(world, "_manta_meta", {})
        if not meta:
            return False

        changed = False

        # Lighting override
        if "lighting_override" in meta:
            lighting = meta["lighting_override"]
            self.current_lighting.brightness = lighting.get("brightness", 1.0)
            self.current_lighting.warmth = lighting.get("warmth", 0.5)
            changed = True

        # Mood override affects ambient lighting
        if "mood_override" in meta:
            mood = meta["mood_override"]
            # Mood maps to ambient: negative mood = darker
            self.current_lighting.ambient = max(0.1, min(1.0, 0.3 + mood * 0.3))
            if mood < -0.3:
                self.current_lighting.color = "blue"  # Cold mood
            elif mood > 0.3:
                self.current_lighting.color = "yellow"  # Warm mood
            else:
                self.current_lighting.color = "white"
            changed = True

        # Pending events
        if "_pending_events" in meta:
            for evt_data in meta["_pending_events"]:
                evt = WorldEvent(
                    type=evt_data.get("event_type", "unknown"),
                    intensity=evt_data.get("intensity", 1.0),
                    category=evt_data.get("category", ""),
                    params=evt_data,
                )
                self.pending_events.append(evt)
                if self.event_bus:
                    self.event_bus.emit("the model_event", {
                        "type": evt.type,
                        "intensity": evt.intensity,
                        "category": evt.category,
                    }, source="model_injection")
            # Clear pending events after processing
            meta["_pending_events"] = []
            changed = True

        if changed:
            self.applied_count += 1

        return changed

    def get_current_lighting(self) -> LightConfig:
        return self.current_lighting

    def pop_events(self) -> list[WorldEvent]:
        """Get and clear pending events."""
        events = self.pending_events[:]
        self.pending_events.clear()
        return events

    def get_stats(self) -> dict:
        return {
            "applied_count": self.applied_count,
            "pending_events": len(self.pending_events),
            "current_lighting": {
                "ambient": self.current_lighting.ambient,
                "warmth": self.current_lighting.warmth,
                "brightness": self.current_lighting.brightness,
                "color": self.current_lighting.color,
            },
        }


# ──────────────────────────────────────────────────────────────
# DEBUG TOOLS
# ──────────────────────────────────────────────────────────────

class DebugInspector:
    """
    Debug tools for the game engine.
    Entity inspector, performance profiler, physics visualization.
    """

    def __init__(self):
        self._tick_times: list[float] = []
        self._event_log: list[dict] = []
        self._entity_snapshots: list[dict] = []
        self._physics_contacts: list[dict] = []
        self._backend_info: dict = {}
        self._paused = False
        self._show_physics = False
        self._show_entities = False
        self._show_perf = True

    def record_tick(self, tick: int, duration: float):
        self._tick_times.append({
            "tick": tick,
            "duration_ms": duration * 1000,
        })
        # Keep only last 500 samples
        if len(self._tick_times) > 500:
            self._tick_times = self._tick_times[-500:]

    def record_event(self, event_type: str, data: dict = None):
        self._event_log.append({
            "type": event_type,
            "data": data or {},
            "time": time.perf_counter(),
        })
        if len(self._event_log) > 200:
            self._event_log = self._event_log[-200:]

    def snapshot_entities(self, entity_count: int, active_count: int, backend: str):
        self._entity_snapshots.append({
            "total": entity_count,
            "active": active_count,
            "backend": backend,
            "time": time.perf_counter(),
        })
        if len(self._entity_snapshots) > 100:
            self._entity_snapshots = self._entity_snapshots[-100:]

    def record_physics_contacts(self, contacts: list):
        self._physics_contacts = [
            {"a": c.entity_a, "b": c.entity_b, "depth": c.depth}
            for c in contacts[:20]  # Keep last 20
        ]

    def set_backend_info(self, info: dict):
        self._backend_info = info

    def get_performance(self) -> dict:
        if not self._tick_times:
            return {"avg_ms": 0, "min_ms": 0, "max_ms": 0, "samples": 0, "fps": 0}
        times = [t["duration_ms"] for t in self._tick_times]
        avg = sum(times) / len(times)
        return {
            "avg_ms": avg,
            "min_ms": min(times),
            "max_ms": max(times),
            "p95_ms": sorted(times)[int(len(times) * 0.95)] if len(times) > 20 else avg,
            "samples": len(times),
            "fps": 1000 / avg if avg > 0 else 0,
        }

    def get_entity_history(self) -> list[dict]:
        return self._entity_snapshots[-20:]

    def get_recent_events(self, count: int = 20) -> list[dict]:
        return self._event_log[-count:]

    def render_debug_hud(self, fb, world) -> list[str]:
        """Render debug overlay to framebuffer. Returns HUD lines."""
        lines = []

        if self._show_perf:
            perf = self.get_performance()
            lines.append(f"PERF: {perf['avg_ms']:.1f}ms | FPS: {perf['fps']:.0f} | P95: {perf['p95_ms']:.1f}ms")

        if self._show_entities:
            hist = self.get_entity_history()
            if hist:
                lines.append(f"ENTITIES: {hist[-1]['total']} total, {hist[-1]['active']} active [{hist[-1]['backend']}]")

        if self._show_physics:
            lines.append(f"PHYSICS: {len(self._physics_contacts)} contacts")
            for c in self._physics_contacts[:3]:
                lines.append(f"  {c['a']}↔{c['b']} d={c['depth']:.3f}")

        if self._backend_info:
            lines.append(f"BACKENDS: {' | '.join(f'{k}={v}' for k, v in self._backend_info.items())}")

        if self._paused:
            lines.append("*** PAUSED ***")

        return lines

    def toggle_physics_viz(self):
        self._show_physics = not self._show_physics

    def toggle_entity_list(self):
        self._show_entities = not self._show_entities

    def toggle_perf(self):
        self._show_perf = not self._show_perf

    def toggle_pause(self):
        self._paused = not self._paused

    @property
    def is_paused(self) -> bool:
        return self._paused

    def clear(self):
        self._tick_times.clear()
        self._event_log.clear()
        self._entity_snapshots.clear()
        self._physics_contacts.clear()
