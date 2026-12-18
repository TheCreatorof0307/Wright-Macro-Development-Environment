"""
MANTA Game Engine — Core systems.
"""

import os
import time
import math
from dataclasses import dataclass, field
from typing import Optional, Any
from collections import defaultdict

from .config import Config

# Import Entity here for type hints
from ..ecs.entity import Entity


class Clock:
    """
    Game clock — tracks time, delta, frame timing.
    Supports pausing, time scaling, fixed/variable timesteps.
    """

    def __init__(self):
        self._start = 0.0
        self._now = 0.0
        self._last_frame = 0.0
        self._delta = 0.0
        self._paused = False
        self._time_scale = 1.0
        self._frame_count = 0
        self._fps_timer = 0.0
        self._fps_count = 0
        self.current_fps = 0.0

    def start(self):
        self._start = time.perf_counter()
        self._now = self._start
        self._last_frame = self._start
        self._fps_timer = self._start

    def tick(self) -> float:
        """Advance clock, return delta time. Call once per frame."""
        raw_now = time.perf_counter()
        delta = raw_now - self._last_frame

        if not self._paused:
            delta *= self._time_scale
            self._now = raw_now
            self._delta = delta
            self._frame_count += 1

            # FPS counter (update every second)
            self._fps_count += 1
            if raw_now - self._fps_timer >= 1.0:
                self.current_fps = self._fps_count
                self._fps_count = 0
                self._fps_timer = raw_now

        self._last_frame = raw_now
        return self._delta

    @property
    def delta(self) -> float:
        return self._delta

    @property
    def elapsed(self) -> float:
        return self._now - self._start

    @property
    def paused(self) -> bool:
        return self._paused

    @paused.setter
    def paused(self, value: bool):
        self._paused = value

    @property
    def time_scale(self) -> float:
        return self._time_scale

    @time_scale.setter
    def time_scale(self, value: float):
        self._time_scale = max(0.0, value)


class EventBus:
    """
    Event system — pub/sub for game events.
    Supports typed events, priorities, one-shot listeners.
    """

    def __init__(self):
        self._listeners: dict[str, list[tuple[int, callable]]] = defaultdict(list)
        self._queue: list[tuple[str, Any]] = []

    def on(self, event_type: str, callback: callable, priority: int = 0):
        """Register an event listener."""
        self._listeners[event_type].append((priority, callback))
        self._listeners[event_type].sort(key=lambda x: -x[0])

    def once(self, event_type: str, callback: callable, priority: int = 0):
        """Register a one-shot listener (removed after first trigger)."""
        def wrapper(data):
            callback(data)
            self._listeners[event_type].remove((priority, wrapper))
        self.on(event_type, wrapper, priority)

    def emit(self, event_type: str, data: Any = None):
        """Emit an event immediately (synchronous)."""
        for priority, callback in self._listeners.get(event_type, []):
            callback(data)

    def queue(self, event_type: str, data: Any = None):
        """Queue an event for processing at end of frame."""
        self._queue.append((event_type, data))

    def flush(self):
        """Process all queued events."""
        for event_type, data in self._queue:
            self.emit(event_type, data)
        self._queue.clear()

    def clear(self, event_type: Optional[str] = None):
        """Remove listeners."""
        if event_type:
            self._listeners.pop(event_type, None)
        else:
            self._listeners.clear()


class Scene:
    """
    A scene is a collection of game objects and systems.
    Scenes can be stacked, switched, or layered.
    """

    def __init__(self, name: str = ""):
        self.name = name
        self.entities: dict[str, "Entity"] = {}
        self._entity_counter = 0
        self.active = False

    def create_entity(self, tag: str = "") -> "Entity":
        self._entity_counter += 1
        entity = Entity(self._entity_counter, tag=tag)
        self.entities[str(entity.id)] = entity
        return entity

    def get_entity(self, entity_id: str) -> Optional["Entity"]:
        return self.entities.get(entity_id)

    def remove_entity(self, entity_id: str):
        self.entities.pop(entity_id, None)

    def get_by_tag(self, tag: str) -> list["Entity"]:
        return [e for e in self.entities.values() if e.tag == tag]

    def query(self, *component_types: str) -> list["Entity"]:
        result = []
        for entity in self.entities.values():
            if all(entity.has(ct) for ct in component_types):
                result.append(entity)
        return result

    def update(self, delta: float):
        pass

    def render(self, renderer):
        pass


class SceneManager:
    """Manages scene stacking, transitions, and current scene."""

    def __init__(self):
        self._scenes: dict[str, Scene] = {}
        self._stack: list[str] = []
        self.current: Optional[Scene] = None

    def add(self, scene: Scene):
        self._scenes[scene.name] = scene

    def push(self, name: str):
        if self.current:
            self.current.active = False
        self._stack.append(name)
        self.current = self._scenes[name]
        self.current.active = True

    def pop(self):
        if len(self._stack) <= 1:
            return
        if self.current:
            self.current.active = False
        self._stack.pop()
        self.current = self._scenes[self._stack[-1]]
        self.current.active = True

    def switch(self, name: str):
        if self.current:
            self.current.active = False
        self._stack = [name]
        self.current = self._scenes[name]
        self.current.active = True

    @property
    def active_scene(self) -> Optional[Scene]:
        return self.current


class ResourceManager:
    """
    Asset management — loads and caches game assets.
    Supports sprites, tiles, sounds, levels, configs.
    """

    def __init__(self, base_path: str = ""):
        self.base_path = base_path
        self._cache: dict[str, Any] = {}

    def get_path(self, relative: str) -> str:
        if self.base_path:
            return os.path.join(self.base_path, relative)
        return relative

    def load(self, key: str, path: str, loader: Optional[callable] = None) -> Any:
        if key in self._cache:
            return self._cache[key]
        full_path = self.get_path(path)
        if loader:
            data = loader(full_path)
        else:
            with open(full_path, "r") as f:
                data = f.read()
        self._cache[key] = data
        return data

    def get(self, key: str) -> Optional[Any]:
        return self._cache.get(key)

    def has(self, key: str) -> bool:
        return key in self._cache

    def clear(self, key: Optional[str] = None):
        if key:
            self._cache.pop(key, None)
        else:
            self._cache.clear()

    @property
    def cache_size(self) -> int:
        return len(self._cache)

