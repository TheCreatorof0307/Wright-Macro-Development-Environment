"""
MANTA RAY — Resource Manager.

Memory pools, async loading, resource lifecycle management.
Everything the engine loads goes through here.
"""

import os
import time
import weakref
from dataclasses import dataclass, field
from typing import Optional, Any, Callable
from enum import Enum


# ──────────────────────────────────────────────────────────────
# RESOURCE LIFECYCLE
# ──────────────────────────────────────────────────────────────

class ResourceState(Enum):
    UNLOADED = "unloaded"
    LOADING = "loading"
    LOADED = "loaded"
    FAILED = "failed"
    DISPOSED = "disposed"


@dataclass
class ResourceHandle:
    """Handle to a loaded resource."""
    id: str
    path: str
    state: ResourceState = ResourceState.UNLOADED
    data: Any = None
    load_time: float = 0.0
    size_bytes: int = 0
    refs: int = 0
    last_accessed: float = 0.0
    metadata: dict = field(default_factory=dict)

    @property
    def is_loaded(self) -> bool:
        return self.state == ResourceState.LOADED


# ──────────────────────────────────────────────────────────────
# MEMORY POOLS
# ──────────────────────────────────────────────────────────────

class ObjectPool:
    """
    Generic object pool to avoid allocation churn.
    Pre-allocates objects, recycles on release.
    """

    def __init__(self, factory: Callable, initial_size: int = 64, max_size: int = 1024):
        self._factory = factory
        self._available: list = []
        self._in_use: set = set()
        self._max_size = max_size
        self._total_created = 0

        # Pre-allocate
        for _ in range(initial_size):
            self._available.append(factory())

    def acquire(self) -> Any:
        if self._available:
            obj = self._available.pop()
        else:
            obj = self._factory()
            self._total_created += 1
        self._in_use.add(id(obj))
        return obj

    def release(self, obj: Any):
        obj_id = id(obj)
        if obj_id in self._in_use:
            self._in_use.discard(obj_id)
            if len(self._available) < self._max_size:
                self._available.append(obj)

    @property
    def active_count(self) -> int:
        return len(self._in_use)

    @property
    def available_count(self) -> int:
        return len(self._available)


class MemoryPool:
    """
    Byte-level memory pool for fixed-size allocations.
    Used for vertex buffers, particle data, network packets.
    """

    def __init__(self, block_size: int = 256, num_blocks: int = 256):
        self._block_size = block_size
        self._pool = bytearray(block_size * num_blocks)
        self._free: list[int] = list(range(num_blocks))
        self._allocated: dict[int, int] = {}  # handle -> block_index
        self._next_handle = 0

    def alloc(self, size: int) -> Optional[int]:
        if size > self._block_size:
            return None
        if not self._free:
            return None
        block_idx = self._free.pop()
        handle = self._next_handle
        self._next_handle += 1
        self._allocated[handle] = block_idx
        return handle

    def get_ptr(self, handle: int) -> Optional[memoryview]:
        if handle not in self._allocated:
            return None
        idx = self._allocated[handle]
        start = idx * self._block_size
        return memoryview(self._pool)[start:start + self._block_size]

    def free(self, handle: int):
        if handle in self._allocated:
            self._free.append(self._allocated.pop(handle))

    @property
    def usage(self) -> float:
        total = len(self._allocated) + len(self._free)
        return len(self._allocated) / total if total > 0 else 0.0


# ──────────────────────────────────────────────────────────────
# RESOURCE MANAGER
# ──────────────────────────────────────────────────────────────

class ResourceManager:
    """
    Central resource manager with lifecycle, caching, and reference counting.
    """

    def __init__(self, search_paths: list[str] = None, max_cache_size_mb: int = 512):
        self._resources: dict[str, ResourceHandle] = {}
        self._search_paths = search_paths or ["./assets", "./data", "."]
        self._max_cache_bytes = max_cache_size_mb * 1024 * 1024
        self._current_cache_bytes = 0
        self._load_hooks: list[Callable] = []
        self._unload_hooks: list[Callable] = []
        self._total_loads = 0
        self._total_unloads = 0

    def add_search_path(self, path: str):
        if path not in self._search_paths:
            self._search_paths.append(path)

    def resolve_path(self, path: str) -> Optional[str]:
        """Find a file across search paths."""
        if os.path.isabs(path) and os.path.exists(path):
            return path
        for sp in self._search_paths:
            full = os.path.join(sp, path)
            if os.path.exists(full):
                return full
        return None

    def register(self, resource_id: str, path: str) -> ResourceHandle:
        """Register a resource for later loading."""
        handle = ResourceHandle(id=resource_id, path=path)
        self._resources[resource_id] = handle
        return handle

    def get(self, resource_id: str) -> Optional[ResourceHandle]:
        """Get resource handle without loading."""
        return self._resources.get(resource_id)

    def is_loaded(self, resource_id: str) -> bool:
        handle = self._resources.get(resource_id)
        return handle and handle.is_loaded

    def load_sync(self, resource_id: str, loader: Callable = None) -> Optional[Any]:
        """Synchronously load a resource."""
        handle = self._resources.get(resource_id)
        if not handle:
            return None
        if handle.is_loaded:
            return handle.data

        handle.state = ResourceState.LOADING
        t0 = time.perf_counter()

        try:
            if loader:
                data = loader(handle.path)
            else:
                # Default: read file bytes
                resolved = self.resolve_path(handle.path)
                if not resolved:
                    handle.state = ResourceState.FAILED
                    return None
                with open(resolved, "rb") as f:
                    data = f.read()

            handle.data = data
            handle.state = ResourceState.LOADED
            handle.load_time = time.perf_counter() - t0
            handle.size_bytes = len(data) if isinstance(data, (bytes, str)) else 0
            handle.last_accessed = time.time()
            handle.refs += 1
            self._current_cache_bytes += handle.size_bytes
            self._total_loads += 1

            # Notify hooks
            for hook in self._load_hooks:
                hook(resource_id, data)

            # Evict old resources if over cache limit
            self._evict_if_needed()

            return data
        except Exception:
            handle.state = ResourceState.FAILED
            return None

    def unload(self, resource_id: str) -> bool:
        """Unload a specific resource."""
        handle = self._resources.get(resource_id)
        if not handle or not handle.is_loaded:
            return False

        size = handle.size_bytes
        handle.data = None
        handle.state = ResourceState.UNLOADED
        self._current_cache_bytes -= size
        self._total_unloads += 1

        for hook in self._unload_hooks:
            hook(resource_id)

        return True

    def unload_all(self):
        """Unload all resources."""
        for rid in list(self._resources.keys()):
            self.unload(rid)

    def addref(self, resource_id: str):
        handle = self._resources.get(resource_id)
        if handle:
            handle.refs += 1

    def release(self, resource_id: str):
        handle = self._resources.get(resource_id)
        if handle:
            handle.refs -= 1
            if handle.refs <= 0 and handle.is_loaded:
                self.unload(resource_id)

    def _evict_if_needed(self):
        """Evict least-recently-used resources to stay under cache limit."""
        while self._current_cache_bytes > self._max_cache_bytes:
            lru_id = None
            lru_time = float("inf")
            for rid, h in self._resources.items():
                if h.is_loaded and h.refs == 0 and h.last_accessed < lru_time:
                    lru_id = rid
                    lru_time = h.last_accessed
            if lru_id:
                self.unload(lru_id)
            else:
                break

    def get_stats(self) -> dict:
        loaded = sum(1 for h in self._resources.values() if h.is_loaded)
        failed = sum(1 for h in self._resources.values() if h.state == ResourceState.FAILED)
        return {
            "total": len(self._resources),
            "loaded": loaded,
            "failed": failed,
            "cache_mb": self._current_cache_bytes / (1024 * 1024),
            "cache_limit_mb": self._max_cache_bytes / (1024 * 1024),
            "total_loads": self._total_loads,
            "total_unloads": self._total_unloads,
        }


# ──────────────────────────────────────────────────────────────
# LOADING SCREEN
# ──────────────────────────────────────────────────────────────

class LoadingScreen:
    """
    Displays progress during bulk loading.
    ASCII-based for terminal rendering.
    """

    def __init__(self, width: int = 60):
        self._width = width
        self._current = 0
        self._total = 0
        self._label = ""

    def begin(self, total: int, label: str = "Loading"):
        self._total = total
        self._current = 0
        self._label = label

    def update(self, count: int = 1, label: str = None):
        self._current += count
        if label:
            self._label = label

    def render(self) -> str:
        if self._total == 0:
            return f"{self._label}: ?"
        pct = min(1.0, self._current / self._total)
        filled = int(self._width * pct)
        bar = "█" * filled + "░" * (self._width - filled)
        return f"{self._label}: [{bar}] {pct*100:.0f}%"

    def finish(self) -> str:
        self._current = self._total
        return self.render()
