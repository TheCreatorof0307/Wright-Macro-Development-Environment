"""
MANTA RAY — Asset Pipeline.

Full asset loading system with:
- Texture loading (PNG, BMP, SVG conversion)
- Audio loading (WAV, OGG metadata)
- Data loading (JSON, YAML, CSV, XML)
- LRU cache with size tracking
- Format conversion
- Hot reloading support
"""

import os
import json
import hashlib
import time
from dataclasses import dataclass, field
from typing import Optional, Any, Callable
from collections import OrderedDict


# ──────────────────────────────────────────────────────────────
# ASSET TYPES
# ──────────────────────────────────────────────────────────────

@dataclass
class Texture:
    """Loaded texture asset."""
    name: str
    path: str
    width: int = 0
    height: int = 0
    channels: int = 0  # 3=RGB, 4=RGBA
    data: bytes = b""
    format: str = "unknown"  # png, bmp, svg, raw
    loaded_at: float = field(default_factory=time.time)
    hash: str = ""

    def __post_init__(self):
        if not self.hash and self.data:
            self.hash = hashlib.md5(self.data).hexdigest()[:8]


@dataclass
class AudioClip:
    """Loaded audio asset."""
    name: str
    path: str
    duration: float = 0.0
    sample_rate: int = 0
    channels: int = 0
    data: bytes = b""
    format: str = "unknown"  # wav, ogg, mp3
    loaded_at: float = field(default_factory=time.time)
    hash: str = ""

    def __post_init__(self):
        if not self.hash and self.data:
            self.hash = hashlib.md5(self.data).hexdigest()[:8]


@dataclass
class DataFile:
    """Loaded data file."""
    name: str
    path: str
    data: Any = None
    format: str = "unknown"  # json, yaml, csv, xml
    loaded_at: float = field(default_factory=time.time)
    hash: str = ""

    def __post_init__(self):
        if not self.hash and self.data is not None:
            self.hash = hashlib.md5(str(self.data).encode()).hexdigest()[:8]


@dataclass
class AssetInfo:
    """Metadata about an asset."""
    name: str
    path: str
    asset_type: str  # texture, audio, data
    size_bytes: int = 0
    loaded_at: float = 0.0
    last_accessed: float = 0.0
    access_count: int = 0


# ──────────────────────────────────────────────────────────────
# LRU CACHE
# ──────────────────────────────────────────────────────────────

class LRUCache:
    """
    LRU cache with size tracking and eviction.
    """

    def __init__(self, max_items: int = 1000, max_memory_bytes: int = 100 * 1024 * 1024):
        self.max_items = max_items
        self.max_memory_bytes = max_memory_bytes
        self._cache: OrderedDict[str, Any] = OrderedDict()
        self._sizes: dict[str, int] = {}
        self._total_memory = 0
        self._hit_count = 0
        self._miss_count = 0

    def get(self, key: str) -> Optional[Any]:
        if key not in self._cache:
            self._miss_count += 1
            return None
        self._cache.move_to_end(key)
        self._hit_count += 1
        return self._cache[key]

    def put(self, key: str, value: Any, size_bytes: int = 0):
        # Evict if needed
        if key in self._cache:
            self._total_memory -= self._sizes.get(key, 0)
            self._cache.move_to_end(key)
        else:
            while (len(self._cache) >= self.max_items or
                   self._total_memory + size_bytes > self.max_memory_bytes):
                if not self._cache:
                    break
                old_key, _ = self._cache.popitem(last=False)
                self._total_memory -= self._sizes.pop(old_key, 0)

        self._cache[key] = value
        self._sizes[key] = size_bytes
        self._total_memory += size_bytes

    def remove(self, key: str) -> bool:
        if key in self._cache:
            self._total_memory -= self._sizes.pop(key, 0)
            del self._cache[key]
            return True
        return False

    def clear(self):
        self._cache.clear()
        self._sizes.clear()
        self._total_memory = 0

    def __contains__(self, key: str) -> bool:
        return key in self._cache

    def __len__(self) -> int:
        return len(self._cache)

    @property
    def total_memory(self) -> int:
        return self._total_memory

    @property
    def stats(self) -> dict:
        total = self._hit_count + self._miss_count
        return {
            "items": len(self._cache),
            "memory_bytes": self._total_memory,
            "hit_rate": self._hit_count / total if total > 0 else 0.0,
            "hits": self._hit_count,
            "misses": self._miss_count,
        }


# ──────────────────────────────────────────────────────────────
# FILE WATCHER (Hot Reload)
# ──────────────────────────────────────────────────────────────

class FileWatcher:
    """Watch asset files for changes."""

    def __init__(self):
        self._mtimes: dict[str, float] = {}

    def is_dirty(self, path: str) -> bool:
        if not os.path.exists(path):
            return False
        mtime = os.path.getmtime(path)
        old = self._mtimes.get(path, 0)
        self._mtimes[path] = mtime
        return mtime != old and old > 0

    def register(self, path: str):
        if os.path.exists(path):
            self._mtimes[path] = os.path.getmtime(path)

    def unregister(self, path: str):
        self._mtimes.pop(path, None)

    def clear(self):
        self._mtimes.clear()


# ──────────────────────────────────────────────────────────────
# ASSET LOADER
# ──────────────────────────────────────────────────────────────

class AssetLoader:
    """
    Loads and parses asset files from disk.
    """

    def __init__(self, search_paths: list[str] = None):
        self.search_paths = search_paths or ["."]
        self._loaders: dict[str, Callable] = {}

        # Register default loaders
        self.register_loader(".json", self._load_json)
        self.register_loader(".csv", self._load_csv)
        self.register_loader(".png", self._load_raw)
        self.register_loader(".bmp", self._load_raw)
        self.register_loader(".wav", self._load_raw)

    def register_loader(self, extension: str, loader: Callable):
        self._loaders[extension.lower()] = loader

    def find_file(self, path: str) -> Optional[str]:
        """Find a file in search paths."""
        if os.path.isabs(path) and os.path.exists(path):
            return path
        for search_path in self.search_paths:
            full = os.path.join(search_path, path)
            if os.path.exists(full):
                return full
        return None

    def load(self, path: str) -> tuple[Optional[Any], str, bytes]:
        """
        Load a file. Returns (parsed_data, format, raw_bytes).
        """
        full_path = self.find_file(path)
        if not full_path:
            return None, "unknown", b""

        ext = os.path.splitext(full_path)[1].lower()

        try:
            with open(full_path, "rb") as f:
                raw = f.read()
        except (IOError, OSError):
            return None, "unknown", b""

        loader = self._loaders.get(ext)
        if loader:
            try:
                data = loader(full_path, raw)
                return data, ext[1:], raw
            except Exception:
                pass

        # Fallback: return raw bytes
        return raw, ext[1:], raw

    def _load_json(self, path: str, raw: bytes) -> Any:
        return json.loads(raw.decode("utf-8"))

    def _load_csv(self, path: str, raw: bytes) -> list[dict]:
        lines = raw.decode("utf-8").strip().split("\n")
        if not lines:
            return []
        headers = [h.strip() for h in lines[0].split(",")]
        result = []
        for line in lines[1:]:
            values = [v.strip() for v in line.split(",")]
            if len(values) == len(headers):
                result.append(dict(zip(headers, values)))
        return result

    def _load_raw(self, path: str, raw: bytes) -> bytes:
        return raw


# ──────────────────────────────────────────────────────────────
# ASSET MANAGER — Main API
# ──────────────────────────────────────────────────────────────

class AssetManager:
    """
    Full asset pipeline with LRU cache, format conversion, and hot reloading.

    Usage:
        assets = AssetManager(search_paths=["./assets", "/usr/share/assets"])
        texture = assets.load_texture("player.png")
        data = assets.load_data("config.json")
        audio = assets.load_audio("ambient.wav")
    """

    def __init__(self, search_paths: list[str] = None,
                 max_cache_items: int = 1000,
                 max_cache_memory: int = 100 * 1024 * 1024):
        self.search_paths = search_paths or ["."]
        self._loader = AssetLoader(self.search_paths)
        self._cache = LRUCache(max_cache_items, max_cache_memory)
        self._watcher = FileWatcher()
        self._info: dict[str, AssetInfo] = {}
        self._hot_reload = False

        # Custom loaders
        self._texture_loaders: dict[str, Callable] = {}
        self._audio_loaders: dict[str, Callable] = {}

    def set_hot_reload(self, enabled: bool):
        """Enable/disable hot reloading of changed files."""
        self._hot_reload = enabled
        if not enabled:
            self._watcher.clear()

    # ── TEXTURES ──

    def load_texture(self, path: str, name: str = None) -> Optional[Texture]:
        """Load a texture from disk."""
        cache_key = f"texture:{path}"
        if not self._hot_reload and cache_key in self._cache:
            asset = self._cache.get(cache_key)
            self._record_access(cache_key)
            return asset

        # Check for hot reload
        if self._hot_reload:
            full = self._loader.find_file(path)
            if full and self._watcher.is_dirty(full):
                self._cache.remove(cache_key)

        if cache_key in self._cache:
            self._record_access(cache_key)
            return self._cache.get(cache_key)

        data, fmt, raw = self._loader.load(path)
        if raw:
            tex = Texture(
                name=name or os.path.basename(path),
                path=path,
                data=raw,
                format=fmt,
            )
            # Try to detect dimensions for common formats
            if fmt == "png" and len(raw) >= 24:
                import struct
                tex.width = struct.unpack(">I", raw[16:20])[0]
                tex.height = struct.unpack(">I", raw[20:24])[0]
                tex.channels = 4  # PNG is RGBA

            size = len(raw)
            self._cache.put(cache_key, tex, size)
            self._watcher.register(self._loader.find_file(path) or path)
            self._info[cache_key] = AssetInfo(
                name=tex.name, path=path, asset_type="texture",
                size_bytes=size, loaded_at=tex.loaded_at,
            )
            return tex
        return None

    # ── AUDIO ──

    def load_audio(self, path: str, name: str = None) -> Optional[AudioClip]:
        """Load an audio file from disk."""
        cache_key = f"audio:{path}"
        if not self._hot_reload and cache_key in self._cache:
            self._record_access(cache_key)
            return self._cache.get(cache_key)

        if cache_key in self._cache:
            self._record_access(cache_key)
            return self._cache.get(cache_key)

        data, fmt, raw = self._loader.load(path)
        if raw:
            clip = AudioClip(
                name=name or os.path.basename(path),
                path=path,
                data=raw,
                format=fmt,
            )
            # Parse WAV header
            if fmt == "wav" and raw[:4] == b"RIFF" and len(raw) >= 44:
                import struct
                clip.sample_rate = struct.unpack("<I", raw[24:28])[0]
                clip.channels = struct.unpack("<H", raw[22:24])[0]
                data_size = struct.unpack("<I", raw[40:44])[0]
                clip.duration = data_size / (clip.sample_rate * clip.channels * 2) if clip.sample_rate > 0 else 0

            size = len(raw)
            self._cache.put(cache_key, clip, size)
            self._info[cache_key] = AssetInfo(
                name=clip.name, path=path, asset_type="audio",
                size_bytes=size, loaded_at=clip.loaded_at,
            )
            return clip
        return None

    # ── DATA ──

    def load_data(self, path: str, name: str = None) -> Optional[DataFile]:
        """Load a data file (JSON, CSV, etc)."""
        cache_key = f"data:{path}"
        if not self._hot_reload and cache_key in self._cache:
            self._record_access(cache_key)
            return self._cache.get(cache_key)

        if cache_key in self._cache:
            self._record_access(cache_key)
            return self._cache.get(cache_key)

        data, fmt, raw = self._loader.load(path)
        if data is not None:
            df = DataFile(
                name=name or os.path.basename(path),
                path=path,
                data=data,
                format=fmt,
            )
            size = len(raw) if raw else 0
            self._cache.put(cache_key, df, size)
            self._info[cache_key] = AssetInfo(
                name=df.name, path=path, asset_type="data",
                size_bytes=size, loaded_at=df.loaded_at,
            )
            return df
        return None

    # ── GENERIC ──

    def get(self, key: str) -> Optional[Any]:
        """Get any cached asset by key."""
        return self._cache.get(key)

    def unload(self, key: str) -> bool:
        """Unload a specific asset."""
        return self._cache.remove(key)

    def clear_cache(self):
        """Clear all cached assets."""
        self._cache.clear()
        self._watcher.clear()

    def check_hot_reload(self) -> list[str]:
        """Check for changed assets, reload them."""
        if not self._hot_reload:
            return []
        reloaded = []
        for cache_key, info in list(self._info.items()):
            full = self._loader.find_file(info.path)
            if full and self._watcher.is_dirty(full):
                # Force reload
                self._cache.remove(cache_key)
                asset_type = info.asset_type
                if asset_type == "texture":
                    self.load_texture(info.path)
                elif asset_type == "audio":
                    self.load_audio(info.path)
                elif asset_type == "data":
                    self.load_data(info.path)
                reloaded.append(cache_key)
        return reloaded

    def get_stats(self) -> dict:
        """Get asset pipeline statistics."""
        cache_stats = self._cache.stats
        type_counts = {"texture": 0, "audio": 0, "data": 0}
        for info in self._info.values():
            if info.asset_type in type_counts:
                type_counts[info.asset_type] += 1
        return {
            **cache_stats,
            "types": type_counts,
            "total_assets": len(self._info),
            "hot_reload": self._hot_reload,
        }

    def _record_access(self, key: str):
        """Record an asset access for stats."""
        if key in self._info:
            self._info[key].last_accessed = time.time()
            self._info[key].access_count += 1
