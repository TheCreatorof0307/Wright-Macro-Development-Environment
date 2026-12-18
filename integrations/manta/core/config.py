"""
MANTA Engine Configuration.
Centralized config with defaults, file loading, validation.
"""

import os
import json
from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class WindowConfig:
    width: int = 800
    height: int = 600
    title: str = "MANTA — Real World Perception Engine"
    fullscreen: bool = False
    fps_cap: int = 60


@dataclass
class EngineConfig:
    tick_rate: int = 60
    render_rate: int = 30
    physics_rate: int = 60
    cognitive_rate: int = 12  # cognitive cycles per second
    max_entities: int = 4096
    debug: bool = False
    verbose: bool = False


@dataclass
class RendererConfig:
    width: int = 160  # terminal columns
    height: int = 50  # terminal rows
    fov: float = 1.047  # 60 degrees in radians
    max_depth: float = 20.0
    shade_chars: str = " ░▒▓█"
    floor_char: str = "."
    ceiling_char: str = " "
    entity_sprites: bool = True
    lighting: bool = True
    particles: bool = True
    minimap: bool = True
    minimap_size: int = 16


@dataclass
class PhysicsConfig:
    gravity: float = 0.0
    friction: float = 0.85
    cell_size: float = 1.0
    collision_layers: int = 4


@dataclass
class CognitiveConfig:
    enabled: bool = True
    db_path: str = ""
    memory_search_limit: int = 10
    perception_radius: float = 10.0
    cycle_interval_ticks: int = 5
    full_soul_check: bool = False


@dataclass
class AudioConfig:
    enabled: bool = True
    sample_rate: int = 22050
    buffer_size: int = 512
    master_volume: float = 0.7


@dataclass
class SecurityConfig:
    enabled: bool = True
    max_actions_per_tick: int = 100
    rate_limit_window: float = 1.0
    integrity_check_interval: float = 5.0
    audit_log: bool = True


@dataclass
class Config:
    window: WindowConfig = field(default_factory=WindowConfig)
    engine: EngineConfig = field(default_factory=EngineConfig)
    renderer: RendererConfig = field(default_factory=RendererConfig)
    physics: PhysicsConfig = field(default_factory=PhysicsConfig)
    cognitive: CognitiveConfig = field(default_factory=CognitiveConfig)
    audio: AudioConfig = field(default_factory=AudioConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)

    def __post_init__(self):
        # Set cognitive DB path if not specified
        if not self.cognitive.db_path:
            self.cognitive.db_path = os.path.expanduser("~/.qwen/konektika.db")

    def save(self, path: str):
        """Save config to JSON file."""
        with open(path, "w") as f:
            json.dump(asdict(self), f, indent=2)

    @classmethod
    def load(cls, path: str) -> "Config":
        """Load config from JSON file."""
        if not os.path.exists(path):
            return cls()
        with open(path) as f:
            data = json.load(f)
        cfg = cls()
        # Merge loaded data
        for section, values in data.items():
            if hasattr(cfg, section):
                target = getattr(cfg, section)
                if hasattr(target, "__dataclass_fields__"):
                    for k, v in values.items():
                        if hasattr(target, k):
                            setattr(target, k, v)
        return cfg
