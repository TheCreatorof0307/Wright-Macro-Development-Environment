"""
MANTA — The Real World Perception/Gaming Engine
v0.2.0 — Full Implementation

the undisclosed proprietary model's imagination space and simulation sandbox.
CPU-only, polyglot architecture, software rendering.

Architecture:
  Perception → NCC → Scoring → Soul → Knowledge Graph → Action
  Same pipeline later plugs into physical sensors/actuators for robotics.

TENSA-secured throughout.
"""

__version__ = "0.2.0"
__author__ = "M"

# Core exports
from .game import Game

# Cognitive pipeline
from .cognitive.pipeline import CognitivePipeline
from .cognitive.ray_integration import RayCognitiveEngine, create_ray_engine
from .cognitive.feedback_loop import CognitiveFeedbackBridge as FeedbackLoop

__all__ = [
    "Game",
    "CognitivePipeline",
    "RayCognitiveEngine",
    "create_ray_engine",
    "FeedbackLoop",
]
