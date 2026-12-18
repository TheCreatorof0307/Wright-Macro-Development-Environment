"""
RAY Search Engine — Python Bridge

Loads the compiled Rust `ray_py.so` shared object and exposes a clean
Python interface for the Manta cognitive pipeline and the undisclosed proprietary model.

Usage:
    from manta.ray import RaySearchBridge
    bridge = RaySearchBridge()
    bridge.index("entity_1", text="the undisclosed proprietary model is a cognitive OS")
    results = bridge.search("cognitive", top_k=5)
"""

import importlib.util
import os
import sys
from typing import Optional, List, Dict, Any

# Locate the compiled .so (supports both ray_py.so and Cargo's libmanta_ray.so)
_RAY_DIR = os.path.dirname(os.path.abspath(__file__))
_PYTHON_DIR = os.path.join(
    os.path.dirname(os.path.dirname(_RAY_DIR)), "python"
)
_CARGO_TARGET_DIR = os.environ.get("CARGO_TARGET_DIR", "/mnt/kira1/build/cargo")
_CANDIDATE_PATHS = [
    os.path.join(_PYTHON_DIR, "ray_py.so"),
    os.path.join(_RAY_DIR, "ray_py.so"),
    os.path.join(_RAY_DIR, "target", "release", "libmanta_ray.so"),
    os.path.join(_CARGO_TARGET_DIR, "release", "libmanta_ray.so"),
]
_SO_PATH = next((p for p in _CANDIDATE_PATHS if os.path.exists(p)), _CANDIDATE_PATHS[0])

# Try to import the native module (module init symbol in python.rs is PyInit_ray_py)
_RAY_NATIVE = None
RAY_AVAILABLE = False
for _candidate in _CANDIDATE_PATHS:
    if not os.path.exists(_candidate):
        continue
    try:
        _spec = importlib.util.spec_from_file_location("ray_py", _candidate)
        if _spec and _spec.loader:
            _mod = importlib.util.module_from_spec(_spec)
            _spec.loader.exec_module(_mod)
            _RAY_NATIVE = _mod
            _SO_PATH = _candidate
            RAY_AVAILABLE = True
            break
    except Exception:
        continue

if not RAY_AVAILABLE:
    try:
        if _PYTHON_DIR not in sys.path:
            sys.path.insert(0, _PYTHON_DIR)
        import ray_py as _RAY_NATIVE

        RAY_AVAILABLE = True
    except ImportError:
        RAY_AVAILABLE = False


class RaySearchBridge:
    """
    Python wrapper around the Rust RAY search engine (ray_py.so).

    Provides:
    - index(entity_id, text, vector, position, timestamp) — Add entity
    - search(query, top_k) — Hybrid search
    - vector_search(vector, top_k) — Semantic search
    - stats() — Engine statistics
    - modulate(wonder, resonance, chaos) — Soul-driven weight adjustment
    """

    def __init__(self):
        self._engine = None
        self._fallback_index: Dict[str, Dict[str, Any]] = {}

        if RAY_AVAILABLE and _RAY_NATIVE is not None:
            try:
                self._engine = _RAY_NATIVE.PyRayEngineWrapper()
                print(f"[RAY Bridge] Loaded native engine from {_SO_PATH}")
            except Exception as e:
                print(f"[RAY Bridge] Native init failed: {e}, using fallback")
        else:
            print("[RAY Bridge] Native module not found, using in-memory fallback")

    @property
    def is_native(self) -> bool:
        return self._engine is not None

    def index(
        self,
        entity_id: str,
        text: Optional[str] = None,
        vector: Optional[List[float]] = None,
        position: Optional[List[float]] = None,
        timestamp: Optional[int] = None,
    ) -> bool:
        """Index an entity for search."""
        if self._engine:
            try:
                x = position[0] if position and len(position) > 0 else None
                y = position[1] if position and len(position) > 1 else None
                z = position[2] if position and len(position) > 2 else None
                self._engine.index_entity(entity_id, text, vector, x, y, z, timestamp)
                return True
            except Exception as e:
                print(f"[RAY Bridge] Index error: {e}")
                return False
        else:
            # Fallback: in-memory dict
            self._fallback_index[entity_id] = {
                "text": text or "",
                "vector": vector,
                "position": position,
                "timestamp": timestamp,
            }
            return True

    def search(self, query: str, top_k: int = 10) -> List[Dict[str, Any]]:
        """Search indexed entities by text query."""
        if self._engine:
            try:
                results = self._engine.search(query, top_k)
                return [
                    {"entity_id": r.entity_id, "score": r.score, "source": "native"}
                    for r in results
                ]
            except Exception as e:
                print(f"[RAY Bridge] Search error: {e}")
                return []
        else:
            # Fallback: simple text matching
            query_lower = query.lower()
            scored = []
            for eid, data in self._fallback_index.items():
                text = (data.get("text") or "").lower()
                if query_lower in text:
                    score = len(query_lower) / max(len(text), 1)
                    scored.append({"entity_id": eid, "score": score, "source": "fallback"})
            scored.sort(key=lambda x: x["score"], reverse=True)
            return scored[:top_k]

    def vector_search(self, vector: List[float], top_k: int = 10) -> List[Dict[str, Any]]:
        """Semantic search by embedding vector."""
        if self._engine:
            try:
                results = self._engine.vector_search(vector, top_k)
                return [
                    {"entity_id": r[0], "score": r[1], "source": "semantic"}
                    for r in results
                ]
            except Exception as e:
                print(f"[RAY Bridge] Vector search error: {e}")
                return []
        return []

    def modulate(self, wonder: float = 0.5, resonance: float = 0.3, chaos: float = 0.2):
        """Modulate search weights based on soul state."""
        if self._engine:
            try:
                return self._engine.modulate_by_soul(wonder, resonance, chaos)
            except Exception:
                pass

    def stats(self) -> Dict[str, Any]:
        """Get engine statistics."""
        if self._engine:
            try:
                s = self._engine.get_stats()
                return {
                    "backend": "native_rust",
                    "indexed_entities": s[0],
                    "vector_count": s[1],
                    "spatial_count": s[2],
                    "temporal_count": s[3],
                }
            except Exception as e:
                return {"backend": "native_rust", "error": str(e)}
        return {
            "backend": "python_fallback",
            "indexed_entities": len(self._fallback_index),
        }

    def clear(self):
        """Clear all indexed data."""
        if self._engine:
            try:
                self._engine.clear()
            except Exception:
                pass
        self._fallback_index.clear()


# Module-level convenience
def create_bridge() -> RaySearchBridge:
    """Factory function to create a RAY search bridge."""
    return RaySearchBridge()
