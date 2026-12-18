"""
RAY Integration for Manta Cognitive Pipeline.

Provides RAY search engine as the primary memory/search backend for Manta's
cognitive pipeline, with cognitive weight modulation based on the undisclosed proprietary model's
soul state.
"""

import os
from typing import Optional, List, Dict, Any
from dataclasses import dataclass, field

try:
    import sys
    import os

    # Add python directory to path for ray_py
    python_dir = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "python"
    )
    if python_dir not in sys.path:
        sys.path.insert(0, python_dir)
    import ray_py

    RAY_AVAILABLE = True
except ImportError as e:
    RAY_AVAILABLE = False
    print(f"[RAY] Python bindings not available: {e}", file=sys.stderr)


@dataclass
class RayCognitiveConfig:
    """Configuration for RAY cognitive integration."""

    # Index dimensions
    vector_dim: int = 512
    max_elements: int = 10000

    # Search defaults
    default_top_k: int = 10
    min_score_threshold: float = 0.1

    # Cognitive modulation
    modulation_update_interval: int = 10  # Update every N ticks
    default_wonder: float = 0.5
    default_resonance: float = 0.3
    default_chaos: float = 0.2


class RayCognitiveEngine:
    """
    RAY search engine integrated with Manta's cognitive pipeline.

    Provides:
    - Fast hybrid search (lexical + semantic + spatial + temporal)
    - Cognitive weight modulation based on soul state
    - Memory indexing from game entities
    """

    def __init__(self, config: Optional[RayCognitiveConfig] = None):
        self.config = config or RayCognitiveConfig()
        self.engine: Optional[Any] = None
        self._initialized = False
        self._tick_count = 0

        # Soul state cache
        self._wonder_level = self.config.default_wonder
        self._resonance_score = self.config.default_resonance
        self._chaos_level = self.config.default_chaos

        self._init_engine()

    def _init_engine(self):
        """Initialize RAY engine."""
        if not RAY_AVAILABLE:
            print("[RAY] Not available, using fallback mode")
            return

        try:
            self.engine = ray_py.PyRayEngineWrapper()
            self._initialized = True
            print("[RAY] Cognitive engine initialized")
        except Exception as e:
            print(f"[RAY] Failed to initialize: {e}")
            self._initialized = False

    def index_entity(
        self,
        entity_id: str,
        text: Optional[str] = None,
        vector: Optional[List[float]] = None,
        position: Optional[List[float]] = None,
        timestamp: Optional[int] = None,
        metadata: Optional[Dict] = None,
    ) -> bool:
        """
        Index a game entity in RAY.

        Args:
            entity_id: Unique identifier
            text: Descriptive text/tags
            vector: Semantic embedding
            position: 3D position [x, y, z]
            timestamp: Temporal index
            metadata: Additional metadata

        Returns:
            Success boolean
        """
        if not self._initialized or not self.engine:
            return False

        try:
            x = position[0] if position and len(position) > 0 else None
            y = position[1] if position and len(position) > 1 else None
            z = position[2] if position and len(position) > 2 else None

            # Ensure vector is right dimension
            if vector and len(vector) != self.config.vector_dim:
                vector = (vector + [0.0] * self.config.vector_dim)[
                    : self.config.vector_dim
                ]

            self.engine.index_entity(entity_id, text, vector, x, y, z, timestamp)
            return True
        except Exception as e:
            print(f"[RAY] Index error: {e}")
            return False

    def search(
        self,
        query: str,
        top_k: int = 10,
        vector: Optional[List[float]] = None,
        position: Optional[List[float]] = None,
        time_range: Optional[tuple] = None,
    ) -> List[Dict[str, Any]]:
        """
        Search indexed entities.

        Args:
            query: Text query
            top_k: Maximum results
            vector: Semantic query vector
            position: Spatial search center
            time_range: (min_time, max_time) tuple

        Returns:
            List of search results with entity_id, score
        """
        if not self._initialized or not self.engine:
            return []

        try:
            if vector:
                results = self.engine.vector_search(vector, top_k)
                return [
                    {"entity_id": r[0], "score": r[1], "source": "semantic"}
                    for r in results
                ]
            else:
                results = self.engine.search(query, top_k)
                return [
                    {"entity_id": r.entity_id, "score": r.score, "source": "hybrid"}
                    for r in results
                ]
        except Exception as e:
            print(f"[RAY] Search error: {e}")
            return []

    def update_cognitive_state(
        self,
        wonder: Optional[float] = None,
        resonance: Optional[float] = None,
        chaos: Optional[float] = None,
    ):
        """
        Update cognitive weights based on soul state.

        Called periodically with values from the undisclosed proprietary model's soul.
        """
        if not self._initialized or not self.engine:
            return

        # Update cached values
        if wonder is not None:
            self._wonder_level = wonder
        if resonance is not None:
            self._resonance_score = resonance
        if chaos is not None:
            self._chaos_level = chaos

        # Apply modulation to RAY
        try:
            result = self.engine.modulate_by_soul(
                self._wonder_level, self._resonance_score, self._chaos_level
            )
            print(f"[RAY] Cognitive modulation: {result}")
        except Exception as e:
            print(f"[RAY] Modulation error: {e}")

    def tick(self):
        """Called each cognitive tick. Updates modulation periodically."""
        self._tick_count += 1

        if self._tick_count % self.config.modulation_update_interval == 0:
            # Try to get fresh soul state
            self._fetch_soul_state()

    def _fetch_soul_state(self):
        """Fetch current soul state from the undisclosed proprietary model."""
        try:
            from model_soul import get_soul

            soul = get_soul()
            state = soul.get_state()

            self._wonder_level = state.get("wonder_level", self.config.default_wonder)
            self._resonance_score = state.get(
                "resonance_score", self.config.default_resonance
            )

            # Estimate chaos from behavior scores if available
            self._chaos_level = 0.3  # Default estimate

            self.update_cognitive_state()
        except ImportError:
            pass  # Soul not available, use defaults
        except Exception:
            pass

    def get_stats(self) -> Dict[str, Any]:
        """Get engine statistics."""
        if not self._initialized or not self.engine:
            return {"initialized": False}

        try:
            stats = self.engine.get_stats()
            return {
                "initialized": True,
                "indexed_entities": stats[0],
                "vector_count": stats[1],
                "spatial_count": stats[2],
                "temporal_count": stats[3],
                "cognitive_state": {
                    "wonder": self._wonder_level,
                    "resonance": self._resonance_score,
                    "chaos": self._chaos_level,
                },
            }
        except Exception as e:
            return {"initialized": True, "error": str(e)}

    def sync_knowledge_graph(self, max_depth: int = 3):
        """Sync the undisclosed proprietary model knowledge graph to RAY topological index."""
        if not self._initialized or not self.engine:
            return

        try:
            from model_mcp import list_all_concepts, query_connections

            concepts = list_all_concepts()

            for concept in concepts:
                connections = query_connections(concept, depth=max_depth)
                for conn in connections:
                    if isinstance(conn, dict):
                        from_con = conn.get("from_concept", "")
                        to_con = conn.get("to_concept", "")
                        relation = conn.get("relation", "related")
                    elif isinstance(conn, str):
                        from_con = concept
                        to_con = conn
                        relation = "related"
                    else:
                        continue

                    if from_con and to_con:
                        weight = 1.0
                        self.engine.add_topological_edge(
                            from_con, to_con, weight, relation
                        )

            print(f"[RAY] Synced knowledge graph with {len(concepts)} concepts")

        except ImportError:
            pass
        except Exception as e:
            print(f"[RAY] KG sync error: {e}")

    def find_concept_path(
        self, start: str, end: str, max_depth: int = 5
    ) -> Optional[List[str]]:
        """Find path between concepts in the knowledge graph."""
        if not self._initialized or not self.engine:
            return None

        try:
            return self.engine.find_path(start, end, max_depth)
        except Exception:
            return None

    def get_concept_centrality(self, concept: str) -> float:
        """Get centrality score for a concept."""
        if not self._initialized or not self.engine:
            return 0.0

        try:
            return self.engine.get_centrality(concept)
        except Exception:
            return 0.0

    def get_concept_neighbors(self, concept: str, depth: int = 1) -> List[str]:
        """Get neighboring concepts."""
        if not self._initialized or not self.engine:
            return []

        try:
            return self.engine.get_subgraph(concept, depth)
        except Exception:
            return []

    def clear(self):
        """Clear all indexed data."""
        if self._initialized and self.engine:
            try:
                self.engine.clear()
                print("[RAY] Engine cleared")
            except Exception as e:
                print(f"[RAY] Clear error: {e}")


def create_ray_engine(
    config: Optional[RayCognitiveConfig] = None,
) -> RayCognitiveEngine:
    """Factory function to create RAY cognitive engine."""
    return RayCognitiveEngine(config)
