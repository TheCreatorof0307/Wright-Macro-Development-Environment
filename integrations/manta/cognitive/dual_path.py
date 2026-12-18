#!/usr/bin/env python3
# manta/cognitive/dual_path.py — DualPathRouter.
#
# Route: cognitive_weight = smoothstep(μ₀-ε, μ₀+ε, effective_confidence)
#        hot_weight       = 1 - cognitive_weight
#
# effective_confidence = min(1.0, raw_conf * (floor + walk_scale * |attention_walk|))
#
# With μ₀=0.55, ε=0.30 => threshold band [0.25, 0.85]:
#  - conf 0.30 (walk=0): eff=0.12 → all hot
#  - conf 0.60 (walk=0): eff=0.24 → all hot
#  - conf 0.75 (walk=0): eff=0.30 → mostly hot
#  - conf 0.90 (walk=0): eff=0.36 → mostly hot
# In this design, the cognitive path activates only for facts that have
# BOTH high confidence AND high attention-walk priority.
# Tune _FLOOR higher (e.g., 0.7) if you want confidence alone to suffice.

from dataclasses import dataclass
from typing import Tuple


@dataclass
class RoutedFact:
    fact: str
    category: str
    confidence: float
    tick: int
    npc_id: str
    cognitive_weight: float
    hot_weight: float


class DualPathRouter:

    _MU0: float = 0.55
    _EPS: float = 0.30
    _FLOOR: float = 0.4
    _WALK_SCALE: float = 0.6

    def _smoothstep(self, lo: float, hi: float, x: float) -> float:
        t = max(0.0, min(1.0, (x - lo) / (hi - lo)))
        return t * t * (3.0 - 2.0 * t)

    def effective_confidence(self, raw_conf: float, walk: float = 0.0) -> float:
        m = self._FLOOR + self._WALK_SCALE * abs(walk)
        return min(1.0, raw_conf * min(m, 1.0))

    def fact_weight(self, confidence: float, walk: float = 0.0) -> Tuple[float, float]:
        eff = self.effective_confidence(confidence, walk)
        cog = self._smoothstep(self._MU0 - self._EPS, self._MU0 + self._EPS, eff)
        hot = 1.0 - cog
        return (cog, hot)

    def route(self, fact, walk: float = 0.0) -> RoutedFact:
        cog, hot = self.fact_weight(fact.confidence, walk)
        return RoutedFact(
            fact=fact.fact,
            category=fact.category,
            confidence=fact.confidence,
            tick=fact.tick,
            npc_id=fact.npc_id if hasattr(fact, 'npc_id') else '',
            cognitive_weight=cog,
            hot_weight=hot,
        )