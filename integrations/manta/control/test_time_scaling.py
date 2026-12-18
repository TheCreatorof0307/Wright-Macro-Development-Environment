"""
MANTA RAY — Test-Time Scaling System.

Dynamically adjusts computation depth based on available time budget.
Not difficulty scaling — actual computational resource management.

Usage:
1. Register work items with base cost and importance
2. Each frame, allocate time budget
3. Scale work quality up/down based on remaining budget
4. Graceful degradation under pressure, quality boost when idle
"""

import math
import time
from dataclasses import dataclass, field
from typing import Callable, Optional


@dataclass
class WorkItem:
    """A unit of work that can be scaled."""
    name: str
    base_cost_ms: float = 1.0
    importance: float = 1.0  # 0-1, higher = harder to cut
    min_quality: float = 0.1  # Minimum quality floor
    current_quality: float = 1.0  # Current quality level (0-1)
    fn: Optional[Callable] = None  # The actual work function


@dataclass
class TimeBudget:
    """Frame-level time budget tracker."""
    total_ms: float = 33.0  # Target: 30 FPS
    remaining_ms: float = 33.0
    frame_count: int = 0
    avg_frame_ms: float = 0.0
    budget_pressure: float = 0.0  # 0=plenty, 1=crisis


class TestTimeScaling:
    """
    Manages computational resource allocation across subsystems.
    Scales quality up/down based on real-time performance.
    """

    def __init__(self, target_fps: float = 30.0):
        self.budget = TimeBudget(total_ms=1000.0 / target_fps)
        self._work_items: dict[str, WorkItem] = {}
        self._frame_history: list[float] = []
        self._pressure_history: list[float] = []

    def register_work(self, name: str, base_cost_ms: float,
                      importance: float = 0.5, min_quality: float = 0.1,
                      fn: Callable = None):
        """Register a scalable work item."""
        self._work_items[name] = WorkItem(
            name=name,
            base_cost_ms=base_cost_ms,
            importance=importance,
            min_quality=min_quality,
            fn=fn,
        )

    def begin_frame(self):
        """Start a new frame, reset budget."""
        self.budget.remaining_ms = self.budget.total_ms

        # Update frame time average
        self.budget.frame_count += 1

        # Calculate pressure
        if self._frame_history:
            avg = sum(self._frame_history[-30:]) / min(30, len(self._frame_history))
            self.budget.avg_frame_ms = avg
            ratio = avg / self.budget.total_ms
            # Smooth pressure
            target = max(0.0, min(1.0, (ratio - 1.0) * 2))  # 0 at target, 1 at 2x
            self.budget.budget_pressure = self.budget.budget_pressure * 0.9 + target * 0.1

    def get_quality(self, name: str) -> float:
        """Get current quality level for a work item (0-1)."""
        item = self._work_items.get(name)
        if not item:
            return 1.0

        pressure = self.budget.budget_pressure

        # High importance items resist quality loss longer
        resistance = item.importance

        # Quality drops as pressure rises, but important items resist
        if pressure > (1.0 - resistance * 0.5):
            excess = pressure - (1.0 - resistance * 0.5)
            quality = 1.0 - excess / (resistance * 0.5 + 0.01)
        else:
            quality = 1.0

        item.current_quality = max(item.min_quality, min(1.0, quality))
        return item.current_quality

    def allocate_time(self, name: str, estimated_ms: float) -> bool:
        """
        Check if we can afford this work item.
        If yes, deduct from budget and return True.
        If no, skip and return False.
        """
        item = self._work_items.get(name)
        if not item:
            # Unknown item — estimate based on pressure
            scaled_ms = estimated_ms * (1.0 - self.budget.budget_pressure * 0.5)
            if scaled_ms <= self.budget.remaining_ms:
                self.budget.remaining_ms -= scaled_ms
                return True
            return False

        # Scale cost by quality
        scaled_ms = estimated_ms * item.current_quality

        if scaled_ms <= self.budget.remaining_ms:
            self.budget.remaining_ms -= scaled_ms
            return True

        # Can't afford full quality — try minimum
        min_ms = estimated_ms * item.min_quality
        if min_ms <= self.budget.remaining_ms:
            self.budget.remaining_ms -= min_ms
            item.current_quality = item.min_quality
            return True

        # Can't afford even minimum — skip
        item.current_quality = item.min_quality
        return False

    def end_frame(self, actual_ms: float):
        """Record actual frame time for pressure calculation."""
        self._frame_history.append(actual_ms)
        if len(self._frame_history) > 120:
            self._frame_history = self._frame_history[-120:]

        # Adjust pressure
        ratio = actual_ms / self.budget.total_ms
        self.budget.budget_pressure = self.budget.budget_pressure * 0.95 + max(0, ratio - 1.0) * 0.05

    def get_work_summary(self) -> list:
        """Get current status of all work items."""
        return [
            {
                "name": item.name,
                "quality": item.current_quality,
                "importance": item.importance,
                "min_quality": item.min_quality,
                "can_run": item.current_quality >= item.min_quality,
            }
            for item in self._work_items.values()
        ]

    def get_pressure(self) -> float:
        """Get current budget pressure (0=plenty, 1=critical)."""
        return self.budget.budget_pressure

    def get_avg_frame_time(self) -> float:
        """Get average frame time over last 30 frames."""
        if not self._frame_history:
            return 0.0
        return sum(self._frame_history[-30:]) / min(30, len(self._frame_history))

    def recommend_action(self) -> str:
        """Get recommendation based on current pressure."""
        p = self.budget.budget_pressure
        if p < 0.1:
            return "budget_plenty — can add more work"
        elif p < 0.3:
            return "budget_healthy — normal operation"
        elif p < 0.5:
            return "budget_tight — consider reducing work quality"
        elif p < 0.8:
            return "budget_stressed — dropping low-priority work"
        else:
            return "budget_critical — emergency mode, minimal work only"
