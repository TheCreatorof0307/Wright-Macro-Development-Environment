"""
MANTA RAY — Course Correction System.

Detects when agents deviate from plans and triggers recovery.
Handles:
- Path drift detection
- Goal abandonment when unreachable
- Recovery behavior injection
- Confidence decay and replanning
"""

import math
import time
from dataclasses import dataclass, field


@dataclass
class CourseState:
    """Tracks an agent's progress toward its goal."""
    agent_id: int = 0
    goal_x: float = 0.0
    goal_y: float = 0.0
    start_time: float = 0.0
    expected_duration: float = 10.0  # seconds
    waypoints_completed: int = 0
    total_waypoints: int = 0
    last_pos_x: float = 0.0
    last_pos_y: float = 0.0
    last_pos_time: float = 0.0
    velocity_toward_goal: float = 0.0
    stuck_counter: int = 0
    recovery_attempts: int = 0
    max_recoveries: int = 3
    abandoned: bool = False

    def progress_rate(self, current_x: float, current_y: float) -> float:
        """Compute rate of progress toward goal (units/sec)."""
        dt = time.time() - self.last_pos_time
        if dt < 0.1:
            return self.velocity_toward_goal

        # Distance covered toward goal
        d1 = math.sqrt((self.last_pos_x - self.goal_x)**2 + (self.last_pos_y - self.goal_y)**2)
        d2 = math.sqrt((current_x - self.goal_x)**2 + (current_y - self.goal_y)**2)
        rate = (d1 - d2) / dt

        self.last_pos_x = current_x
        self.last_pos_y = current_y
        self.last_pos_time = time.time()
        self.velocity_toward_goal = rate
        return rate

    def distance_to_goal(self, current_x: float, current_y: float) -> float:
        return math.sqrt((current_x - self.goal_x)**2 + (current_y - self.goal_y)**2)


class CourseCorrectionSystem:
    """
    Monitors agents for deviation from plans.
    Detects: stuck agents, wandering off path, unreachable goals.
    Triggers: replanning, fallback behavior, goal abandonment.
    """

    def __init__(self, stuck_threshold: float = 0.05,
                 stuck_duration: float = 5.0,
                 off_path_distance: float = 5.0):
        self._courses: dict = {}
        self.stuck_threshold = stuck_threshold  # units/sec
        self.stuck_duration = stuck_duration
        self.off_path_distance = off_path_distance

    def assign_goal(self, agent_id: int, goal_x: float, goal_y: float,
                    expected_duration: float = 10.0, total_waypoints: int = 0):
        """Set a goal for an agent and start tracking."""
        self._courses[agent_id] = CourseState(
            agent_id=agent_id,
            goal_x=goal_x,
            goal_y=goal_y,
            start_time=time.time(),
            expected_duration=expected_duration,
            total_waypoints=total_waypoints,
            last_pos_x=goal_x,
            last_pos_y=goal_y,
            last_pos_time=time.time(),
        )

    def update(self, agent_id: int, current_x: float, current_y: float) -> dict:
        """
        Check course correction for an agent.
        Returns dict with status and recommended action.
        """
        course = self._courses.get(agent_id)
        if not course or course.abandoned:
            return {"status": "not_tracking", "action": "none"}

        dist = course.distance_to_goal(current_x, current_y)
        rate = course.progress_rate(current_x, current_y)
        elapsed = time.time() - course.start_time

        # Arrived?
        if dist < 0.5:
            del self._courses[agent_id]
            return {"status": "arrived", "action": "complete", "elapsed": elapsed}

        # Stuck detection
        if abs(rate) < self.stuck_threshold:
            course.stuck_counter += 1
            if course.stuck_counter * 0.1 >= self.stuck_duration:  # Assuming 100ms updates
                if course.recovery_attempts >= course.max_recoveries:
                    course.abandoned = True
                    return {
                        "status": "goal_unreachable",
                        "action": "abandon",
                        "reason": "max_recoveries_exceeded",
                    }
                course.recovery_attempts += 1
                course.stuck_counter = 0
                return {
                    "status": "stuck",
                    "action": "replan",
                    "reason": f"no_progress_for_{self.stuck_duration}s",
                    "recovery_attempt": course.recovery_attempts,
                }
        else:
            course.stuck_counter = max(0, course.stuck_counter - 1)

        # Off-path detection (far from expected path)
        if dist > self.off_path_distance:
            return {
                "status": "off_path",
                "action": "reroute",
                "reason": f"distance_to_goal={dist:.1f} > {self.off_path_distance}",
            }

        # Timeout check
        if elapsed > course.expected_duration * 2:
            if course.recovery_attempts >= course.max_recoveries:
                course.abandoned = True
                return {
                    "status": "timeout",
                    "action": "abandon",
                    "reason": "exceeded_max_time",
                }
            course.recovery_attempts += 1
            return {
                "status": "timeout",
                "action": "replan",
                "reason": f"elapsed={elapsed:.0f}s > expected={course.expected_duration}s",
            }

        return {
            "status": "on_course",
            "action": "continue",
            "distance": dist,
            "progress_rate": rate,
        }

    def remove(self, agent_id: int):
        if agent_id in self._courses:
            del self._courses[agent_id]

    def stats(self) -> dict:
        active = len(self._courses)
        stuck = sum(1 for c in self._courses.values() if c.stuck_counter > 0)
        recovering = sum(1 for c in self._courses.values() if c.recovery_attempts > 0)
        return {
            "tracking": active,
            "stuck": stuck,
            "recovering": recovering,
            "abandoned": sum(1 for c in self._courses.values() if c.abandoned),
        }
