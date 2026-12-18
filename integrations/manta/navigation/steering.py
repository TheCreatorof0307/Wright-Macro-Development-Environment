"""
MANTA RAY — Navigation & Control Systems.

Steering behaviors, motor control, and navigation for NPCs and agents.
"""

import math
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class SteeringOutput:
    """Steering force to apply."""
    linear_x: float = 0.0
    linear_y: float = 0.0
    angular: float = 0.0
    weight: float = 1.0


class SteeringBehaviors:
    """
    Classic steering behaviors for autonomous agents.
    Each returns a SteeringOutput to blend with others.
    """

    @staticmethod
    def seek(pos_x, pos_y, pos_rot, target_x, target_y,
             max_speed: float = 3.0, max_force: float = 1.0) -> SteeringOutput:
        """Steer toward target."""
        dx = target_x - pos_x
        dy = target_y - pos_y
        dist = math.sqrt(dx*dx + dy*dy)
        if dist < 0.01:
            return SteeringOutput()

        # Desired velocity
        desired_speed = max_speed if dist > 1.0 else max_speed * (dist / 1.0)
        dx = dx / dist * desired_speed
        dy = dy / dist * desired_speed

        # Steering = desired - current (simplified: assume current velocity is toward rotation)
        cx = math.cos(pos_rot) * max_speed * 0.5
        cy = math.sin(pos_rot) * max_speed * 0.5

        return SteeringOutput(
            linear_x=(dx - cx) * max_force,
            linear_y=(dy - cy) * max_force,
            weight=1.0,
        )

    @staticmethod
    def flee(pos_x, pos_y, target_x, target_y,
             max_speed: float = 3.0, max_force: float = 1.0,
             flee_dist: float = 3.0) -> SteeringOutput:
        """Steer away from target if too close."""
        dx = pos_x - target_x
        dy = pos_y - target_y
        dist = math.sqrt(dx*dx + dy*dy)
        if dist > flee_dist or dist < 0.01:
            return SteeringOutput()

        desired_speed = max_speed
        dx = dx / dist * desired_speed
        dy = dy / dist * desired_speed

        return SteeringOutput(
            linear_x=dx * max_force,
            linear_y=dy * max_force,
            weight=1.0,
        )

    @staticmethod
    def arrive(pos_x, pos_y, pos_rot, target_x, target_y,
               max_speed: float = 3.0, max_force: float = 1.0,
               slow_radius: float = 2.0) -> SteeringOutput:
        """Steer toward target and slow down when close."""
        dx = target_x - pos_x
        dy = target_y - pos_y
        dist = math.sqrt(dx*dx + dy*dy)
        if dist < 0.01:
            return SteeringOutput()

        # Ramp down speed as we approach
        if dist < slow_radius:
            desired_speed = max_speed * (dist / slow_radius)
        else:
            desired_speed = max_speed

        dx = dx / dist * desired_speed
        dy = dy / dist * desired_speed
        cx = math.cos(pos_rot) * max_speed * 0.5
        cy = math.sin(pos_rot) * max_speed * 0.5

        return SteeringOutput(
            linear_x=(dx - cx) * max_force,
            linear_y=(dy - cy) * max_force,
            weight=1.0,
        )

    @staticmethod
    def wander(pos_x, pos_y, pos_rot, wander_distance: float = 3.0,
               wander_radius: float = 1.0, wander_jitter: float = 0.3,
               max_force: float = 0.5, _state: dict = None) -> SteeringOutput:
        """Steer in a generally wandering direction."""
        if _state is None:
            _state = {"angle": 0.0}

        # Jitter the wander angle
        import random
        _state["angle"] += random.uniform(-wander_jitter, wander_jitter)

        # Circle ahead of agent
        cx = pos_x + math.cos(pos_rot) * wander_distance
        cy = pos_y + math.sin(pos_rot) * wander_distance

        # Displacement on circle
        tx = cx + math.cos(_state["angle"]) * wander_radius
        ty = cy + math.sin(_state["angle"]) * wander_radius

        return SteeringOutput(
            linear_x=(tx - pos_x) * max_force * 0.3,
            linear_y=(ty - pos_y) * max_force * 0.3,
            weight=1.0,
        )

    @staticmethod
    def avoid_obstacle(pos_x, pos_y, pos_rot, obstacles: list,
                       avoid_dist: float = 2.0, max_force: float = 1.0) -> SteeringOutput:
        """Steer away from nearby obstacles."""
        steer_x, steer_y = 0.0, 0.0
        for obs in obstacles:
            dx = pos_x - obs.get('x', obs.get('px', 0))
            dy = pos_y - obs.get('y', obs.get('py', 0))
            dist = math.sqrt(dx*dx + dy*dy)
            if dist < avoid_dist and dist > 0.01:
                weight = (avoid_dist - dist) / avoid_dist
                steer_x += (dx / dist) * weight * max_force
                steer_y += (dy / dist) * weight * max_force

        return SteeringOutput(
            linear_x=steer_x,
            linear_y=steer_y,
            weight=1.0,
        )


class MotorController:
    """
    Converts steering output into actual velocity/rotation changes.
    Handles acceleration limits, max speed clamping, and dead zones.
    """

    def __init__(self, max_speed: float = 5.0, max_angular: float = 3.0,
                 acceleration: float = 10.0, angular_acceleration: float = 5.0,
                 dead_zone: float = 0.05):
        self.max_speed = max_speed
        self.max_angular = max_angular
        self.acceleration = acceleration
        self.angular_accel = angular_acceleration
        self.dead_zone = dead_zone

    def apply_steering(self, entity, steer: SteeringOutput, dt: float):
        """Apply steering forces to entity's velocity and rotation."""
        vel = entity.get("velocity")
        transform = entity.get("transform")
        if not vel or not transform:
            return

        # Linear acceleration
        ax = steer.linear_x
        ay = steer.linear_y

        # Clamp acceleration
        mag = math.sqrt(ax*ax + ay*ay)
        if mag > self.acceleration:
            ax = ax / mag * self.acceleration
            ay = ay / mag * self.acceleration

        vel.vx += ax * dt
        vel.vy += ay * dt

        # Clamp speed
        speed = math.sqrt(vel.vx**2 + vel.vy**2)
        if speed > self.max_speed:
            vel.vx = vel.vx / speed * self.max_speed
            vel.vy = vel.vy / speed * self.max_speed

        # Dead zone — stop if very slow
        if speed < self.dead_zone:
            vel.vx = 0.0
            vel.vy = 0.0

        # Angular steering
        if abs(steer.angular) > self.dead_zone:
            transform.rotation += steer.angular * dt * self.angular_accel
            # Clamp angular velocity
            transform.rotation = transform.rotation % (2 * math.pi)


class NavigationSystem:
    """
    Complete navigation system combining:
    - Pathfinding (A* from ai/engine.py)
    - Steering behaviors
    - Motor control
    - Waypoint following
    """

    def __init__(self):
        self._pathfinder = None
        self._steering = SteeringBehaviors()
        self._motor = MotorController()
        self._active_paths: dict = {}  # entity_id -> list of waypoints
        self._wander_state: dict = {}  # entity_id -> wander state

    def set_pathfinder(self, pathfinder):
        self._pathfinder = pathfinder

    def assign_path(self, entity_id: int, start: tuple, goal: tuple):
        """Compute and store a path for an entity."""
        if self._pathfinder:
            path = self._pathfinder.find_path(start, goal)
            if path:
                self._active_paths[entity_id] = path
                return path
        return []

    def update(self, entity, dt: float, world=None):
        """Update navigation for one entity per frame."""
        if not (entity.has("transform") and entity.has("velocity")):
            return

        transform = entity.get("transform")
        behavior = entity.get("behavior_state")

        # Get active path
        path = self._active_paths.get(entity.id, [])
        obstacles = self._get_obstacles(world, entity) if world else []

        # Determine steering based on behavior
        if path and len(path) > 0:
            # Follow path — seek next waypoint
            target_x, target_y = path[0]
            dx = transform.x - target_x
            dy = transform.y - target_y
            if math.sqrt(dx*dx + dy*dy) < 0.5:
                # Reached waypoint, remove it
                path.pop(0)
                if not path:
                    del self._active_paths[entity.id]
                target_x, target_y = path[0] if path else (target_x, target_y)

            if behavior and behavior.state == "flee":
                steer = self._steering.flee(transform.x, transform.y, target_x, target_y)
            else:
                steer = self._steering.arrive(transform.x, transform.y, transform.rotation,
                                              target_x, target_y, slow_radius=1.5)
        elif behavior:
            # No path — use behavior-driven steering
            state = self._wander_state.get(entity.id, {"angle": 0.0})
            if behavior.state == "idle":
                steer = self._steering.wander(
                    transform.x, transform.y, transform.rotation,
                    _state=state
                )
            elif behavior.state == "patrol":
                # Wander near patrol area
                steer = self._steering.wander(
                    transform.x, transform.y, transform.rotation,
                    wander_distance=2.0, _state=state
                )
            else:
                steer = SteeringOutput()
            self._wander_state[entity.id] = state
        else:
            steer = SteeringOutput()

        # Apply obstacle avoidance (additive)
        if obstacles:
            avoid = self._steering.avoid_obstacle(
                transform.x, transform.y, transform.rotation,
                obstacles, avoid_dist=1.5
            )
            steer.linear_x += avoid.linear_x * 0.5
            steer.linear_y += avoid.linear_y * 0.5

        # Apply through motor controller
        self._motor.apply_steering(entity, steer, dt)

    def _get_obstacles(self, world, entity) -> list:
        """Get nearby obstacles for avoidance."""
        obstacles = []
        for other in world.query("transform", "collider"):
            if other.id == entity.id:
                continue
            col = other.get("collider")
            if col and col.solid and not col.trigger:
                t = other.get("transform")
                obstacles.append({"x": t.x, "y": t.y})
        return obstacles

    def clear_path(self, entity_id: int):
        if entity_id in self._active_paths:
            del self._active_paths[entity_id]

    @property
    def active_path_count(self) -> int:
        return len(self._active_paths)
