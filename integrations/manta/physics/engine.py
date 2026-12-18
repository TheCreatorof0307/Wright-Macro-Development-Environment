"""
MANTA Physics Engine.
CPU-only, 2D/3D collision detection and response.
AABB, circle, point colliders. Spatial hash for broad phase.
"""

import math
from dataclasses import dataclass, field
from typing import Optional

from ..ecs.entity import World, Entity


@dataclass
class ContactPoint:
    """Collision contact information."""
    entity_a: int = 0
    entity_b: int = 0
    normal_x: float = 0.0
    normal_y: float = 0.0
    depth: float = 0.0
    friction: float = 0.0
    bounce: float = 0.0


class PhysicsEngine:
    """
    Full physics engine with:
    - Broad phase: spatial hash grid
    - Narrow phase: AABB-AABB, Circle-Circle, AABB-Circle
    - Resolution: impulse-based, configurable restitution/friction
    """

    def __init__(self, gravity: float = 0.0, cell_size: float = 1.0):
        self.gravity = gravity
        self.cell_size = cell_size
        self.contacts: list[ContactPoint] = []
        self._collision_callbacks: dict[tuple[str, str], list[callable]] = {}

    def on_collision(self, tag_a: str, tag_b: str, callback: callable):
        """Register collision callback between entity tags."""
        key = tuple(sorted([tag_a, tag_b]))
        if key not in self._collision_callbacks:
            self._collision_callbacks[key] = []
        self._collision_callbacks[key].append(callback)

    def step(self, world: World, delta: float):
        """Run one physics step: gravity → broad phase → narrow phase → resolve."""
        self.contacts.clear()

        # Apply gravity
        self._apply_gravity(world)

        # Integrate velocities
        self._integrate(world, delta)

        # Collision detection
        self._detect_collisions(world)

        # Collision resolution
        self._resolve_collisions(world)

    def _apply_gravity(self, world: World):
        """Apply gravity to rigidbodies."""
        if self.gravity == 0.0:
            return

        for entity in world.query("transform", "velocity", "rigidbody"):
            rb = entity.get("rigidbody")
            vel = entity.get("velocity")
            vel.vy += self.gravity * rb.gravity_scale

    def _integrate(self, world: World, delta: float):
        """Integrate positions from velocities."""
        for entity in world.query("transform", "velocity"):
            transform = entity.get("transform")
            velocity = entity.get("velocity")

            transform.x += velocity.vx * delta
            transform.y += velocity.vy * delta

            # Apply drag
            if entity.has("rigidbody"):
                rb = entity.get("rigidbody")
                velocity.vx *= (1.0 - rb.drag * delta)
                velocity.vy *= (1.0 - rb.drag * delta)

            # Update spatial index
            world.update_spatial(entity.id, transform.x, transform.y)

    def _detect_collisions(self, world: World):
        """Broad phase + narrow phase collision detection."""
        # Get all entities with colliders
        entities_with_colliders = world.query("transform", "collider")

        # Spatial hash broad phase
        checked = set()

        for entity in entities_with_colliders:
            transform = entity.get("transform")
            collider = entity.get("collider")

            # Find nearby entities
            search_radius = max(collider.width, collider.height, collider.radius * 2) + 1.0
            nearby = world.query_nearby(
                transform.x, transform.y, search_radius,
                "transform", "collider"
            )

            for other in nearby:
                if other.id == entity.id:
                    continue

                pair = tuple(sorted([entity.id, other.id]))
                if pair in checked:
                    continue
                checked.add(pair)

                # Narrow phase
                contact = self._test_collision(entity, other)
                if contact:
                    self.contacts.append(contact)

    def _test_collision(self, a: Entity, b: Entity) -> Optional[ContactPoint]:
        """Narrow phase collision test."""
        ta = a.get("transform")
        tb = b.get("transform")
        ca = a.get("collider")
        cb = b.get("collider")

        if not (ta and tb and ca and cb):
            return None

        # AABB vs AABB
        if ca.shape == "rect" and cb.shape == "rect":
            return self._test_aabb_aabb(ta, ca, tb, cb, a.id, b.id)

        # Circle vs Circle
        if ca.shape == "circle" and cb.shape == "circle":
            return self._test_circle_circle(ta, ca, tb, cb, a.id, b.id)

        # AABB vs Circle
        if ca.shape == "rect" and cb.shape == "circle":
            return self._test_aabb_circle(ta, ca, tb, cb, a.id, b.id)
        if ca.shape == "circle" and cb.shape == "rect":
            contact = self._test_aabb_circle(tb, cb, ta, ca, b.id, a.id)
            if contact:
                contact.normal_x *= -1
                contact.normal_y *= -1
            return contact

        return None

    def _test_aabb_aabb(self, ta, ca, tb, cb, id_a, id_b) -> Optional[ContactPoint]:
        """AABB vs AABB collision test."""
        ax1 = ta.x + ca.offset_x - ca.width / 2
        ax2 = ta.x + ca.offset_x + ca.width / 2
        ay1 = ta.y + ca.offset_y - ca.height / 2
        ay2 = ta.y + ca.offset_y + ca.height / 2

        bx1 = tb.x + cb.offset_x - cb.width / 2
        bx2 = tb.x + cb.offset_x + cb.width / 2
        by1 = tb.y + cb.offset_y - cb.height / 2
        by2 = tb.y + cb.offset_y + cb.height / 2

        if ax1 < bx2 and ax2 > bx1 and ay1 < by2 and ay2 > by1:
            # Calculate overlap
            overlap_x = min(ax2 - bx1, bx2 - ax1)
            overlap_y = min(ay2 - by1, by2 - ay1)

            contact = ContactPoint(entity_a=id_a, entity_b=id_b)

            if overlap_x < overlap_y:
                contact.depth = overlap_x
                contact.normal_x = 1.0 if ta.x < tb.x else -1.0
                contact.normal_y = 0.0
            else:
                contact.depth = overlap_y
                contact.normal_x = 0.0
                contact.normal_y = 1.0 if ta.y < tb.y else -1.0

            return contact
        return None

    def _test_circle_circle(self, ta, ca, tb, cb, id_a, id_b) -> Optional[ContactPoint]:
        """Circle vs Circle collision test."""
        dx = tb.x - ta.x
        dy = tb.y - ta.y
        dist_sq = dx * dx + dy * dy
        radius_sum = ca.radius + cb.radius

        if dist_sq < radius_sum * radius_sum and dist_sq > 0.0001:
            dist = math.sqrt(dist_sq)
            contact = ContactPoint(
                entity_a=id_a, entity_b=id_b,
                normal_x=dx / dist, normal_y=dy / dist,
                depth=radius_sum - dist
            )
            return contact
        return None

    def _test_aabb_circle(self, ta, ca, tb, cb, id_a, id_b) -> Optional[ContactPoint]:
        """AABB vs Circle collision test."""
        # Find closest point on AABB to circle center
        closest_x = max(ta.x + ca.offset_x - ca.width / 2,
                       min(tb.x, ta.x + ca.offset_x + ca.width / 2))
        closest_y = max(ta.y + ca.offset_y - ca.height / 2,
                       min(tb.y, ta.y + ca.offset_y + ca.height / 2))

        dx = tb.x - closest_x
        dy = tb.y - closest_y
        dist_sq = dx * dx + dy * dy

        if dist_sq < cb.radius * cb.radius:
            dist = math.sqrt(dist_sq) if dist_sq > 0.0001 else 0.0001
            contact = ContactPoint(
                entity_a=id_a, entity_b=id_b,
                normal_x=dx / dist, normal_y=dy / dist,
                depth=cb.radius - dist
            )
            return contact
        return None

    def _resolve_collisions(self, world: World):
        """Resolve all detected collisions."""
        for contact in self.contacts:
            entity_a = world.get_entity(contact.entity_a)
            entity_b = world.get_entity(contact.entity_b)

            if not (entity_a and entity_b):
                continue

            collider_a = entity_a.get("collider")
            collider_b = entity_b.get("collider")

            # Skip if both are triggers
            if collider_a.trigger and collider_b.trigger:
                continue

            # Skip non-solid
            if not collider_a.solid and not collider_b.solid:
                continue

            # Fire collision callbacks
            self._fire_collision_callbacks(entity_a, entity_b, contact)

            # Skip resolution if trigger
            if collider_a.trigger or collider_b.trigger:
                continue

            # Push apart
            va = entity_a.get("velocity") if entity_a.has("velocity") else None
            vb = entity_b.get("velocity") if entity_b.has("velocity") else None

            # Separate entities
            separation = contact.depth / 2.0
            ta = entity_a.get("transform")
            tb = entity_b.get("transform")

            ta.x -= contact.normal_x * separation
            ta.y -= contact.normal_y * separation
            tb.x += contact.normal_x * separation
            tb.y += contact.normal_y * separation

            # Impulse resolution (if both have velocity)
            if va and vb:
                rb_a = entity_a.get("rigidbody")
                rb_b = entity_b.get("rigidbody")

                mass_a = rb_a.mass if rb_a else 1.0
                mass_b = rb_b.mass if rb_b else 1.0
                total_mass = mass_a + mass_b

                # Relative velocity
                rel_vx = va.vx - vb.vx
                rel_vy = va.vy - vb.vy
                rel_vel_normal = rel_vx * contact.normal_x + rel_vy * contact.normal_y

                # Don't resolve if moving apart
                if rel_vel_normal > 0:
                    continue

                # Restitution
                restitution = max(
                    rb_a.bounce if rb_a else 0.0,
                    rb_b.bounce if rb_b else 0.0
                )

                # Impulse scalar
                impulse = -(1 + restitution) * rel_vel_normal / total_mass

                va.vx += impulse * mass_b * contact.normal_x
                va.vy += impulse * mass_b * contact.normal_y
                vb.vx -= impulse * mass_a * contact.normal_x
                vb.vy -= impulse * mass_a * contact.normal_y

            # Update spatial
            world.update_spatial(entity_a.id, ta.x, ta.y)
            world.update_spatial(entity_b.id, tb.x, tb.y)

    def _fire_collision_callbacks(self, a: Entity, b: Entity, contact: ContactPoint):
        """Fire registered collision callbacks."""
        tag_a = a.tag or ""
        tag_b = b.tag or ""
        key = tuple(sorted([tag_a, tag_b]))

        for callback in self._collision_callbacks.get(key, []):
            callback(a, b, contact)

    def clear_callbacks(self):
        self._collision_callbacks.clear()
