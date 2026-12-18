"""
MANTA RAY — Animation System.

Sprite animation, tweening, animation state machines, bone animation, particle effects.
"""

import math
import time
from dataclasses import dataclass, field
from typing import Optional, Any


# ──────────────────────────────────────────────────────────────
# TWEENING
# ──────────────────────────────────────────────────────────────

class Easing:
    """Easing functions for smooth interpolation."""

    @staticmethod
    def linear(t: float) -> float:
        return t

    @staticmethod
    def ease_in(t: float) -> float:
        return t * t

    @staticmethod
    def ease_out(t: float) -> float:
        return t * (2 - t)

    @staticmethod
    def ease_in_out(t: float) -> float:
        return t * t * (3 - 2 * t)

    @staticmethod
    def bounce(t: float) -> float:
        if t < 4 / 11:
            return (121 * t * t) / 16
        elif t < 8 / 11:
            return (363 / 40.0 * t * t) - (99 / 10.0 * t) + 17 / 5.0
        elif t < 9 / 10:
            return (4356 / 361.0 * t * t) - (35442 / 1805.0 * t) + 16061 / 1805.0
        else:
            return (54 / 5.0 * t * t) - (513 / 25.0 * t) + 268 / 25.0

    @staticmethod
    def elastic(t: float) -> float:
        return math.sin(13 * math.pi / 2 * t) * math.pow(2, 10 * (t - 1))

    @staticmethod
    def spring(t: float) -> float:
        return 1 - math.cos(4.5 * math.pi * t) * math.exp(-6 * t)


# ──────────────────────────────────────────────────────────────
# TWEEN
# ──────────────────────────────────────────────────────────────

@dataclass
class TweenProperty:
    """Single property tween."""
    start: float
    end: float
    easing: str = "ease_in_out"

    def sample(self, t: float) -> float:
        """Sample at progress t (0.0-1.0)."""
        et = getattr(Easing, self.easing, Easing.linear)(t)
        return self.start + (self.end - self.start) * et


@dataclass
class Tween:
    """
    Multi-property tween.
    Animates any numeric object attributes over time.
    """
    target: Any
    properties: dict[str, TweenProperty]
    duration: float
    elapsed: float = 0.0
    loop: bool = False
    on_complete: Optional[callable] = None

    @property
    def progress(self) -> float:
        if self.duration <= 0:
            return 1.0
        return min(1.0, self.elapsed / self.duration)

    @property
    def is_complete(self) -> bool:
        return self.progress >= 1.0 and not self.loop

    def update(self, delta: float) -> bool:
        """Update tween. Returns True if just completed."""
        self.elapsed += delta
        t = self.progress
        if self.loop and t >= 1.0:
            self.elapsed = 0
            t = 0

        for name, prop in self.properties.items():
            value = prop.sample(t)
            if hasattr(self.target, name):
                setattr(self.target, name, value)
            elif name in self.target:
                self.target[name] = value

        if t >= 1.0 and not self.loop and self.on_complete:
            self.on_complete()
            return True
        return False

    def apply(self):
        """Force apply end state."""
        for name, prop in self.properties.items():
            value = prop.sample(1.0)
            if hasattr(self.target, name):
                setattr(self.target, name, value)
            elif name in self.target:
                self.target[name] = value


# ──────────────────────────────────────────────────────────────
# SPRITE ANIMATION
# ──────────────────────────────────────────────────────────────

@dataclass
class Frame:
    """Single animation frame."""
    chars: list[str]  # ASCII art lines
    duration: float = 0.1
    offset_x: float = 0.0
    offset_y: float = 0.0


class SpriteAnimation:
    """
    Frame-by-frame ASCII sprite animation.
    """

    def __init__(self, name: str = "", loop: bool = True):
        self.name = name
        self.loop = loop
        self.frames: list[Frame] = []
        self._current_frame = 0
        self._time = 0.0
        self._running = False
        self._done = False

    def add_frame(self, chars: list[str], duration: float = 0.1,
                  offset_x: float = 0.0, offset_y: float = 0.0):
        self.frames.append(Frame(
            chars=chars, duration=duration,
            offset_x=offset_x, offset_y=offset_y,
        ))

    def play(self, start_frame: int = 0):
        self._current_frame = start_frame
        self._time = 0.0
        self._running = True
        self._done = False

    def stop(self):
        self._running = False

    def update(self, delta: float) -> bool:
        if not self._running or not self.frames:
            return False

        self._time += delta
        frame = self.frames[self._current_frame]

        if self._time >= frame.duration:
            self._time = 0
            self._current_frame += 1

            if self._current_frame >= len(self.frames):
                if self.loop:
                    self._current_frame = 0
                else:
                    self._current_frame = len(self.frames) - 1
                    self._running = False
                    self._done = True
                    return True

        return False

    def render(self) -> str:
        if not self.frames:
            return ""
        frame = self.frames[self._current_frame]
        return "\n".join(frame.chars)

    @property
    def is_done(self) -> bool:
        return self._done

    @property
    def current_frame_index(self) -> int:
        return self._current_frame


# ──────────────────────────────────────────────────────────────
# ANIMATION STATE MACHINE
# ──────────────────────────────────────────────────────────────

@dataclass
class AnimState:
    """State in the animation machine."""
    name: str
    animation: SpriteAnimation
    transitions: dict[str, str] = field(default_factory=dict)  # condition -> target_state
    on_enter: Optional[callable] = None
    on_exit: Optional[callable] = None


class AnimationStateMachine:
    """
    State machine for switching between animations.
    Used for character animations (idle → walk → jump → attack).
    """

    def __init__(self):
        self._states: dict[str, AnimState] = {}
        self._current_state: Optional[str] = None
        self._default_state: Optional[str] = None

    def add_state(self, name: str, animation: SpriteAnimation,
                  transitions: dict = None,
                  on_enter: callable = None, on_exit: callable = None):
        self._states[name] = AnimState(
            name=name, animation=animation,
            transitions=transitions or {},
            on_enter=on_enter, on_exit=on_exit,
        )
        if self._default_state is None:
            self._default_state = name

    def set_default(self, name: str):
        self._default_state = name

    @property
    def current(self) -> Optional[SpriteAnimation]:
        if self._current_state and self._current_state in self._states:
            return self._states[self._current_state].animation
        return None

    @property
    def current_state_name(self) -> Optional[str]:
        return self._current_state

    def transition_to(self, state_name: str):
        """Transition to a new animation state."""
        if state_name not in self._states:
            return

        # Exit current state
        if self._current_state and self._current_state in self._states:
            old = self._states[self._current_state]
            if old.on_exit:
                old.on_exit()

        # Enter new state
        self._current_state = state_name
        new = self._states[state_name]
        new.animation.play()
        if new.on_enter:
            new.on_enter()

    def update(self, delta: float) -> Optional[str]:
        """
        Update current animation.
        Check for automatic transitions.
        Returns new state name if transition occurred.
        """
        if not self._current_state:
            if self._default_state:
                self.transition_to(self._default_state)
            return None

        state = self._states[self._current_state]
        done = state.animation.update(delta)

        # Check for automatic transitions
        if done and state.transitions:
            for condition, target in state.transitions.items():
                if condition == "done":
                    self.transition_to(target)
                    return target

        return None


# ──────────────────────────────────────────────────────────────
# PARTICLE SYSTEM
# ──────────────────────────────────────────────────────────────

@dataclass
class Particle:
    """Single particle in a particle system."""
    x: float = 0.0
    y: float = 0.0
    vx: float = 0.0
    vy: float = 0.0
    life: float = 1.0
    max_life: float = 1.0
    char: str = "*"
    color: str = "white"
    size: float = 1.0
    gravity: float = 0.0
    fade: bool = True


class ParticleSystem:
    """
    ASCII particle system.
    """

    def __init__(self, max_particles: int = 500):
        self._particles: list[Particle] = []
        self._max_particles = max_particles
        self._emitters: list[callable] = []

    def emit(self, x: float, y: float, count: int = 1, **kwargs):
        """Emit particles at a position."""
        for _ in range(count):
            if len(self._particles) >= self._max_particles:
                # Recycle oldest
                self._particles.pop(0)

            p = Particle(x=x, y=y)
            # Override defaults with kwargs
            for key, value in kwargs.items():
                if hasattr(p, key):
                    setattr(p, key, value)
            self._particles.append(p)

    def update(self, delta: float):
        """Update all particles."""
        alive = []
        for p in self._particles:
            p.x += p.vx * delta
            p.y += p.vy * delta
            p.vy += p.gravity * delta
            p.life -= delta / p.max_life
            if p.life > 0:
                alive.append(p)
        self._particles = alive

    def render(self, viewport_x: float = 0, viewport_y: float = 0,
               width: int = 80, height: int = 24) -> list[tuple]:
        """
        Render particles to screen positions.
        Returns list of (screen_x, screen_y, char, alpha).
        """
        result = []
        for p in self._particles:
            sx = int((p.x - viewport_x) * width)
            sy = int((p.y - viewport_y) * height)
            if 0 <= sx < width and 0 <= sy < height:
                alpha = p.life if p.fade else 1.0
                result.append((sx, sy, p.char, alpha))
        return result

    @property
    def count(self) -> int:
        return len(self._particles)

    def clear(self):
        self._particles.clear()
