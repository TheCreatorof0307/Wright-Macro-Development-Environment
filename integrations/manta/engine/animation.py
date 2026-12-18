"""
MANTA RAY — Animation System.

Supports:
- Sprite animation (frame lists, fps, looping)
- Transform interpolation (position, rotation, scale)
- Animation state machines with transitions
- Blending between animations
"""

import time
from dataclasses import dataclass, field
from typing import Optional
from enum import Enum


# ──────────────────────────────────────────────────────────────
# SPRITE ANIMATION
# ──────────────────────────────────────────────────────────────

@dataclass
class AnimFrame:
    """Single frame of a sprite animation."""
    char: str = "#"
    color: str = "white"
    bg_color: str = ""
    duration: float = 0.1  # seconds


class AnimationMode(Enum):
    """Animation playback mode."""
    LOOP = "loop"           # Repeat forever
    ONCE = "once"           # Play once and stop
    PINGPONG = "pingpong"   # Forward then backward
    HOLD = "hold"           # Play once, hold last frame


@dataclass
class SpriteAnimation:
    """A named sprite animation sequence."""
    name: str
    frames: list[AnimFrame] = field(default_factory=list)
    mode: AnimationMode = AnimationMode.LOOP
    fps: float = 10.0

    @property
    def duration(self) -> float:
        if not self.frames:
            return 0.0
        return sum(f.duration for f in self.frames)

    @property
    def frame_count(self) -> int:
        return len(self.frames)


class AnimationPlayer:
    """Plays a SpriteAnimation, tracks state."""

    def __init__(self, animation: SpriteAnimation):
        self.animation = animation
        self.playing = False
        self._current_frame = 0
        self._time = 0.0
        self._direction = 1  # 1=forward, -1=backward (for pingpong)
        self._done = False
        self._frame_time = 0.0  # Accumulator for current frame

    def play(self, reset: bool = True):
        if reset:
            self._reset()
        self.playing = True

    def stop(self):
        self.playing = False

    def pause(self):
        self.playing = False

    def _reset(self):
        self._current_frame = 0
        self._time = 0.0
        self._direction = 1
        self._done = False
        self._frame_time = 0.0

    def update(self, delta: float) -> Optional[AnimFrame]:
        """Advance animation. Returns current frame or None if done."""
        if not self.playing or not self.animation.frames:
            return None

        self._time += delta
        self._frame_time += delta

        frame_duration = self.animation.frames[self._current_frame].duration
        if self._frame_time >= frame_duration:
            self._frame_time = 0.0
            self._current_frame += self._direction

            # Handle wraparound
            if self._current_frame >= len(self.animation.frames):
                if self.animation.mode == AnimationMode.LOOP:
                    self._current_frame = 0
                elif self.animation.mode == AnimationMode.PINGPONG:
                    self._direction = -1
                    self._current_frame = len(self.animation.frames) - 2
                else:
                    self._done = True
                    self.playing = False
                    self._current_frame = len(self.animation.frames) - 1
            elif self._current_frame < 0:
                if self.animation.mode == AnimationMode.PINGPONG:
                    self._direction = 1
                    self._current_frame = 1
                else:
                    self._done = True
                    self.playing = False
                    self._current_frame = 0

        if self._done:
            return self.animation.frames[self._current_frame]
        return self.animation.frames[self._current_frame]

    @property
    def current_frame(self) -> int:
        return self._current_frame

    @property
    def is_done(self) -> bool:
        return self._done

    @property
    def progress(self) -> float:
        if self.animation.duration == 0:
            return 1.0
        return min(1.0, self._time / self.animation.duration)


# ──────────────────────────────────────────────────────────────
# TRANSFORM INTERPOLATION
# ──────────────────────────────────────────────────────────────

@dataclass
class KeyFrame:
    """A keyframe for transform interpolation."""
    time: float  # Normalized 0-1
    x: float = 0.0
    y: float = 0.0
    z: float = 0.0
    rotation: float = 0.0
    scale_x: float = 1.0
    scale_y: float = 1.0
    easing: str = "linear"  # linear, ease_in, ease_out, ease_in_out


class Interpolator:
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
        if t < 0.5:
            return 2 * t * t
        return -1 + (4 - 2 * t) * t

    @staticmethod
    def get(name: str):
        return getattr(Interpolator, name, Interpolator.linear)


class TransformAnimation:
    """Interpolated transform animation with keyframes."""

    def __init__(self, name: str = "", duration: float = 1.0):
        self.name = name
        self.duration = duration
        self.keyframes: list[KeyFrame] = []
        self._time = 0.0
        self.playing = False
        self._done = False

    def add_keyframe(self, time: float, x: float = 0, y: float = 0, z: float = 0,
                     rotation: float = 0, scale_x: float = 1, scale_y: float = 1,
                     easing: str = "linear"):
        self.keyframes.append(KeyFrame(
            time=time, x=x, y=y, z=z,
            rotation=rotation, scale_x=scale_x, scale_y=scale_y,
            easing=easing,
        ))
        self.keyframes.sort(key=lambda k: k.time)

    def play(self, reset: bool = True):
        if reset:
            self._time = 0.0
            self._done = False
        self.playing = True

    def stop(self):
        self.playing = False

    def update(self, delta: float) -> dict:
        """Returns interpolated transform values."""
        if not self.playing or not self.keyframes:
            return {}

        self._time += delta
        t = min(1.0, self._time / self.duration)

        if t >= 1.0:
            self._done = True
            self.playing = False
            last = self.keyframes[-1]
            return {
                "x": last.x, "y": last.y, "z": last.z,
                "rotation": last.rotation,
                "scale_x": last.scale_x, "scale_y": last.scale_y,
            }

        # Find surrounding keyframes
        prev_kf = self.keyframes[0]
        next_kf = self.keyframes[-1]
        for i, kf in enumerate(self.keyframes):
            if kf.time <= t:
                prev_kf = kf
            if kf.time >= t:
                next_kf = kf
                break

        # Interpolate
        if prev_kf.time == next_kf.time:
            return {
                "x": prev_kf.x, "y": prev_kf.y, "z": prev_kf.z,
                "rotation": prev_kf.rotation,
                "scale_x": prev_kf.scale_x, "scale_y": prev_kf.scale_y,
            }

        local_t = (t - prev_kf.time) / (next_kf.time - prev_kf.time)
        ease_fn = Interpolator.get(next_kf.easing)
        et = ease_fn(local_t)

        return {
            "x": prev_kf.x + (next_kf.x - prev_kf.x) * et,
            "y": prev_kf.y + (next_kf.y - prev_kf.y) * et,
            "z": prev_kf.z + (next_kf.z - prev_kf.z) * et,
            "rotation": prev_kf.rotation + (next_kf.rotation - prev_kf.rotation) * et,
            "scale_x": prev_kf.scale_x + (next_kf.scale_x - prev_kf.scale_x) * et,
            "scale_y": prev_kf.scale_y + (next_kf.scale_y - prev_kf.scale_y) * et,
        }

    @property
    def progress(self) -> float:
        return min(1.0, self._time / self.duration) if self.duration > 0 else 1.0

    @property
    def is_done(self) -> bool:
        return self._done


# ──────────────────────────────────────────────────────────────
# ANIMATION STATE MACHINE
# ──────────────────────────────────────────────────────────────

@dataclass
class Transition:
    """A transition between animation states."""
    from_state: str
    to_state: str
    condition: str = ""  # Condition name for evaluation
    blend_time: float = 0.0  # Cross-fade duration


class AnimationStateMachine:
    """
    Manages animation states and transitions.

    Usage:
        sm = AnimationStateMachine("idle")
        sm.add_state("idle", idle_anim)
        sm.add_state("run", run_anim)
        sm.add_state("jump", jump_anim)
        sm.add_transition("idle", "run", "is_moving")
        sm.add_transition("run", "idle", "not_moving")
        sm.add_transition("run", "jump", "jump_pressed")

        # In game loop:
        sm.update(delta, context={"is_moving": True})
        current_frame = sm.get_current_frame()
    """

    def __init__(self, initial_state: str = ""):
        self._animations: dict[str, SpriteAnimation] = {}
        self._players: dict[str, AnimationPlayer] = {}
        self._transforms: dict[str, TransformAnimation] = {}
        self._transitions: list[Transition] = []
        self.current_state = initial_state
        self.previous_state = ""

    def add_state(self, name: str, animation: SpriteAnimation):
        self._animations[name] = animation
        self._players[name] = AnimationPlayer(animation)

    def add_transform(self, name: str, transform_anim: TransformAnimation):
        self._transforms[name] = transform_anim

    def add_transition(self, from_state: str, to_state: str, condition: str = "", blend_time: float = 0.0):
        self._transitions.append(Transition(
            from_state=from_state, to_state=to_state,
            condition=condition, blend_time=blend_time,
        ))

    def update(self, delta: float, context: dict = None) -> Optional[AnimFrame]:
        """Update state machine. Returns current animation frame."""
        context = context or {}

        # Check transitions
        for trans in self._transitions:
            if trans.from_state != self.current_state:
                continue

            # Evaluate condition
            if trans.condition:
                value = context.get(trans.condition, False)
                if value:
                    self.previous_state = self.current_state
                    self.current_state = trans.to_state
                    if self.current_state in self._players:
                        self._players[self.current_state].play()
                    if self.current_state in self._transforms:
                        self._transforms[self.current_state].play()
                    break
            elif trans.from_state != self.current_state:
                # No condition = immediate transition
                self.previous_state = self.current_state
                self.current_state = trans.to_state
                break

        # Update current animation
        player = self._players.get(self.current_state)
        if player and player.playing:
            return player.update(delta)

        # Update transform animation
        transform = self._transforms.get(self.current_state)
        if transform and transform.playing:
            transform.update(delta)

        return None

    def get_current_frame(self) -> Optional[AnimFrame]:
        """Get the current animation frame without advancing."""
        player = self._players.get(self.current_state)
        if player and player.animation.frames:
            return player.animation.frames[player.current_frame]
        return None

    def set_state(self, name: str):
        """Force set a state."""
        if name in self._players:
            self.previous_state = self.current_state
            self.current_state = name
            self._players[name].play()
        if name in self._transforms:
            self._transforms[name].play()

    @property
    def available_states(self) -> list[str]:
        return list(self._animations.keys())
