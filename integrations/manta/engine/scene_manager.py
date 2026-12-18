"""
MANTA RAY — Scene Manager.

Scene lifecycle, transitions (fade, slide, dissolve), stacking (pause overlay), loading screens.
"""

import time
from dataclasses import dataclass, field
from typing import Optional, Callable, Any
from enum import Enum


# ──────────────────────────────────────────────────────────────
# SCENE LIFECYCLE
# ──────────────────────────────────────────────────────────────

class SceneState(Enum):
    INITIALIZING = "initializing"
    ACTIVE = "active"
    PAUSED = "paused"
    TRANSITIONING_OUT = "transitioning_out"
    TRANSITIONING_IN = "transitioning_in"
    DESTROYED = "destroyed"


# ──────────────────────────────────────────────────────────────
# TRANSITION EFFECTS
# ──────────────────────────────────────────────────────────────

class TransitionType(Enum):
    FADE = "fade"
    SLIDE_LEFT = "slide_left"
    SLIDE_RIGHT = "slide_right"
    SLIDE_UP = "slide_up"
    SLIDE_DOWN = "slide_down"
    DISSOLVE = "dissolve"
    CUT = "cut"  # instant, no animation


@dataclass
class Transition:
    type: TransitionType = TransitionType.CUT
    duration: float = 0.5
    progress: float = 0.0  # 0.0 → 1.0
    overlay_text: str = ""

    def is_complete(self) -> bool:
        return self.progress >= 1.0

    def update(self, delta: float):
        if self.duration > 0:
            self.progress = min(1.0, self.progress + delta / self.duration)
        else:
            self.progress = 1.0

    def get_alpha(self) -> float:
        """Overlay opacity for fade transitions."""
        if self.type == TransitionType.FADE:
            return self.progress
        return 0.0


# ──────────────────────────────────────────────────────────────
# SCENE BASE
# ──────────────────────────────────────────────────────────────

class Scene:
    """
    Base scene class. Override methods for game logic.
    """

    def __init__(self, name: str = ""):
        self.name = name or self.__class__.__name__
        self.state = SceneState.INITIALIZING
        self._data: dict = {}  # Arbitrary scene data

    def on_enter(self, transition: Transition = None):
        """Called when scene becomes active."""
        self.state = SceneState.ACTIVE

    def on_exit(self, transition: Transition = None):
        """Called when scene is being removed."""
        self.state = SceneState.DESTROYED

    def on_pause(self):
        """Called when another scene is pushed on top."""
        self.state = SceneState.PAUSED

    def on_resume(self):
        """Called when the top scene is popped."""
        self.state = SceneState.ACTIVE

    def update(self, delta: float):
        """Called every frame. Override for game logic."""
        pass

    def render(self) -> str:
        """Called every frame. Override for rendering."""
        return f"[{self.name} — render not implemented]"

    def handle_input(self, event: dict):
        """Called on input events. Override for interaction."""
        pass

    def get_data(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    def set_data(self, key: str, value: Any):
        self._data[key] = value


# ──────────────────────────────────────────────────────────────
# LOADING SCENE
# ──────────────────────────────────────────────────────────────

class LoadingScene(Scene):
    """
    Built-in loading scene with progress bar.
    """

    def __init__(self):
        super().__init__("LoadingScene")
        self._progress = 0.0
        self._label = "Loading..."
        self._subtasks: list[str] = []
        self._current_task = 0

    def set_progress(self, value: float, label: str = ""):
        self._progress = max(0.0, min(1.0, value))
        if label:
            self._label = label

    def add_tasks(self, tasks: list[str]):
        self._subtasks = tasks
        self._current_task = 0

    def advance_task(self):
        self._current_task += 1

    def render(self) -> str:
        w = 40
        filled = int(w * self._progress)
        bar = "█" * filled + "░" * (w - filled)
        lines = [
            "",
            f"  {self._label}",
            f"  [{bar}] {self._progress*100:.0f}%",
        ]
        if self._subtasks:
            task_idx = min(self._current_task, len(self._subtasks) - 1)
            lines.append(f"  → {self._subtasks[task_idx]}")
        return "\n".join(lines)


# ──────────────────────────────────────────────────────────────
# SCENE MANAGER
# ──────────────────────────────────────────────────────────────

class SceneManager:
    """
    Full scene manager with:
    - Stack-based scene management (push/pop/replace)
    - Animated transitions
    - Loading scene integration
    - Scene lifecycle callbacks
    """

    def __init__(self, loading_scene: Scene = None):
        self._stack: list[Scene] = []
        self._loading_scene = loading_scene or LoadingScene()
        self._transition: Optional[Transition] = None
        self._pending_scene: Optional[Scene] = None
        self._pending_action: str = ""  # "push", "pop", "replace"
        self._scene_history: list[str] = []
        self._total_switches = 0

    @property
    def current(self) -> Optional[Scene]:
        return self._stack[-1] if self._stack else None

    @property
    def is_transitioning(self) -> bool:
        return self._transition is not None and not self._transition.is_complete()

    def push(self, scene: Scene, transition: Transition = None):
        """Push scene on top of stack. Previous scene is paused."""
        self._pending_scene = scene
        self._pending_action = "push"
        self._transition = transition or Transition(TransitionType.FADE, 0.3)

    def pop(self, transition: Transition = None):
        """Pop top scene. Previous scene is resumed."""
        if len(self._stack) <= 1:
            return  # Can't pop the last scene
        self._pending_action = "pop"
        self._transition = transition or Transition(TransitionType.FADE, 0.3)

    def replace(self, scene: Scene, transition: Transition = None):
        """Replace current scene (no stack change)."""
        self._pending_scene = scene
        self._pending_action = "replace"
        self._transition = transition or Transition(TransitionType.CUT, 0.0)

    def update(self, delta: float) -> bool:
        """
        Update current scene and process transitions.
        Returns True if a scene change occurred.
        """
        # Process pending transitions
        if self._transition and self._pending_scene:
            self._transition.update(delta)
            if self._transition.is_complete():
                self._execute_transition()
                return True

        # Update current scene
        if self.current and self.current.state == SceneState.ACTIVE:
            self.current.update(delta)

        return False

    def _execute_transition(self):
        """Execute the pending scene change."""
        action = self._pending_action

        if action == "push":
            if self._stack:
                self._stack[-1].on_pause()
                self._stack[-1].on_exit(self._transition)
            self._scene_history.append(self._stack[-1].name if self._stack else "none")
            self._stack.append(self._pending_scene)
            self._pending_scene.on_enter(self._transition)

        elif action == "pop":
            old = self._stack.pop()
            old.on_exit(self._transition)
            self._scene_history.append(old.name)
            if self._stack:
                self._stack[-1].on_resume()

        elif action == "replace":
            if self._stack:
                self._stack[-1].on_exit(self._transition)
                self._stack.pop()
            self._scene_history.append(self._stack[-1].name if self._stack else "none")
            self._stack.append(self._pending_scene)
            self._pending_scene.on_enter(self._transition)

        self._pending_scene = None
        self._pending_action = ""
        self._transition = None
        self._total_switches += 1

    def render(self) -> str:
        """Render current scene with transition overlay."""
        if not self.current:
            return "No active scene"

        frame = self.current.render()

        # Transition overlay
        if self._transition:
            alpha = self._transition.get_alpha()
            if alpha > 0:
                # Overlay fade effect
                lines = frame.split("\n")
                overlay_chars = " " * max(len(l) for l in lines) if lines else ""
                # In terminal mode, we can't do true alpha — just append overlay text
                if self._transition.type == TransitionType.FADE:
                    frame += f"\n{'─' * 40} (transition {alpha*100:.0f}%)"

        return frame

    def get_stats(self) -> dict:
        return {
            "stack_depth": len(self._stack),
            "current_scene": self.current.name if self.current else "none",
            "total_switches": self._total_switches,
            "history": self._scene_history[-10:],  # Last 10
            "is_transitioning": self.is_transitioning,
        }
