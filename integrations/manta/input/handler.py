"""
MANTA Input Handler — Terminal keyboard input.
Non-blocking, supports WASD + movement keys.
"""

import sys
import os
import select
from dataclasses import dataclass, field


@dataclass
class InputState:
    up: bool = False
    down: bool = False
    left: bool = False
    right: bool = False
    turn_left: bool = False
    turn_right: bool = False
    interact: bool = False
    quit: bool = False
    keys_pressed: list[str] = field(default_factory=list)


class InputHandler:
    """Terminal input handler with non-blocking polling.

    Uses O_NONBLOCK on stdin for non-blocking reads.
    Does NOT use tty.setcbreak or termios — avoids hangs in subprocess/non-interactive environments.
    """

    def __init__(self):
        self.state = InputState()
        self._is_tty = False

        # Set O_NONBLOCK for non-blocking reads — safe, never hangs
        try:
            import fcntl
            fd = sys.stdin.fileno()
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
            self._is_tty = sys.stdin.isatty()
        except Exception:
            self._is_tty = False

        self._key_map = {
            "w": "up", "s": "down", "a": "left", "d": "right",
            "q": "turn_left", "e": "turn_right",
            "f": "interact", "x": "quit",
        }

    def poll(self) -> InputState:
        """Poll for input. Returns InputState."""
        self.state = InputState()

        try:
            key = sys.stdin.read(1)
            if key and len(key) == 1 and key in self._key_map:
                action = self._key_map[key]
                setattr(self.state, action, True)
                self.state.keys_pressed.append(key)
            elif key and len(key) == 1:
                self.state.keys_pressed.append(key)
        except (IOError, OSError):
            pass  # No input available

        return self.state

    def cleanup(self):
        """No-op — O_NONBLOCK doesn't need restoration."""
        pass
