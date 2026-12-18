"""
MANTA RAY — UI System.

Supports:
- Widget tree (parent-child hierarchy)
- Layout engine (flex, grid, anchor)
- Input processing (click, hover, drag, type)
- Widget types: Panel, Label, Button, TextInput, Slider, ProgressBar, Dialog
"""

from dataclasses import dataclass, field
from typing import Optional, Callable
from enum import Enum


# ──────────────────────────────────────────────────────────────
# LAYOUT
# ──────────────────────────────────────────────────────────────

class LayoutMode(Enum):
    FLEX = "flex"
    GRID = "grid"
    ANCHOR = "anchor"
    ABSOLUTE = "absolute"


class Anchor(Enum):
    TOP_LEFT = "top_left"
    TOP_RIGHT = "top_right"
    BOTTOM_LEFT = "bottom_left"
    BOTTOM_RIGHT = "bottom_right"
    CENTER = "center"
    TOP = "top"
    BOTTOM = "bottom"
    LEFT = "left"
    RIGHT = "right"


@dataclass
class Rect:
    x: float = 0
    y: float = 0
    width: float = 0
    height: float = 0

    def contains(self, px: float, py: float) -> bool:
        return self.x <= px < self.x + self.width and self.y <= py < self.y + self.height


# ──────────────────────────────────────────────────────────────
# INPUT
# ──────────────────────────────────────────────────────────────

@dataclass
class UIEvent:
    type: str  # click, hover, drag, type, focus, blur
    x: float = 0
    y: float = 0
    key: str = ""
    text: str = ""
    delta_x: float = 0
    delta_y: float = 0
    button: int = 0  # 0=left, 1=middle, 2=right


# ──────────────────────────────────────────────────────────────
# WIDGET BASE
# ──────────────────────────────────────────────────────────────

class Widget:
    """Base widget with layout and event handling."""

    def __init__(self, x: float = 0, y: float = 0, width: float = 100, height: float = 30,
                 anchor: Anchor = Anchor.TOP_LEFT, layout: LayoutMode = LayoutMode.ABSOLUTE):
        self.rect = Rect(x, y, width, height)
        self.anchor = anchor
        self.layout = layout
        self.parent: Optional["Widget"] = None
        self.children: list["Widget"] = []
        self.visible = True
        self.enabled = True
        self.focused = False
        self.hovered = False
        self._id = id(self)

        # Styling
        self.bg_color: str = "black"
        self.fg_color: str = "white"
        self.border: bool = False
        self.border_color: str = "gray"
        self.padding: float = 2

        # Callbacks
        self.on_click: Optional[Callable] = None
        self.on_hover: Optional[Callable] = None
        self.on_drag: Optional[Callable] = None
        self.on_input: Optional[Callable] = None

        # Layout cache
        self._needs_layout = True
        self._computed_rect: Optional[Rect] = None

    def add_child(self, child: "Widget") -> "Widget":
        child.parent = self
        self.children.append(child)
        self._needs_layout = True
        return self

    def remove_child(self, child: "Widget"):
        if child in self.children:
            self.children.remove(child)
            child.parent = None
            self._needs_layout = True

    def find_by_id(self, widget_id: int) -> Optional["Widget"]:
        if self._id == widget_id:
            return self
        for child in self.children:
            found = child.find_by_id(widget_id)
            if found:
                return found
        return None

    def handle_event(self, event: UIEvent) -> bool:
        """Handle UI event. Returns True if consumed."""
        if not self.visible or not self.enabled:
            return False

        # Check if event is within this widget
        in_bounds = self.get_computed_rect().contains(event.x, event.y)
        if not in_bounds:
            if event.type == "hover":
                self.hovered = False
                for child in self.children:
                    child.handle_event(event)
            return False

        # Propagate to children first
        child_consumed = False
        for child in reversed(self.children):
            if child.handle_event(event):
                child_consumed = True
                if event.type != "hover":
                    return True

        if event.type == "hover":
            self.hovered = True
            if self.on_hover:
                self.on_hover(self, event)
            return True

        if event.type == "click":
            if self.on_click:
                self.on_click(self, event)
            return True

        if event.type == "drag":
            if self.on_drag:
                self.on_drag(self, event)
            return True

        return child_consumed

    def get_computed_rect(self) -> Rect:
        """Get final screen-space rectangle."""
        if self._computed_rect and not self._needs_layout:
            return self._computed_rect

        rect = Rect(self.rect.x, self.rect.y, self.rect.width, self.rect.height)

        # Apply parent offset
        if self.parent:
            parent_rect = self.parent.get_computed_rect()
            if self.layout == LayoutMode.ABSOLUTE:
                rect.x += parent_rect.x
                rect.y += parent_rect.y
            else:
                rect.x += parent_rect.x + self.parent.padding
                rect.y += parent_rect.y + self.parent.padding

        # Apply anchor
        if self.parent:
            parent_rect = self.parent.get_computed_rect()
            if self.anchor == Anchor.TOP_RIGHT:
                rect.x = parent_rect.x + parent_rect.width - rect.width - self.parent.padding
            elif self.anchor == Anchor.BOTTOM_LEFT:
                rect.y = parent_rect.y + parent_rect.height - rect.height - self.parent.padding
            elif self.anchor == Anchor.BOTTOM_RIGHT:
                rect.x = parent_rect.x + parent_rect.width - rect.width - self.parent.padding
                rect.y = parent_rect.y + parent_rect.height - rect.height - self.parent.padding
            elif self.anchor == Anchor.CENTER:
                rect.x = parent_rect.x + (parent_rect.width - rect.width) / 2
                rect.y = parent_rect.y + (parent_rect.height - rect.height) / 2

        self._computed_rect = rect
        self._needs_layout = False
        return rect

    def mark_dirty(self):
        self._needs_layout = True
        if self.parent:
            self.parent.mark_dirty()

    def update(self, delta: float):
        """Per-frame update."""
        for child in self.children:
            if child.visible:
                child.update(delta)

    def render(self, renderer, depth: int = 0):
        """Render widget and children."""
        if not self.visible:
            return

        rect = self.get_computed_rect()

        # Background
        if self.bg_color:
            for y in range(int(rect.y), int(rect.y + rect.height)):
                for x in range(int(rect.x), int(rect.x + rect.width)):
                    if 0 <= y < renderer.fb.height and 0 <= x < renderer.fb.width:
                        renderer.fb.cells[y][x].bg_color = self.bg_color

        # Border
        if self.border:
            self._render_border(renderer, rect)

        # Render children
        for child in self.children:
            if child.visible:
                child.render(renderer, depth + 1)

    def _render_border(self, renderer, rect: Rect):
        # Top/bottom
        for x in range(int(rect.x), int(rect.x + rect.width)):
            for y in [int(rect.y), int(rect.y + rect.height - 1)]:
                if 0 <= y < renderer.fb.height and 0 <= x < renderer.fb.width:
                    renderer.fb.cells[y][x].char = "─"
                    renderer.fb.cells[y][x].fg_color = self.border_color
        # Left/right
        for y in range(int(rect.y), int(rect.y + rect.height)):
            for x in [int(rect.x), int(rect.x + rect.width - 1)]:
                if 0 <= y < renderer.fb.height and 0 <= x < renderer.fb.width:
                    renderer.fb.cells[y][x].char = "│"
                    renderer.fb.cells[y][x].fg_color = self.border_color


# ──────────────────────────────────────────────────────────────
# SPECIFIC WIDGETS
# ──────────────────────────────────────────────────────────────

class Panel(Widget):
    """Container widget."""

    def __init__(self, x=0, y=0, width=200, height=150, **kwargs):
        super().__init__(x, y, width, height, **kwargs)
        self.bg_color = "black"
        self.border = True


class Label(Widget):
    """Text display widget."""

    def __init__(self, text: str = "", x=0, y=0, width=100, height=20, **kwargs):
        super().__init__(x, y, width, height, **kwargs)
        self.text = text
        self.alignment = "left"  # left, center, right

    def render(self, renderer, depth: int = 0):
        if not self.visible:
            return
        rect = self.get_computed_rect()

        # Render text
        start_x = int(rect.x)
        if self.alignment == "center":
            start_x = int(rect.x + (rect.width - len(self.text)) / 2)
        elif self.alignment == "right":
            start_x = int(rect.x + rect.width - len(self.text))

        for i, ch in enumerate(self.text):
            px = start_x + i
            py = int(rect.y)
            if 0 <= py < renderer.fb.height and 0 <= px < renderer.fb.width:
                renderer.fb.cells[py][px].char = ch
                renderer.fb.cells[py][px].fg_color = self.fg_color
                if self.bg_color:
                    renderer.fb.cells[py][px].bg_color = self.bg_color


class Button(Widget):
    """Clickable button."""

    def __init__(self, text: str = "", x=0, y=0, width=100, height=30, **kwargs):
        super().__init__(x, y, width, height, **kwargs)
        self.text = text
        self.bg_color = "blue"
        self.fg_color = "white"
        self.border = True
        self.border_color = "cyan"

    def render(self, renderer, depth: int = 0):
        if not self.visible:
            return
        rect = self.get_computed_rect()

        # Background (highlight on hover)
        bg = "cyan" if self.hovered else self.bg_color
        for y in range(int(rect.y), int(rect.y + rect.height)):
            for x in range(int(rect.x), int(rect.x + rect.width)):
                if 0 <= y < renderer.fb.height and 0 <= x < renderer.fb.width:
                    renderer.fb.cells[y][x].bg_color = bg

        # Text centered
        start_x = int(rect.x + (rect.width - len(self.text)) / 2)
        py = int(rect.y + rect.height / 2)
        for i, ch in enumerate(self.text):
            px = start_x + i
            if 0 <= py < renderer.fb.height and 0 <= px < renderer.fb.width:
                renderer.fb.cells[py][px].char = ch
                renderer.fb.cells[py][px].fg_color = self.fg_color


class Slider(Widget):
    """Range selection slider."""

    def __init__(self, min_val: float = 0, max_val: float = 100, value: float = 50,
                 x=0, y=0, width=150, height=5, **kwargs):
        super().__init__(x, y, width, height, **kwargs)
        self.min_val = min_val
        self.max_val = max_val
        self.value = value
        self.fg_color = "cyan"
        self.bg_color = "gray"

    def handle_event(self, event: UIEvent) -> bool:
        if not self.visible or not self.enabled:
            return False
        rect = self.get_computed_rect()
        if event.type in ("click", "drag") and rect.contains(event.x, event.y):
            ratio = (event.x - rect.x) / rect.width
            self.value = self.min_val + ratio * (self.max_val - self.min_val)
            self.value = max(self.min_val, min(self.max_val, self.value))
            if self.on_input:
                self.on_input(self, self.value)
            return True
        return False

    def render(self, renderer, depth: int = 0):
        if not self.visible:
            return
        rect = self.get_computed_rect()

        ratio = (self.value - self.min_val) / (self.max_val - self.min_val) if self.max_val != self.min_val else 0
        fill_width = int(rect.width * ratio)

        # Track
        for x in range(int(rect.x), int(rect.x + rect.width)):
            py = int(rect.y)
            if 0 <= py < renderer.fb.height and 0 <= x < renderer.fb.width:
                renderer.fb.cells[py][x].char = "─"
                renderer.fb.cells[py][x].fg_color = self.bg_color

        # Fill
        for x in range(int(rect.x), int(rect.x + fill_width)):
            py = int(rect.y)
            if 0 <= py < renderer.fb.height and 0 <= x < renderer.fb.width:
                renderer.fb.cells[py][x].char = "━"
                renderer.fb.cells[py][x].fg_color = self.fg_color

        # Handle
        handle_x = int(rect.x + fill_width)
        if 0 <= int(rect.y) < renderer.fb.height and 0 <= handle_x < renderer.fb.width:
            renderer.fb.cells[int(rect.y)][handle_x].char = "●"
            renderer.fb.cells[int(rect.y)][handle_x].fg_color = "white"


class ProgressBar(Widget):
    """Visual progress indicator."""

    def __init__(self, progress: float = 0.0, x=0, y=0, width=150, height=3, **kwargs):
        super().__init__(x, y, width, height, **kwargs)
        self.progress = max(0.0, min(1.0, progress))
        self.fg_color = "green"
        self.bg_color = "gray"

    def render(self, renderer, depth: int = 0):
        if not self.visible:
            return
        rect = self.get_computed_rect()

        fill_width = int(rect.width * self.progress)
        for x in range(int(rect.x), int(rect.x + rect.width)):
            py = int(rect.y)
            if 0 <= py < renderer.fb.height and 0 <= x < renderer.fb.width:
                renderer.fb.cells[py][x].char = "━" if x < int(rect.x) + fill_width else "─"
                renderer.fb.cells[py][x].fg_color = self.fg_color if x < int(rect.x) + fill_width else self.bg_color


# ──────────────────────────────────────────────────────────────
# UI MANAGER
# ──────────────────────────────────────────────────────────────

class UIManager:
    """Manages widget tree, input routing, and rendering."""

    def __init__(self):
        self.root = Panel(x=0, y=0, width=160, height=50)
        self.root.bg_color = ""  # Transparent
        self._focus: Optional[Widget] = None
        self._mouse_x = 0.0
        self._mouse_y = 0.0
        self._dragging: Optional[Widget] = None
        self._drag_start_x = 0.0
        self._drag_start_y = 0.0

    def set_size(self, width: int, height: int):
        self.root.rect.width = width
        self.root.rect.height = height
        self.root.mark_dirty()

    def add_widget(self, widget: Widget, parent: Widget = None):
        target = parent or self.root
        target.add_child(widget)

    def remove_widget(self, widget: Widget):
        if widget.parent:
            widget.parent.remove_child(widget)
        if self._focus == widget:
            self._focus = None

    def handle_input(self, event: UIEvent):
        """Route input to widgets."""
        if event.type == "click":
            self._mouse_x = event.x
            self._mouse_y = event.y
            self._drag_start_x = event.x
            self._drag_start_y = event.y
            self._dragging = None

        if event.type == "drag":
            self._mouse_x = event.x
            self._mouse_y = event.y
            if self._dragging:
                self._dragging.handle_event(event)
            return

        # Route to widget tree
        consumed = self.root.handle_event(event)

        # Update focus
        if event.type == "click" and not consumed:
            if self._focus:
                self._focus.focused = False
                self._focus = None

    def update(self, delta: float):
        self.root.update(delta)

    def render(self, renderer):
        self.root.render(renderer)

    def set_focus(self, widget: Widget):
        if self._focus:
            self._focus.focused = False
        self._focus = widget
        widget.focused = True

    @property
    def focus(self) -> Optional[Widget]:
        return self._focus

    def get_stats(self) -> dict:
        return {
            "widget_count": self._count_widgets(self.root),
            "focus": self._focus.__class__.__name__ if self._focus else None,
        }

    def _count_widgets(self, widget: Widget) -> int:
        count = 1
        for child in widget.children:
            count += self._count_widgets(child)
        return count
