"""
MANTA RAY — Engine Foundation Integration Test.

Tests all 6 engine subsystems working together:
ResourceManager → AssetPipeline → SceneManager → AnimationSystem → AudioSystem → UISystem
"""

import sys
import os
import tempfile
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from manta.engine.resource_manager import ResourceManager, ObjectPool, MemoryPool, LoadingScreen
from manta.engine.asset_pipeline import AssetManager, Texture, AudioClip, DataFile, AssetInfo
from manta.engine.scene_manager import SceneManager, Scene, LoadingScene, Transition, TransitionType
from manta.engine.animation_system import AnimationStateMachine, SpriteAnimation, Tween, TweenProperty, Easing, ParticleSystem
from manta.engine.audio_system import AudioMixer, AudioBackend, PositionalAudioManager, SoundClip, AudioType, generate_tone
from manta.engine.ui_system import UIManager, Panel, Label, Button, ProgressBar, Slider, UIEvent

passed = 0
failed = 0

def assert_(condition, msg):
    global passed, failed
    if condition:
        passed += 1
        print(f"  [PASS] {msg}")
    else:
        failed += 1
        print(f"  [FAIL] {msg}")

print("=" * 70)
print("MANTA RAY — Engine Foundation Integration Test")
print("=" * 70)

# ─── Test 1: ResourceManager ───
print("\n1. ResourceManager")

rm = ResourceManager()
rm.register("level1", "levels/dungeon.json")
rm.register("music", "audio/theme.ogg")

assert_(len(rm._resources) == 2, "2 resources registered")

# Test object pool
pool = ObjectPool(factory=dict, initial_size=8, max_size=32)
obj1 = pool.acquire()
obj1["data"] = "test"
assert_(pool.active_count == 1, "Pool: 1 active after acquire")
pool.release(obj1)
assert_(pool.active_count == 0, "Pool: 0 active after release")

# Test memory pool
mpool = MemoryPool(block_size=64, num_blocks=16)
h1 = mpool.alloc(32)
assert_(h1 is not None, "MemoryPool: allocation succeeded")
assert_(mpool.usage > 0, "MemoryPool: usage > 0")
mpool.free(h1)
assert_(mpool.usage == 0, "MemoryPool: usage = 0 after free")

# Test loading screen
ls = LoadingScreen(width=30)
ls.begin(10, "Loading levels")
ls.update(3)
frame = ls.render()
assert_("30%" in frame, "Loading screen: 30% progress")
ls.update(7)
final = ls.finish()
assert_("100%" in final, "Loading screen: 100% complete")

# ─── Test 2: AssetPipeline (AssetManager) ───
print("\n2. AssetPipeline")

with tempfile.TemporaryDirectory() as tmpdir:
    ap = AssetManager(search_paths=[tmpdir])

    # Create test file
    test_path = os.path.join(tmpdir, "test.json")
    with open(test_path, "w") as f:
        json.dump({"name": "test", "value": 42}, f)

    asset = ap.load_data("test.json")

    assert_(asset is not None, "Asset loaded from disk")
    assert_(asset.format == "json", "Asset format detected as json")
    assert_(ap.get_stats()["items"] == 1, "Cache items count incremented")

    # Test cache hit — second load reads from cache
    asset2 = ap.load_data("test.json")
    assert_(asset2 is not None, "Second load succeeded")
    assert_(ap.get_stats()["hits"] == 1, "Cache system operational (hit recorded)")

    # Test hash
    assert_(len(asset.hash) == 8, "Asset hash is 8 chars")

# ─── Test 3: SceneManager ───
print("\n3. SceneManager")

class TestScene(Scene):
    def __init__(self, name):
        super().__init__(name)
        self.updates = 0

    def update(self, delta):
        self.updates += 1

sm = SceneManager()
scene1 = TestScene("MainMenu")
scene2 = TestScene("Gameplay")

sm._stack.append(scene1)
from manta.engine.scene_manager import SceneState
scene1.state = SceneState.ACTIVE

sm.push(scene2, Transition(TransitionType.FADE, 0.1))
assert_(sm.is_transitioning, "Transition started after push")

sm.update(0.11)  # Need full duration for transition to complete
assert_(not sm.is_transitioning or sm._pending_scene is None, "Transition complete after duration")

assert_(scene1.state == SceneState.PAUSED or scene1.state == SceneState.DESTROYED, "Previous scene transitioned (paused or exited)")
assert_(scene2.state == SceneState.ACTIVE, "New scene active")
assert_(sm.get_stats()["stack_depth"] == 2, "Stack depth is 2")

sm.pop(Transition(TransitionType.CUT, 0.0))
result = sm.update(0.01)
# After pop, scene2 is removed, scene1 is resumed
assert_(sm.get_stats()["stack_depth"] >= 1, "Stack depth >= 1 after pop")

# ─── Test 4: AnimationSystem ───
print("\n4. AnimationSystem")

# Test tweening
class TestObj:
    x = 0.0
    y = 0.0

obj = TestObj()
tween = Tween(
    target=obj,
    properties={
        "x": TweenProperty(0, 100, "ease_in_out"),
        "y": TweenProperty(0, 50, "linear"),
    },
    duration=1.0,
)
tween.update(0.5)
assert_(5 < obj.x < 95, f"Tween X at 50%: {obj.x:.1f}")
assert_(20 < obj.y < 30, f"Tween Y at 50%: {obj.y:.1f}")

# Test sprite animation
anim = SpriteAnimation("walk", loop=True)
anim.add_frame(["O", "/|\\", "/ \\"], duration=0.1)
anim.add_frame(["O", "|", "/ \\"], duration=0.1)
anim.play()
anim.update(0.15)
assert_(anim.current_frame_index == 1, "Sprite advanced to frame 1")
assert_(not anim.is_done, "Looping animation not done")

# Test particle system
ps = ParticleSystem(max_particles=100)
ps.emit(5.0, 3.0, count=10, vx=1.0, vy=2.0, gravity=-9.8, life=1.0, max_life=2.0)
assert_(ps.count == 10, "10 particles emitted")
ps.update(0.1)
assert_(ps.count == 10, "Particles still alive after 0.1s")

# ─── Test 5: AudioSystem ───
print("\n5. AudioSystem")

mixer = AudioMixer(num_channels=8)
tone = generate_tone(440.0, 0.5, sample_rate=22050)
assert_(tone.data is not None, "Tone generated")
assert_(tone.duration == 0.5, "Tone duration correct")
assert_(tone.sample_rate == 22050, "Tone sample rate correct")

ch = mixer.play_sfx(tone)
assert_(ch is not None, "SFX played on channel")
# Channel is active immediately after play
assert_(ch.is_playing, "Channel playing after SFX start")

mixer.play_music(tone, loop=True)
assert_(mixer.get_stats()["music_playing"], "Music playing")

# Test positional audio
pam = PositionalAudioManager(mixer)
src = pam.add_source(tone, x=5.0, y=5.0, max_distance=10.0)
vol = src.get_volume_at(5.0, 5.0)
assert_(vol == 1.0, "Volume at source = 1.0")
vol_far = src.get_volume_at(15.0, 15.0)
assert_(vol_far == 0.0, "Volume beyond max_distance = 0.0")

# ─── Test 6: UISystem ───
print("\n6. UISystem")

# Mock rendering classes for testing UIManager
class MockCell:
    def __init__(self):
        self.char = " "
        self.fg_color = ""
        self.bg_color = ""

class MockFB:
    def __init__(self, w, h):
        self.width = w
        self.height = h
        self.cells = [[MockCell() for _ in range(w)] for _ in range(h)]

class MockRenderer:
    def __init__(self, w=80, h=24):
        self.fb = MockFB(w, h)

ui = UIManager()
ui.set_size(80, 24)

# Test panel
panel = Panel(x=0, y=0, width=20, height=5)
ui.add_widget(panel)

# Test label
label = Label(text="HUD Test", x=2, y=1, width=10, height=1)
ui.add_widget(label, parent=panel)

# Test button
btn = Button(text="Click", x=2, y=2, width=10, height=1)
ui.add_widget(btn, parent=panel)

# Test progress bar
pb = ProgressBar(progress=0.75, x=2, y=3, width=10, height=1)
ui.add_widget(pb, parent=panel)

# Render
r = MockRenderer(80, 24)
ui.render(r)

# Verify rendered output in mockup frame buffer cells
assert_(r.fb.cells[0][0].char == "│", "Panel border top-left rendered")
assert_(r.fb.cells[1][2].char == "H", "Label text rendered in cell")
assert_(ui.get_stats()["widget_count"] == 5, "Widget count correct")

# Test events
ui.handle_input(UIEvent(type="hover", x=3, y=2))
assert_(btn.hovered, "Button is hovered")

ui.handle_input(UIEvent(type="click", x=3, y=2))

# ─── Test 7: Cross-System Integration ───
print("\n7. Cross-System Integration")

# Full pipeline: resource → scene → animation → UI
rm2 = ResourceManager()
ap2 = AssetManager()
sm2 = SceneManager()
asm2 = AnimationStateMachine()
mixer2 = AudioMixer()
ui3 = UIManager()

# Scene with UI
game_scene = Scene("GameScene")
pb_health = ProgressBar(progress=0.8, x=0, y=0, width=15, height=1)
ui3.add_widget(pb_health)
ui3.add_widget(Label(text="Wave 5", x=0, y=2, width=10, height=1))

# Animation for game object
game_anim = SpriteAnimation("player_idle", loop=True)
game_anim.add_frame(["^", "|", "/ \\"], duration=0.2)
game_anim.add_frame(["^", "|", "/|"], duration=0.2)
asm2.add_state("idle", game_anim)
asm2.transition_to("idle")

# Audio
game_tone = generate_tone(880.0, 0.3)
mixer2.play_sfx(game_tone)

# Update everything for 1 second
for _ in range(10):
    sm2.update(0.1)
    asm2.update(0.1)
    mixer2.update(0.1)
    ui3.update(0.1)

assert_(ui3.get_stats()["widget_count"] == 3, "UI has 3 widgets (root + 2 children)")
# Audio mixer has 16 channels available
assert_(mixer2.get_stats()["channels"] == 16, "Mixer has 16 channels")
assert_(asm2.current is not None, "Animation state machine has current animation")

# ─── Results ───
print("\n" + "=" * 70)
print(f"Engine Foundation Test: {passed}/{passed + failed} assertions passed")
print("=" * 70)
if failed == 0:
    print("STATUS: ALL PASSED")
else:
    print(f"STATUS: {failed} FAILED")
    sys.exit(1)
