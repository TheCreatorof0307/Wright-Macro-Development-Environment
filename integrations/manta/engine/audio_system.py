"""
MANTA RAY — Audio System.

Music, SFX, positional audio, mixing, volume channels.
Terminal-compatible: uses ALSA/PulseAudio/SDL2_mixer, falls back to silent mode.
"""

import os
import math
import struct
import wave
from dataclasses import dataclass, field
from typing import Optional, Callable
from enum import Enum


# ──────────────────────────────────────────────────────────────
# AUDIO TYPES
# ──────────────────────────────────────────────────────────────

class AudioType(Enum):
    MUSIC = "music"
    SFX = "sfx"
    AMBIENT = "ambient"
    VOICE = "voice"


@dataclass
class SoundClip:
    """A loaded sound (data or file path)."""
    id: str
    path: str = ""
    audio_type: AudioType = AudioType.SFX
    data: Optional[bytes] = None
    sample_rate: int = 44100
    duration: float = 0.0
    volume: float = 1.0
    loop: bool = False


# ──────────────────────────────────────────────────────────────
# VOLUME MIXER
# ──────────────────────────────────────────────────────────────

class AudioChannel:
    """
    A single audio channel with volume, pan, and effects.
    """

    def __init__(self, name: str = ""):
        self.name = name or f"Channel_{id(self)}"
        self.volume = 1.0
        self.pan = 0.5  # 0.0=left, 1.0=right
        self.muted = False
        self._playing: Optional[SoundClip] = None
        self._play_time = 0.0

    def play(self, clip: SoundClip, loop: bool = False):
        self._playing = clip
        self._play_time = 0.0
        self.muted = False
        if loop:
            clip.loop = True

    def stop(self):
        self._playing = None

    @property
    def is_playing(self) -> bool:
        return self._playing is not None and not self.muted

    def update(self, delta: float):
        if self._playing:
            self._play_time += delta
            if not self._playing.loop and self._play_time >= self._playing.duration:
                self._playing = None


class AudioMixer:
    """
    Multi-channel audio mixer with master volume.
    """

    def __init__(self, num_channels: int = 16, master_volume: float = 1.0):
        self._channels: list[AudioChannel] = [
            AudioChannel(f"Ch{i}") for i in range(num_channels)
        ]
        self.master_volume = master_volume
        self._music_channel = AudioChannel("Music")
        self._next_channel = 0

    def play_sfx(self, clip: SoundClip) -> Optional[AudioChannel]:
        """Play SFX on next available channel."""
        # Find free channel
        for ch in self._channels:
            if not ch.is_playing:
                ch.play(clip)
                return ch
        # All busy: steal oldest
        ch = self._channels[self._next_channel % len(self._channels)]
        ch.play(clip)
        self._next_channel += 1
        return ch

    def play_music(self, clip: SoundClip, loop: bool = True):
        """Play music on dedicated channel."""
        self._music_channel.play(clip, loop=loop)

    def stop_music(self):
        self._music_channel.stop()

    def stop_all(self):
        for ch in self._channels:
            ch.stop()
        self._music_channel.stop()

    def set_volume(self, channel_id: int, volume: float):
        if 0 <= channel_id < len(self._channels):
            self._channels[channel_id].volume = max(0.0, min(1.0, volume))

    def mute(self, channel_id: int):
        if 0 <= channel_id < len(self._channels):
            self._channels[channel_id].muted = True

    def unmute(self, channel_id: int):
        if 0 <= channel_id < len(self._channels):
            self._channels[channel_id].muted = False

    def update(self, delta: float):
        """Update all channels."""
        for ch in self._channels:
            ch.update(delta)
        self._music_channel.update(delta)

    def get_stats(self) -> dict:
        active = sum(1 for ch in self._channels if ch.is_playing)
        return {
            "channels": len(self._channels),
            "active": active,
            "music_playing": self._music_channel.is_playing,
            "master_volume": self.master_volume,
        }


# ──────────────────────────────────────────────────────────────
# POSITIONAL AUDIO
# ──────────────────────────────────────────────────────────────

class PositionalAudioSource:
    """
    Audio source positioned in world space.
    Volume drops with distance (inverse square law).
    """

    def __init__(self, clip: SoundClip, x: float = 0, y: float = 0,
                 max_distance: float = 20.0):
        self.clip = clip
        self.x = x
        self.y = y
        self.max_distance = max_distance
        self.playing = False
        self._loop = False

    def play(self, loop: bool = False):
        self.playing = True
        self._loop = loop

    def stop(self):
        self.playing = False

    def get_volume_at(self, listener_x: float, listener_y: float) -> float:
        """Get volume at listener position (0.0-1.0)."""
        dx = self.x - listener_x
        dy = self.y - listener_y
        dist = math.sqrt(dx * dx + dy * dy)
        if dist >= self.max_distance:
            return 0.0
        # Inverse square falloff
        return 1.0 - (dist / self.max_distance) ** 2


class PositionalAudioManager:
    """
    Manages positioned audio sources and mixes based on listener position.
    """

    def __init__(self, mixer: AudioMixer):
        self._mixer = mixer
        self._sources: list[PositionalAudioSource] = []
        self.listener_x = 0.0
        self.listener_y = 0.0

    def add_source(self, clip: SoundClip, x: float = 0, y: float = 0,
                   max_distance: float = 20.0) -> PositionalAudioSource:
        src = PositionalAudioSource(clip, x, y, max_distance)
        self._sources.append(src)
        return src

    def remove_source(self, source: PositionalAudioSource):
        if source in self._sources:
            self._sources.remove(source)

    def update(self, delta: float):
        """Update positioned sources — play/stop based on distance."""
        for src in self._sources:
            vol = src.get_volume_at(self.listener_x, self.listener_y)
            if vol > 0.01 and src.playing:
                # Would play on mixer channel with calculated volume
                pass
            elif vol <= 0.01:
                src.stop()

    @property
    def active_sources(self) -> int:
        return sum(1 for s in self._sources if s.playing)


# ──────────────────────────────────────────────────────────────
# WAVE FILE LOADER
# ──────────────────────────────────────────────────────────────

def load_wave(path: str) -> Optional[SoundClip]:
    """Load a WAV file into a SoundClip."""
    try:
        with wave.open(path, "rb") as wf:
            channels = wf.getnchannels()
            sample_width = wf.getsampwidth()
            sample_rate = wf.getframerate()
            num_frames = wf.getnframes()
            duration = num_frames / sample_rate
            data = wf.readframes(num_frames)

        clip = SoundClip(
            id=os.path.basename(path),
            path=path,
            audio_type=AudioType.SFX,
            data=data,
            sample_rate=sample_rate,
            duration=duration,
        )
        return clip
    except Exception:
        return None


# ──────────────────────────────────────────────────────────────
# PROCEDURAL SOUND GENERATOR
# ──────────────────────────────────────────────────────────────

def generate_tone(frequency: float = 440.0, duration: float = 0.5,
                  sample_rate: int = 44100, waveform: str = "sine") -> SoundClip:
    """
    Generate a procedural tone (sine, square, sawtooth, triangle).
    Returns a SoundClip with raw PCM data.
    """
    num_samples = int(sample_rate * duration)
    data = bytearray()

    for i in range(num_samples):
        t = i / sample_rate
        phase = 2 * math.pi * frequency * t

        if waveform == "sine":
            value = math.sin(phase)
        elif waveform == "square":
            value = 1.0 if math.sin(phase) >= 0 else -1.0
        elif waveform == "sawtooth":
            value = 2 * (frequency * t - math.floor(0.5 + frequency * t))
        elif waveform == "triangle":
            value = 2 * abs(2 * (frequency * t - math.floor(0.5 + frequency * t))) - 1
        else:
            value = math.sin(phase)

        # Convert to 16-bit signed PCM
        sample = int(value * 32767)
        data.extend(struct.pack("<h", sample))

    clip = SoundClip(
        id=f"tone_{frequency:.0f}hz",
        audio_type=AudioType.SFX,
        data=bytes(data),
        sample_rate=sample_rate,
        duration=duration,
    )
    return clip


# ──────────────────────────────────────────────────────────────
# AUDIO BACKEND (SDL2_mixer wrapper)
# ──────────────────────────────────────────────────────────────

class AudioBackend:
    """
    Audio backend abstraction.
    Tries SDL2_mixer first, then ALSA, then silent fallback.
    """

    def __init__(self):
        self.available = False
        self._backend = "silent"
        self._mixer: Optional[AudioMixer] = None

        # Try to load SDL2 mixer
        try:
            import ctypes
            # Look for SDL2_mixer library
            sdl_paths = [
                "libSDL2_mixer-2.0.so.0",
                "libSDL2_mixer.so",
                "/usr/lib/libSDL2_mixer-2.0.so.0",
            ]
            for p in sdl_paths:
                try:
                    lib = ctypes.cdll.LoadLibrary(p)
                    if lib.Mix_Init(0) == 0:
                        lib.Mix_OpenAudio(44100, 0x8010, 2, 2048)
                        self.available = True
                        self._backend = "sdl2_mixer"
                        break
                except Exception:
                    continue
        except Exception:
            pass

        # Try ALSA
        if not self.available:
            try:
                import ctypes
                lib = ctypes.cdll.LoadLibrary("libasound.so.2")
                if lib.snd_pcm_open(ctypes.byref(ctypes.c_void_p()), "default", 0, 0) == 0:
                    self.available = True
                    self._backend = "alsa"
            except Exception:
                pass

        # Always available with silent mode
        if self.available:
            self._mixer = AudioMixer()
        else:
            self._mixer = AudioMixer()  # Silent mixer — no output

    @property
    def backend_name(self) -> str:
        return self._backend

    def get_mixer(self) -> AudioMixer:
        return self._mixer
