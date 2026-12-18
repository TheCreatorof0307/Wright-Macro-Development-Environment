/*
 * MANTA RAY — SDL2 Audio System
 *
 * Positional audio via SDL2_mixer.
 * Supports: ambient loops, one-shot SFX, positional 3D attenuation,
 * volume/pan control, channel management.
 *
 * FFI interface for Python via ctypes.
 */

#include <SDL2/SDL.h>
#include <SDL2/SDL_mixer.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdio.h>

/* ──────────────────────────────────────────────────────────────
 * DATA STRUCTURES
 * ────────────────────────────────────────────────────────────── */

#define MANTA_MAX_CHANNELS 32
#define MANTA_MAX_SOURCES  64

typedef struct {
    Mix_Chunk *chunk;
    int channel;
    float x, y, z;          /* World position */
    float volume;           /* Base volume 0-1 */
    float min_dist;         /* Distance for full volume */
    float max_dist;         /* Distance for silence */
    int loops;              /* -1=infinite, 0=once, N=loops */
    int playing;
    char name[64];
} AudioSource;

typedef struct {
    /* SDL2_mixer state */
    int audio_open;
    int frequency;
    Uint16 format;
    int channels;
    int chunk_size;

    /* Music */
    Mix_Music *current_music;
    float music_volume;

    /* Sources */
    AudioSource sources[MANTA_MAX_SOURCES];
    int source_count;

    /* Master */
    float master_volume;
    float listener_x, listener_y, listener_z;
} MantaAudio;

static MantaAudio *g_audio = NULL;

/* ──────────────────────────────────────────────────────────────
 * FFI: INIT / QUIT
 * ────────────────────────────────────────────────────────────── */

int manta_audio_init(int frequency, int format, int channels, int chunk_size) {
    if (g_audio && g_audio->audio_open) return 0;  /* Already initialized */

    if (Mix_OpenAudio(frequency, format, channels, chunk_size) < 0) {
        fprintf(stderr, "MANTA Audio: Mix_OpenAudio failed: %s\n", Mix_GetError());
        return -1;
    }

    if (!g_audio) {
        g_audio = (MantaAudio *)calloc(1, sizeof(MantaAudio));
    }
    if (!g_audio) return -1;

    g_audio->audio_open = 1;
    g_audio->frequency = frequency;
    g_audio->format = format;
    g_audio->channels = channels;
    g_audio->chunk_size = chunk_size;
    g_audio->music_volume = 0.5f;
    g_audio->master_volume = 1.0f;
    g_audio->listener_x = 0;
    g_audio->listener_y = 0;
    g_audio->listener_z = 0;
    g_audio->source_count = 0;
    g_audio->current_music = NULL;

    /* Allocate channels */
    Mix_AllocateChannels(MANTA_MAX_CHANNELS);

    return 0;
}

void manta_audio_quit(void) {
    if (!g_audio) return;

    /* Stop all sources */
    for (int i = 0; i < g_audio->source_count; i++) {
        if (g_audio->sources[i].playing) {
            Mix_HaltChannel(g_audio->sources[i].channel);
        }
        if (g_audio->sources[i].chunk) {
            Mix_FreeChunk(g_audio->sources[i].chunk);
        }
    }

    /* Stop music */
    if (g_audio->current_music) {
        Mix_HaltMusic();
        Mix_FreeMusic(g_audio->current_music);
        g_audio->current_music = NULL;
    }

    Mix_CloseAudio();
    g_audio->audio_open = 0;
}

/* ──────────────────────────────────────────────────────────────
 * FFI: SOUND LOADING
 * ────────────────────────────────────────────────────────────── */

int manta_audio_load_sound(const char *name, const char *path) {
    if (!g_audio || !g_audio->audio_open) return -1;
    if (g_audio->source_count >= MANTA_MAX_SOURCES) return -2;

    Mix_Chunk *chunk = Mix_LoadWAV(path);
    if (!chunk) {
        fprintf(stderr, "MANTA Audio: Mix_LoadWAV(%s) failed: %s\n", path, Mix_GetError());
        return -3;
    }

    AudioSource *src = &g_audio->sources[g_audio->source_count];
    src->chunk = chunk;
    src->channel = -1;
    src->x = 0; src->y = 0; src->z = 0;
    src->volume = 1.0f;
    src->min_dist = 1.0f;
    src->max_dist = 50.0f;
    src->loops = 0;
    src->playing = 0;
    strncpy(src->name, name, sizeof(src->name) - 1);
    src->name[sizeof(src->name) - 1] = '\0';

    return g_audio->source_count++;
}

int manta_audio_load_music(const char *path) {
    if (!g_audio || !g_audio->audio_open) return -1;

    if (g_audio->current_music) {
        Mix_HaltMusic();
        Mix_FreeMusic(g_audio->current_music);
    }

    g_audio->current_music = Mix_LoadMUS(path);
    if (!g_audio->current_music) {
        fprintf(stderr, "MANTA Audio: Mix_LoadMUS(%s) failed: %s\n", path, Mix_GetError());
        return -2;
    }
    return 0;
}

/* ──────────────────────────────────────────────────────────────
 * FFI: POSITIONAL AUDIO (forward declare for playback use)
 * ────────────────────────────────────────────────────────────── */

void manta_audio_update_positions(void);

/* ──────────────────────────────────────────────────────────────
 * FFI: PLAYBACK
 * ────────────────────────────────────────────────────────────── */

int manta_audio_play(int source_idx, int loops) {
    if (!g_audio || !g_audio->audio_open) return -1;
    if (source_idx < 0 || source_idx >= g_audio->source_count) return -2;

    AudioSource *src = &g_audio->sources[source_idx];
    if (!src->chunk) return -3;

    int channel = Mix_PlayChannel(-1, src->chunk, loops);
    if (channel < 0) {
        fprintf(stderr, "MANTA Audio: Mix_PlayChannel failed: %s\n", Mix_GetError());
        return -4;
    }

    src->channel = channel;
    src->loops = loops;
    src->playing = 1;

    /* Apply positional audio */
    manta_audio_update_positions();

    return channel;
}

void manta_audio_play_music(int loops) {
    if (!g_audio || !g_audio->audio_open || !g_audio->current_music) return;

    Mix_VolumeMusic((int)(g_audio->music_volume * g_audio->master_volume * MIX_MAX_VOLUME));
    Mix_PlayMusic(g_audio->current_music, loops);
}

void manta_audio_stop(int source_idx) {
    if (!g_audio || !g_audio->audio_open) return;
    if (source_idx < 0 || source_idx >= g_audio->source_count) return;

    AudioSource *src = &g_audio->sources[source_idx];
    if (src->playing && src->channel >= 0) {
        Mix_HaltChannel(src->channel);
        src->playing = 0;
    }
}

void manta_audio_stop_music(void) {
    if (!g_audio || !g_audio->audio_open) return;
    Mix_HaltMusic();
}

void manta_audio_pause(int source_idx) {
    if (!g_audio || !g_audio->audio_open) return;
    if (source_idx < 0 || source_idx >= g_audio->source_count) return;

    AudioSource *src = &g_audio->sources[source_idx];
    if (src->playing && src->channel >= 0) {
        Mix_Pause(src->channel);
    }
}

void manta_audio_resume(int source_idx) {
    if (!g_audio || !g_audio->audio_open) return;
    if (source_idx < 0 || source_idx >= g_audio->source_count) return;

    AudioSource *src = &g_audio->sources[source_idx];
    if (src->channel >= 0) {
        Mix_Resume(src->channel);
    }
}

/* ──────────────────────────────────────────────────────────────
 * FFI: VOLUME
 * ────────────────────────────────────────────────────────────── */

void manta_audio_set_source_volume(int source_idx, float volume) {
    if (!g_audio || !g_audio->audio_open) return;
    if (source_idx < 0 || source_idx >= g_audio->source_count) return;

    g_audio->sources[source_idx].volume = volume;
    if (g_audio->sources[source_idx].channel >= 0) {
        int vol = (int)(volume * g_audio->master_volume * MIX_MAX_VOLUME);
        Mix_Volume(g_audio->sources[source_idx].channel, vol);
    }
}

void manta_audio_set_music_volume(float volume) {
    if (!g_audio) return;
    g_audio->music_volume = volume;
    if (g_audio->current_music && Mix_PlayingMusic()) {
        Mix_VolumeMusic((int)(volume * g_audio->master_volume * MIX_MAX_VOLUME));
    }
}

void manta_audio_set_master_volume(float volume) {
    if (!g_audio) return;
    g_audio->master_volume = volume;

    /* Update all playing sounds */
    for (int i = 0; i < g_audio->source_count; i++) {
        if (g_audio->sources[i].playing && g_audio->sources[i].channel >= 0) {
            int vol = (int)(g_audio->sources[i].volume * volume * MIX_MAX_VOLUME);
            Mix_Volume(g_audio->sources[i].channel, vol);
        }
    }

    /* Update music */
    if (g_audio->current_music && Mix_PlayingMusic()) {
        Mix_VolumeMusic((int)(g_audio->music_volume * volume * MIX_MAX_VOLUME));
    }
}

/* ──────────────────────────────────────────────────────────────
 * FFI: POSITIONAL AUDIO
 * ────────────────────────────────────────────────────────────── */

void manta_audio_set_source_position(int source_idx, float x, float y, float z) {
    if (!g_audio || !g_audio->audio_open) return;
    if (source_idx < 0 || source_idx >= g_audio->source_count) return;

    g_audio->sources[source_idx].x = x;
    g_audio->sources[source_idx].y = y;
    g_audio->sources[source_idx].z = z;
}

void manta_audio_set_source_distance(int source_idx, float min_dist, float max_dist) {
    if (!g_audio || !g_audio->audio_open) return;
    if (source_idx < 0 || source_idx >= g_audio->source_count) return;

    g_audio->sources[source_idx].min_dist = min_dist;
    g_audio->sources[source_idx].max_dist = max_dist;
}

void manta_audio_set_listener_position(float x, float y, float z) {
    if (!g_audio) return;
    g_audio->listener_x = x;
    g_audio->listener_y = y;
    g_audio->listener_z = z;
}

void manta_audio_update_positions(void) {
    if (!g_audio || !g_audio->audio_open) return;

    for (int i = 0; i < g_audio->source_count; i++) {
        AudioSource *src = &g_audio->sources[i];
        if (!src->playing) continue;

        /* Calculate distance */
        float dx = src->x - g_audio->listener_x;
        float dy = src->y - g_audio->listener_y;
        float dz = src->z - g_audio->listener_z;
        float dist = sqrtf(dx*dx + dy*dy + dz*dz);

        /* Calculate attenuation */
        float attenuation = 1.0f;
        if (dist <= src->min_dist) {
            attenuation = 1.0f;
        } else if (dist >= src->max_dist) {
            attenuation = 0.0f;
        } else {
            attenuation = 1.0f - (dist - src->min_dist) / (src->max_dist - src->min_dist);
        }

        /* Apply volume */
        int vol = (int)(src->volume * attenuation * g_audio->master_volume * MIX_MAX_VOLUME);
        if (src->channel >= 0) {
            Mix_Volume(src->channel, vol);
        }

        /* Calculate panning (left/right) */
        if (src->channel >= 0) {
            float angle = atan2f(dx, dy);
            /* Normalize angle to 0-1 range (0=left, 1=right, 0.5=center) */
            float pan = (angle / 3.14159f + 1.0f) / 2.0f;

            /* SDL2_mixer panning: 0=left, 255=right */
            Uint8 left = (Uint8)(255 * (1.0f - pan));
            Uint8 right = (Uint8)(255 * pan);
            Mix_SetPanning(src->channel, left, right);
        }
    }
}

/* ──────────────────────────────────────────────────────────────
 * FFI: STATUS
 * ────────────────────────────────────────────────────────────── */

int manta_audio_is_playing(int source_idx) {
    if (!g_audio || !g_audio->audio_open) return 0;
    if (source_idx < 0 || source_idx >= g_audio->source_count) return 0;

    AudioSource *src = &g_audio->sources[source_idx];
    if (!src->playing) return 0;

    return (src->channel >= 0 && Mix_Playing(src->channel)) ? 1 : 0;
}

int manta_audio_is_music_playing(void) {
    if (!g_audio || !g_audio->audio_open) return 0;
    return Mix_PlayingMusic() ? 1 : 0;
}

int manta_audio_get_source_count(void) {
    return g_audio ? g_audio->source_count : 0;
}

int manta_audio_get_active_channels(void) {
    int count = 0;
    if (!g_audio) return 0;
    for (int i = 0; i < g_audio->source_count; i++) {
        if (manta_audio_is_playing(i)) count++;
    }
    return count;
}
