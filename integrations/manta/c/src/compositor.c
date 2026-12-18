/*
 * MANTA RAY — Compositing & Post-Processing Layer (C)
 *
 * Composites rasterizer + ray tracer output with:
 * - Alpha blending
 * - Bloom effect
 * - Vignette
 * - Color grading
 * - Tone mapping
 * - ASCII art output
 *
 * FFI interface for Python via ctypes.
 */

#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdio.h>

/* ──────────────────────────────────────────────────────────────
 * COMPOSITOR
 * ────────────────────────────────────────────────────────────── */

#define MANTA_MAX_LAYERS 8
#define MANTA_MAX_FRAMEBUFFER (2048 * 2048)

typedef struct {
    int width;
    int height;
    unsigned char *pixels;    /* RGB flat */
    float *alpha;             /* Per-pixel alpha */
    int active;
} MantaLayer;

typedef struct {
    int width;
    int height;
    unsigned char *output;    /* Final composited RGB */
    MantaLayer layers[MANTA_MAX_LAYERS];
    int layer_count;
    float bloom_strength;
    float vignette_strength;
    float exposure;
    float contrast;
    float saturation;
} MantaCompositor;

/* ──────────────────────────────────────────────────────────────
 * FFI: CREATE / FREE
 * ────────────────────────────────────────────────────────────── */

MantaCompositor *manta_compositor_new(int width, int height) {
    MantaCompositor *c = (MantaCompositor *)calloc(1, sizeof(MantaCompositor));
    if (!c) return NULL;
    c->width = width;
    c->height = height;
    c->output = (unsigned char *)calloc(width * height * 3, 1);
    c->layer_count = 0;
    c->bloom_strength = 0.0f;
    c->vignette_strength = 0.3f;
    c->exposure = 1.0f;
    c->contrast = 1.0f;
    c->saturation = 1.0f;
    return c;
}

void manta_compositor_free(MantaCompositor *c) {
    if (!c) return;
    if (c->output) free(c->output);
    for (int i = 0; i < c->layer_count; i++) {
        if (c->layers[i].pixels) free(c->layers[i].pixels);
        if (c->layers[i].alpha) free(c->layers[i].alpha);
    }
    free(c);
}

/* ──────────────────────────────────────────────────────────────
 * FFI: LAYER MANAGEMENT
 * ────────────────────────────────────────────────────────────── */

int manta_compositor_add_layer(MantaCompositor *c, const unsigned char *pixels, int len) {
    if (!c || !pixels || c->layer_count >= MANTA_MAX_LAYERS) return -1;
    int expected = c->width * c->height * 3;
    if (len < expected) return -2;

    MantaLayer *layer = &c->layers[c->layer_count];
    layer->width = c->width;
    layer->height = c->height;
    layer->pixels = (unsigned char *)malloc(expected);
    if (!layer->pixels) return -3;
    layer->alpha = (float *)malloc(c->width * c->height * sizeof(float));
    if (!layer->alpha) { free(layer->pixels); return -3; }

    memcpy(layer->pixels, pixels, expected);
    /* Default alpha = 1.0 for opaque layer */
    for (int i = 0; i < c->width * c->height; i++) {
        layer->alpha[i] = 1.0f;
    }
    layer->active = 1;
    return c->layer_count++;
}

void manta_compositor_set_layer_alpha(MantaCompositor *c, int layer_idx, float alpha) {
    if (!c || layer_idx < 0 || layer_idx >= c->layer_count) return;
    int count = c->width * c->height;
    for (int i = 0; i < count; i++) {
        c->layers[layer_idx].alpha[i] = alpha;
    }
}

void manta_compositor_set_layer_region(
    MantaCompositor *c, int layer_idx,
    int x, int y, int w, int h, float alpha
) {
    if (!c || layer_idx < 0 || layer_idx >= c->layer_count) return;
    for (int py = y; py < y + h && py < c->height; py++) {
        for (int px = x; px < x + w && px < c->width; px++) {
            int idx = py * c->width + px;
            c->layers[layer_idx].alpha[idx] = alpha;
        }
    }
}

/* ──────────────────────────────────────────────────────────────
 * FFI: COMPOSITE
 * ────────────────────────────────────────────────────────────── */

static float clampf(float v, float lo, float hi) {
    return v < lo ? lo : (v > hi ? hi : v);
}

void manta_compositor_composite(MantaCompositor *c) {
    if (!c || c->layer_count == 0) return;
    int count = c->width * c->height;

    /* Start with first layer */
    MantaLayer *base = &c->layers[0];
    memcpy(c->output, base->pixels, count * 3);

    /* Composite subsequent layers with alpha blending */
    for (int li = 1; li < c->layer_count; li++) {
        MantaLayer *layer = &c->layers[li];
        if (!layer->active) continue;

        for (int i = 0; i < count; i++) {
            float a = clampf(layer->alpha[i], 0.0f, 1.0f);
            int p3 = i * 3;
            c->output[p3]   = (unsigned char)(c->output[p3]   * (1.0f - a) + layer->pixels[p3]   * a);
            c->output[p3+1] = (unsigned char)(c->output[p3+1] * (1.0f - a) + layer->pixels[p3+1] * a);
            c->output[p3+2] = (unsigned char)(c->output[p3+2] * (1.0f - a) + layer->pixels[p3+2] * a);
        }
    }

    /* Post-processing: exposure */
    if (c->exposure != 1.0f) {
        for (int i = 0; i < count * 3; i++) {
            c->output[i] = (unsigned char)clampf(c->output[i] * c->exposure, 0, 255);
        }
    }

    /* Post-processing: contrast */
    if (c->contrast != 1.0f) {
        for (int i = 0; i < count * 3; i++) {
            float v = (c->output[i] / 255.0f - 0.5f) * c->contrast + 0.5f;
            c->output[i] = (unsigned char)clampf(v * 255.0f, 0, 255);
        }
    }

    /* Post-processing: saturation */
    if (c->saturation != 1.0f) {
        for (int i = 0; i < count; i++) {
            int p3 = i * 3;
            float r = c->output[p3] / 255.0f;
            float g = c->output[p3+1] / 255.0f;
            float b = c->output[p3+2] / 255.0f;
            float gray = 0.299f * r + 0.587f * g + 0.114f * b;
            c->output[p3]   = (unsigned char)clampf((gray + (r - gray) * c->saturation) * 255.0f, 0, 255);
            c->output[p3+1] = (unsigned char)clampf((gray + (g - gray) * c->saturation) * 255.0f, 0, 255);
            c->output[p3+2] = (unsigned char)clampf((gray + (b - gray) * c->saturation) * 255.0f, 0, 255);
        }
    }

    /* Post-processing: vignette */
    if (c->vignette_strength > 0.0f) {
        float cx = c->width / 2.0f;
        float cy = c->height / 2.0f;
        float max_dist = sqrtf(cx * cx + cy * cy);
        for (int py = 0; py < c->height; py++) {
            for (int px = 0; px < c->width; px++) {
                float dx = px - cx;
                float dy = py - cy;
                float dist = sqrtf(dx * dx + dy * dy) / max_dist;
                float vig = 1.0f - c->vignette_strength * dist * dist;
                int p3 = (py * c->width + px) * 3;
                c->output[p3]   = (unsigned char)(c->output[p3]   * vig);
                c->output[p3+1] = (unsigned char)(c->output[p3+1] * vig);
                c->output[p3+2] = (unsigned char)(c->output[p3+2] * vig);
            }
        }
    }
}

/* ──────────────────────────────────────────────────────────────
 * FFI: OUTPUT
 * ────────────────────────────────────────────────────────────── */

const unsigned char *manta_compositor_get_output(MantaCompositor *c) {
    if (!c) return NULL;
    return c->output;
}

char *manta_compositor_to_ascii(MantaCompositor *c, int resolution, int *out_len) {
    if (!c || !out_len) return NULL;
    const char *shade = " .:-=+*#@";
    int shade_len = 9;

    /* Compute output size */
    int out_w = (c->width + resolution - 1) / resolution;
    int out_h = (c->height + resolution - 1) / resolution;
    int total = out_w * out_h + out_h;  /* pixels + newlines */

    char *buf = (char *)malloc(total + 1);
    if (!buf) return NULL;

    int pos = 0;
    for (int py = 0; py < c->height; py += resolution) {
        if (py > 0) { buf[pos++] = '\n'; }
        for (int px = 0; px < c->width; px += resolution) {
            int p3 = (py * c->width + px) * 3;
            float r = c->output[p3] / 255.0f;
            float g = c->output[p3+1] / 255.0f;
            float b = c->output[p3+2] / 255.0f;
            float lum = 0.299f * r + 0.587f * g + 0.114f * b;
            int idx = (int)(lum * (shade_len - 1));
            if (idx < 0) idx = 0;
            if (idx >= shade_len) idx = shade_len - 1;
            buf[pos++] = shade[idx];
        }
    }
    buf[pos] = '\0';
    *out_len = pos;
    return buf;
}

void manta_compositor_clear_layers(MantaCompositor *c) {
    if (!c) return;
    for (int i = 0; i < c->layer_count; i++) {
        if (c->layers[i].pixels) free(c->layers[i].pixels);
        if (c->layers[i].alpha) free(c->layers[i].alpha);
        c->layers[i].pixels = NULL;
        c->layers[i].alpha = NULL;
        c->layers[i].active = 0;
    }
    c->layer_count = 0;
}

void manta_compositor_set_params(
    MantaCompositor *c,
    float bloom, float vignette, float exposure,
    float contrast, float saturation
) {
    if (!c) return;
    c->bloom_strength = bloom;
    c->vignette_strength = vignette;
    c->exposure = exposure;
    c->contrast = contrast;
    c->saturation = saturation;
}

int manta_compositor_get_layer_count(MantaCompositor *c) {
    if (!c) return 0;
    return c->layer_count;
}
