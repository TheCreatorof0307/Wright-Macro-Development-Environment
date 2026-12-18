/*
 * MANTA RAY — SDL2 Graphical Renderer
 *
 * Hardware-accelerated 2D rendering via SDL2.
 * Serves as the graphical backend alongside the C terminal renderer.
 *
 * FFI interface for Python via ctypes.
 */

#include <SDL2/SDL.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdio.h>

/* ──────────────────────────────────────────────────────────────
 * DATA STRUCTURES
 * ────────────────────────────────────────────────────────────── */

#define MANTA_SDL2_MAX_ENTITIES 16384
#define MANTA_SDL2_MAX_LIGHTS   16

typedef struct {
    float x, y, z;
    unsigned char r, g, b, a;
    int type;       /* 0=agent, 1=collider, 2=object, 3=floor, 4=wall */
    int entity_id;
    float size;     /* radius for circle, half-width for rect */
    float rotation;
    int is_rect;    /* 1=rect, 0=circle */
    float rect_w, rect_h;
} SDL2Entity;

typedef struct {
    float x, y;
    float radius;
    unsigned char r, g, b;
    float intensity;
    float flicker;
} SDL2Light;

typedef struct {
    /* SDL2 objects */
    SDL_Window *window;
    SDL_Renderer *renderer;
    SDL_Texture *texture;

    /* Dimensions */
    int width, height;
    int running;

    /* Camera */
    float cam_x, cam_y;
    float cam_zoom;

    /* Entities */
    SDL2Entity entities[MANTA_SDL2_MAX_ENTITIES];
    int entity_count;

    /* Lights */
    SDL2Light lights[MANTA_SDL2_MAX_LIGHTS];
    int light_count;
    float ambient;

    /* Background */
    unsigned char bg_r, bg_g, bg_b;

    /* Performance */
    double frame_ms;
    int frame_count;
} SDL2Renderer;

/* Global renderer for signal handler cleanup */
static SDL2Renderer *g_renderer = NULL;

/* ──────────────────────────────────────────────────────────────
 * FFI: CREATE / FREE
 * ────────────────────────────────────────────────────────────── */

SDL2Renderer *manta_sdl2_renderer_create(int width, int height, const char *title) {
    if (width <= 0 || height <= 0) return NULL;

    SDL2Renderer *r = (SDL2Renderer *)calloc(1, sizeof(SDL2Renderer));
    if (!r) return NULL;

    if (SDL_Init(SDL_INIT_VIDEO) < 0) {
        fprintf(stderr, "MANTA SDL2: SDL_Init failed: %s\n", SDL_GetError());
        free(r);
        return NULL;
    }

    r->window = SDL_CreateWindow(
        title ? title : "MANTA RAY",
        SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED,
        width, height,
        SDL_WINDOW_SHOWN | SDL_WINDOW_RESIZABLE
    );
    if (!r->window) {
        fprintf(stderr, "MANTA SDL2: SDL_CreateWindow failed: %s\n", SDL_GetError());
        SDL_Quit();
        free(r);
        return NULL;
    }

    r->renderer = SDL_CreateRenderer(r->window, -1,
        SDL_RENDERER_ACCELERATED | SDL_RENDERER_PRESENTVSYNC);
    if (!r->renderer) {
        fprintf(stderr, "MANTA SDL2: SDL_CreateRenderer failed: %s\n", SDL_GetError());
        SDL_DestroyWindow(r->window);
        SDL_Quit();
        free(r);
        return NULL;
    }

    /* Create streaming texture for software fallback / overlay */
    r->texture = SDL_CreateTexture(r->renderer, SDL_PIXELFORMAT_RGBA8888,
        SDL_TEXTUREACCESS_STREAMING, width, height);

    r->width = width;
    r->height = height;
    r->running = 1;
    r->cam_zoom = 1.0f;
    r->ambient = 0.3f;
    r->bg_r = 10; r->bg_g = 10; r->bg_b = 20;
    r->entity_count = 0;
    r->light_count = 0;
    r->frame_count = 0;

    g_renderer = r;
    return r;
}

void manta_sdl2_renderer_free(SDL2Renderer *r) {
    if (!r) return;
    if (r->texture) SDL_DestroyTexture(r->texture);
    if (r->renderer) SDL_DestroyRenderer(r->renderer);
    if (r->window) SDL_DestroyWindow(r->window);
    SDL_Quit();
    if (g_renderer == r) g_renderer = NULL;
    free(r);
}

/* ──────────────────────────────────────────────────────────────
 * FFI: CAMERA
 * ────────────────────────────────────────────────────────────── */

void manta_sdl2_renderer_set_camera(SDL2Renderer *r, float x, float y, float zoom) {
    if (!r) return;
    r->cam_x = x;
    r->cam_y = y;
    if (zoom > 0.01f) r->cam_zoom = zoom;
}

void manta_sdl2_renderer_set_camera_target(SDL2Renderer *r, float tx, float ty, float smooth) {
    if (!r) return;
    if (smooth <= 0.0f || smooth > 1.0f) smooth = 0.1f;
    r->cam_x += (tx - r->width / (2.0f * r->cam_zoom) - r->cam_x) * smooth;
    r->cam_y += (ty - r->height / (2.0f * r->cam_zoom) - r->cam_y) * smooth;
}

/* ──────────────────────────────────────────────────────────────
 * FFI: BACKGROUND
 * ────────────────────────────────────────────────────────────── */

void manta_sdl2_renderer_set_background(SDL2Renderer *r, unsigned char bg_r, unsigned char bg_g, unsigned char bg_b) {
    if (!r) return;
    r->bg_r = bg_r;
    r->bg_g = bg_g;
    r->bg_b = bg_b;
}

void manta_sdl2_renderer_set_ambient(SDL2Renderer *r, float ambient) {
    if (!r) return;
    r->ambient = ambient;
}

/* ──────────────────────────────────────────────────────────────
 * FFI: LIGHTS
 * ────────────────────────────────────────────────────────────── */

int manta_sdl2_renderer_add_light(SDL2Renderer *r, float x, float y, float radius,
                                   unsigned char cr, unsigned char cg, unsigned char cb,
                                   float intensity, float flicker) {
    if (!r || r->light_count >= MANTA_SDL2_MAX_LIGHTS) return -1;
    SDL2Light *l = &r->lights[r->light_count];
    l->x = x; l->y = y; l->radius = radius;
    l->r = cr; l->g = cg; l->b = cb;
    l->intensity = intensity;
    l->flicker = flicker;
    return r->light_count++;
}

void manta_sdl2_renderer_clear_lights(SDL2Renderer *r) {
    if (!r) return;
    r->light_count = 0;
}

/* ──────────────────────────────────────────────────────────────
 * FFI: ENTITIES
 * ────────────────────────────────────────────────────────────── */

int manta_sdl2_renderer_add_entity(SDL2Renderer *r, int entity_id,
                                    float x, float y, float z,
                                    unsigned char cr, unsigned char cg, unsigned char cb, unsigned char ca,
                                    int type, float size, float rotation) {
    if (!r || r->entity_count >= MANTA_SDL2_MAX_ENTITIES) return -1;

    /* Update existing entity if same ID */
    for (int i = 0; i < r->entity_count; i++) {
        if (r->entities[i].entity_id == entity_id) {
            SDL2Entity *e = &r->entities[i];
            e->x = x; e->y = y; e->z = z;
            e->r = cr; e->g = cg; e->b = cb; e->a = ca;
            e->type = type;
            e->size = size;
            e->rotation = rotation;
            return i;
        }
    }

    /* Add new entity */
    SDL2Entity *e = &r->entities[r->entity_count];
    e->entity_id = entity_id;
    e->x = x; e->y = y; e->z = z;
    e->r = cr; e->g = cg; e->b = cb; e->a = ca;
    e->type = type;
    e->size = size;
    e->rotation = rotation;
    e->is_rect = 0;
    e->rect_w = 0; e->rect_h = 0;
    return r->entity_count++;
}

int manta_sdl2_renderer_add_rect_entity(SDL2Renderer *r, int entity_id,
                                         float x, float y, float z,
                                         unsigned char cr, unsigned char cg, unsigned char cb, unsigned char ca,
                                         int type, float w, float h, float rotation) {
    int idx = manta_sdl2_renderer_add_entity(r, entity_id, x, y, z, cr, cg, cb, ca, type, 0, rotation);
    if (idx >= 0) {
        r->entities[idx].is_rect = 1;
        r->entities[idx].rect_w = w;
        r->entities[idx].rect_h = h;
    }
    return idx;
}

void manta_sdl2_renderer_remove_entity(SDL2Renderer *r, int entity_id) {
    if (!r) return;
    for (int i = 0; i < r->entity_count; i++) {
        if (r->entities[i].entity_id == entity_id) {
            /* Swap with last */
            r->entities[i] = r->entities[r->entity_count - 1];
            r->entity_count--;
            return;
        }
    }
}

void manta_sdl2_renderer_clear_entities(SDL2Renderer *r) {
    if (!r) return;
    r->entity_count = 0;
}

/* ──────────────────────────────────────────────────────────────
 * RENDERING
 * ────────────────────────────────────────────────────────────── */

static void set_sdl_color(SDL2Renderer *r, unsigned char cr, unsigned char cg, unsigned char cb, unsigned char ca) {
    float amb = r->ambient;
    SDL_SetRenderDrawColor(r->renderer,
        (unsigned char)((cr / 255.0f) * amb * 255.0f),
        (unsigned char)((cg / 255.0f) * amb * 255.0f),
        (unsigned char)((cb / 255.0f) * amb * 255.0f),
        ca);
}

static void draw_entity(SDL2Renderer *r, SDL2Entity *e) {
    /* Convert world coords to screen coords */
    float sx = (e->x - r->cam_x) * r->cam_zoom;
    float sy = (e->y - r->cam_y) * r->cam_zoom;
    float sz = e->size * r->cam_zoom;

    set_sdl_color(r, e->r, e->g, e->b, e->a);

    if (e->is_rect) {
        float rw = e->rect_w * r->cam_zoom;
        float rh = e->rect_h * r->cam_zoom;
        SDL_Rect rect = { (int)(sx - rw/2), (int)(sy - rh/2), (int)rw, (int)rh };
        SDL_RenderFillRect(r->renderer, &rect);
    } else {
        /* Draw filled circle as square for now (SDL2 doesn't have native circle draw) */
        SDL_Rect rect = { (int)(sx - sz), (int)(sy - sz), (int)(sz * 2), (int)(sz * 2) };
        SDL_RenderFillRect(r->renderer, &rect);
    }
}

static void draw_light(SDL2Renderer *r, SDL2Light *l) {
    float sx = (l->x - r->cam_x) * r->cam_zoom;
    float sy = (l->y - r->cam_y) * r->cam_zoom;
    float sr = l->radius * r->cam_zoom;

    SDL_Rect rect = { (int)(sx - sr), (int)(sy - sr), (int)(sr * 2), (int)(sr * 2) };
    SDL_SetRenderDrawColor(r->renderer,
        (unsigned char)((l->r / 255.0f) * l->intensity * 255.0f),
        (unsigned char)((l->g / 255.0f) * l->intensity * 255.0f),
        (unsigned char)((l->b / 255.0f) * l->intensity * 255.0f),
        (unsigned char)(0.15f * 255.0f));
    SDL_RenderFillRect(r->renderer, &rect);
}

/* ──────────────────────────────────────────────────────────────
 * FFI: RENDER / PRESENT
 * ────────────────────────────────────────────────────────────── */

void manta_sdl2_renderer_render(SDL2Renderer *r) {
    if (!r || !r->renderer) return;

    /* Clear */
    SDL_SetRenderDrawColor(r->renderer, r->bg_r, r->bg_g, r->bg_b, 255);
    SDL_RenderClear(r->renderer);

    /* Draw lights (subtle glow) */
    for (int i = 0; i < r->light_count; i++) {
        draw_light(r, &r->lights[i]);
    }

    /* Draw entities sorted by z */
    /* Simple bubble sort by z (fine for <4096 entities) */
    for (int i = 0; i < r->entity_count - 1; i++) {
        for (int j = 0; j < r->entity_count - i - 1; j++) {
            if (r->entities[j].z > r->entities[j+1].z) {
                SDL2Entity tmp = r->entities[j];
                r->entities[j] = r->entities[j+1];
                r->entities[j+1] = tmp;
            }
        }
    }

    for (int i = 0; i < r->entity_count; i++) {
        draw_entity(r, &r->entities[i]);
    }
}

void manta_sdl2_renderer_present(SDL2Renderer *r) {
    if (!r || !r->renderer) return;
    SDL_RenderPresent(r->renderer);
    r->frame_count++;

    /* Check for quit events */
    SDL_Event evt;
    while (SDL_PollEvent(&evt)) {
        if (evt.type == SDL_QUIT) {
            r->running = 0;
        }
        if (evt.type == SDL_KEYDOWN && evt.key.keysym.sym == SDLK_ESCAPE) {
            r->running = 0;
        }
    }
}

int manta_sdl2_renderer_is_running(SDL2Renderer *r) {
    return r ? r->running : 0;
}

/* ──────────────────────────────────────────────────────────────
 * FFI: STATS
 * ────────────────────────────────────────────────────────────── */

int manta_sdl2_renderer_get_entity_count(SDL2Renderer *r) {
    return r ? r->entity_count : 0;
}

int manta_sdl2_renderer_get_light_count(SDL2Renderer *r) {
    return r ? r->light_count : 0;
}

int manta_sdl2_renderer_get_frame_count(SDL2Renderer *r) {
    return r ? r->frame_count : 0;
}

void manta_sdl2_renderer_get_viewport(SDL2Renderer *r, float *x, float *y, float *w, float *h, float *zoom) {
    if (!r) return;
    if (x) *x = r->cam_x;
    if (y) *y = r->cam_y;
    if (w) *w = r->width / r->cam_zoom;
    if (h) *h = r->height / r->cam_zoom;
    if (zoom) *zoom = r->cam_zoom;
}
