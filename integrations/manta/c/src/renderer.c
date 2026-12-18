/*
 * MANTA Topological Renderer — C core
 *
 * Instead of pixel rasterization, renders the perception topology:
 * - Entities → ASCII characters positioned in space
 * - Connections → lines between entities
 * - Spatial hash → adjacency visualization
 * - Output: ASCII perception map for the undisclosed proprietary model cognitive pipeline
 *
 * This matches how the undisclosed proprietary model "sees" — not as pixels, but as
 * connected entities in a relational graph.
 */

#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>

#define MANTA_MAX_ENTITIES 2048
#define MANTA_MAX_LIGHTS 8
#define MANTA_ASCII_BUF_SIZE (160 * 60 + 60)  /* max 160w x 60h + newlines + NUL */

/* ── Vec3 ── */
typedef struct { float x, y, z; } Vec3;
static Vec3 v3(float x, float y, float z) { Vec3 v = {x,y,z}; return v; }

/* ── Color ── */
typedef struct { uint8_t r, g, b, a; } Color;

/* ── Entity (for topological rendering) ── */
typedef struct {
    int id;
    float x, y, z;       /* position (normalized 0-1) */
    char glyph;          /* visual representation */
    uint8_t r, g, b;     /* color */
    int entity_type;     /* 0=agent, 1=wall, 2=item, 3=particle */
} TopEntity;

/* ── Framebuffer ── */
typedef struct {
    int width, height;
    Color *pixels;
    float *zbuffer;
} Framebuffer;

static Framebuffer *fb_new(int w, int h) {
    if (w <= 0 || h <= 0) return NULL;
    Framebuffer *f = calloc(1, sizeof(Framebuffer));
    if (!f) return NULL;
    f->width = w; f->height = h;
    f->pixels = calloc(w * h, sizeof(Color));
    if (!f->pixels) { free(f); return NULL; }
    f->zbuffer = malloc(w * h * sizeof(float));
    if (!f->zbuffer) { free(f->pixels); free(f); return NULL; }
    for (int i = 0; i < w * h; i++) f->zbuffer[i] = 1.0f;
    return f;
}

static void fb_clear(Framebuffer *f, Color c) {
    if (!f || !f->pixels || !f->zbuffer) return;
    const int n = f->width * f->height;
    for (int i = 0; i < n; i++) f->pixels[i] = c;
    for (int i = 0; i < n; i++) f->zbuffer[i] = 1.0f;
}

static void fb_set(Framebuffer *f, int x, int y, Color c, float z) {
    if (!f || !f->pixels || !f->zbuffer) return;
    if (x < 0 || x >= f->width || y < 0 || y >= f->height) return;
    int idx = y * f->width + x;
    if (z < f->zbuffer[idx]) { f->pixels[idx] = c; f->zbuffer[idx] = z; }
}

/* ── Spatial grid for O(n) connection detection ── */
#define MANTA_GRID_SIZE 32
typedef struct { int ids[MANTA_MAX_ENTITIES]; int count; } GridCell;
static GridCell grid[MANTA_GRID_SIZE][MANTA_GRID_SIZE];

/* ── Draw line (Bresenham, for entity connections) ── */
static void draw_line(Framebuffer *f, int x0, int y0, int x1, int y1,
                       Color c, float z) {
    int dx = abs(x1 - x0), dy = abs(y1 - y0);
    int sx = x0 < x1 ? 1 : -1, sy = y0 < y1 ? 1 : -1;
    int err = dx - dy;
    while (1) {
        fb_set(f, x0, y0, c, z);
        if (x0 == x1 && y0 == y1) break;
        int e2 = 2 * err;
        if (e2 > -dy) { err -= dy; x0 += sx; }
        if (e2 < dx) { err += dx; y0 += sy; }
    }
}

/* ── Draw character on framebuffer ── */
static const char *CHAR_MAP[] = {
    /* Simple 5x7 character bitmaps for ASCII rendering */
    /* These are placeholders — just mark the glyph position */
    NULL
};

/* ── Light ── */
typedef struct {
    Vec3 pos, dir;
    float ambient, diffuse, specular;
} Light;

static Light g_lights[MANTA_MAX_LIGHTS];
static int g_nlights = 0;

/* ── Renderer handle ── */
typedef struct {
    Framebuffer *fb;
    TopEntity entities[MANTA_MAX_ENTITIES];
    int entity_count;
    /* Connection matrix: sparse adjacency */
    struct { int a, b; } connections[MANTA_MAX_ENTITIES * 4];
    int connection_count;
    /* Background color */
    uint8_t bg_r, bg_g, bg_b;
} RendererHandle;

static void _build_grid(RendererHandle *r) {
    for (int cx = 0; cx < MANTA_GRID_SIZE; cx++)
        for (int cy = 0; cy < MANTA_GRID_SIZE; cy++)
            grid[cx][cy].count = 0;
    float cell_size = 1.0f / MANTA_GRID_SIZE;
    for (int i = 0; i < r->entity_count; i++) {
        int cx = (int)(r->entities[i].x / cell_size);
        int cy = (int)(r->entities[i].y / cell_size);
        if (cx < 0) { cx = 0; }
        if (cx >= MANTA_GRID_SIZE) { cx = MANTA_GRID_SIZE - 1; }
        if (cy < 0) { cy = 0; }
        if (cy >= MANTA_GRID_SIZE) { cy = MANTA_GRID_SIZE - 1; }
        if (grid[cx][cy].count < MANTA_MAX_ENTITIES)
            grid[cx][cy].ids[grid[cx][cy].count++] = i;
    }
}

RendererHandle *manta_renderer_create(int w, int h) {
    if (w <= 0 || h <= 0) return NULL;
    RendererHandle *r = calloc(1, sizeof(RendererHandle));
    if (!r) return NULL;
    r->fb = fb_new(w, h);
    if (!r->fb) { free(r); return NULL; }
    r->bg_r = 10; r->bg_g = 10; r->bg_b = 20;
    return r;
}

void manta_renderer_clear(RendererHandle *r, uint8_t rv, uint8_t g, uint8_t b) {
    if (!r) return;
    r->entity_count = 0;
    r->connection_count = 0;
    r->bg_r = rv; r->bg_g = g; r->bg_b = b;
    fb_clear(r->fb, (Color){rv, g, b, 255});
}

/* ── Add an entity to the scene ── */
int manta_renderer_add_entity(RendererHandle *r, int id, float x, float y, float z,
                               char glyph, uint8_t cr, uint8_t cg, uint8_t cb, int type) {
    if (!r || r->entity_count >= MANTA_MAX_ENTITIES) return -1;
    TopEntity *e = &r->entities[r->entity_count];
    e->id = id; e->x = x; e->y = y; e->z = z;
    e->glyph = glyph;
    e->r = cr; e->g = cg; e->b = cb;
    e->entity_type = type;
    return r->entity_count++;
}

/* ── Add a connection between two entities ── */
void manta_renderer_add_connection(RendererHandle *r, int ea, int eb) {
    if (!r || r->connection_count >= MANTA_MAX_ENTITIES * 4) return;
    r->connections[r->connection_count].a = ea;
    r->connections[r->connection_count].b = eb;
    r->connection_count++;
}

/* ── Auto-detect spatial connections using grid (O(n) instead of O(n²)) ── */
void manta_renderer_detect_connections(RendererHandle *r, float threshold) {
    if (!r) return;
    r->connection_count = 0;
    float thresh2 = threshold * threshold;
    _build_grid(r);

    /* For each entity, check its cell and 8 neighbors */
    float cell_size = 1.0f / MANTA_GRID_SIZE;
    int max_conn = MANTA_MAX_ENTITIES * 4;

    for (int i = 0; i < r->entity_count; i++) {
        int cx = (int)(r->entities[i].x / cell_size);
        int cy = (int)(r->entities[i].y / cell_size);
        if (cx < 0) { cx = 0; } else if (cx >= MANTA_GRID_SIZE) { cx = MANTA_GRID_SIZE - 1; }
        if (cy < 0) { cy = 0; } else if (cy >= MANTA_GRID_SIZE) { cy = MANTA_GRID_SIZE - 1; }

        for (int dx = -1; dx <= 1; dx++) {
            for (int dy = -1; dy <= 1; dy++) {
                int ncx = cx + dx, ncy = cy + dy;
                if (ncx < 0 || ncx >= MANTA_GRID_SIZE || ncy < 0 || ncy >= MANTA_GRID_SIZE)
                    continue;
                for (int k = 0; k < grid[ncx][ncy].count; k++) {
                    int j = grid[ncx][ncy].ids[k];
                    if (j <= i) continue;  /* skip self and already-checked pairs */

                    float ddx = r->entities[i].x - r->entities[j].x;
                    float ddy = r->entities[i].y - r->entities[j].y;
                    float ddz = r->entities[i].z - r->entities[j].z;
                    if (ddx*ddx + ddy*ddy + ddz*ddz < thresh2) {
                        /* Check for duplicate */
                        int dup = 0;
                        for (int m = 0; m < r->connection_count; m++) {
                            if (r->connections[m].a == i && r->connections[m].b == j) {
                                dup = 1; break;
                            }
                        }
                        if (!dup && r->connection_count < max_conn) {
                            r->connections[r->connection_count].a = i;
                            r->connections[r->connection_count].b = j;
                            r->connection_count++;
                        }
                    }
                }
            }
        }
    }
}

/* ── Topological render: entities + connections → ASCII ── */
/* Returns pointer to static buffer — caller must copy before next call. */
/* This is safe because Julia/PyCall forces single-threaded operation. */
char *manta_renderer_to_ascii(RendererHandle *r, int *out_len) {
    static char buf[MANTA_ASCII_BUF_SIZE];
    if (!out_len) return NULL;
    buf[0] = '\0';
    *out_len = 0;
    if (!r || !r->fb) return buf;

    int fw = r->fb->width, fh = r->fb->height;
    fb_clear(r->fb, (Color){r->bg_r, r->bg_g, r->bg_b, 255});

    /* Phase 1: Draw connections (lines between entities) */
    for (int i = 0; i < r->connection_count; i++) {
        int a = r->connections[i].a;
        int b = r->connections[i].b;
        if (a < 0 || a >= r->entity_count || b < 0 || b >= r->entity_count) continue;
        TopEntity *ea = &r->entities[a];
        TopEntity *eb = &r->entities[b];
        int x0 = (int)(ea->x * (fw - 1));
        int y0 = (int)(ea->y * (fh - 1));
        int x1 = (int)(eb->x * (fw - 1));
        int y1 = (int)(eb->y * (fh - 1));
        /* Dim connection color (average of entities, halved) */
        Color conn_c;
        conn_c.r = (ea->r + eb->r) / 4;
        conn_c.g = (ea->g + eb->g) / 4;
        conn_c.b = (ea->b + eb->b) / 4;
        conn_c.a = 255;
        draw_line(r->fb, x0, y0, x1, y1, conn_c, 0.5f);
    }

    /* Phase 2: Place entity glyphs */
    for (int i = 0; i < r->entity_count; i++) {
        TopEntity *e = &r->entities[i];
        /* Clamp to [0,1] to prevent NaN/Inf → UB in int conversion */
        float ex = e->x, ey = e->y;
        if (ex != ex || ex + 1.0f == ex) { ex = 0.5f; }  /* NaN or Inf */
        if (ey != ey || ey + 1.0f == ey) { ey = 0.5f; }
        if (ex < 0.0f) { ex = 0.0f; } else if (ex > 1.0f) { ex = 1.0f; }
        if (ey < 0.0f) { ey = 0.0f; } else if (ey > 1.0f) { ey = 1.0f; }
        int sx = (int)(ex * (fw - 1));
        int sy = (int)(ey * (fh - 1));
        if (sx >= 0 && sx < fw && sy >= 0 && sy < fh) {
            fb_set(r->fb, sx, sy, (Color){e->r, e->g, e->b, 255}, 0.1f);
        }
    }

    /* Phase 3: Convert to ASCII */
    int ow = fw / 2, oh = fh / 2;
    static const char *SHADE = " .:-=+*#@";
    int pos = 0;
    for (int y = 0; y < oh && pos < MANTA_ASCII_BUF_SIZE - 2; y++) {
        for (int x = 0; x < ow && pos < MANTA_ASCII_BUF_SIZE - 2; x++) {
            float sum = 0; int n = 0;
            for (int dy = 0; dy < 2; dy++) {
                for (int dx = 0; dx < 2; dx++) {
                    int px = x*2+dx, py = y*2+dy;
                    if (px < fw && py < fh) {
                        Color c = r->fb->pixels[py * fw + px];
                        sum += (c.r*0.299f + c.g*0.587f + c.b*0.114f) / 255.0f;
                        n++;
                    }
                }
            }
            float lum = n > 0 ? sum / n : 0;
            int idx = (int)(lum * 8.0f);
            if (idx < 0) idx = 0;
            if (idx > 8) idx = 8;
            buf[pos++] = SHADE[idx];
        }
        buf[pos++] = '\n';
    }
    buf[pos] = '\0';
    *out_len = pos;
    return buf;
}

void manta_renderer_free(RendererHandle *r) {
    if (!r) return;
    if (r->fb) {
        if (r->fb->pixels) { free(r->fb->pixels); r->fb->pixels = NULL; }
        if (r->fb->zbuffer) { free(r->fb->zbuffer); r->fb->zbuffer = NULL; }
        free(r->fb); r->fb = NULL;
    }
    free(r);
}
