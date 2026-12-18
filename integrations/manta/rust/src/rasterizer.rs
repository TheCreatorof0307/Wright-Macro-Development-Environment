// MANTA RAY — Software Rasterizer (Rust, CPU-only)
//
// Full triangle rasterizer with:
// - Perspective projection
// - Z-buffer depth testing
// - Flat and Gouraud shading
// - Backface culling
// - Perspective-correct interpolation
//
// FFI interface for Python via ctypes.

use std::ptr;

// ──────────────────────────────────────────────────────────────
// VECTOR MATH
// ──────────────────────────────────────────────────────────────

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Vec3 {
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

impl Vec3 {
    #[inline]
    pub fn new(x: f32, y: f32, z: f32) -> Self {
        Vec3 { x, y, z }
    }

    #[inline]
    pub fn dot(&self, other: &Vec3) -> f32 {
        self.x * other.x + self.y * other.y + self.z * other.z
    }

    #[inline]
    pub fn cross(&self, other: &Vec3) -> Vec3 {
        Vec3 {
            x: self.y * other.z - self.z * other.y,
            y: self.z * other.x - self.x * other.z,
            z: self.x * other.y - self.y * other.x,
        }
    }

    #[inline]
    pub fn length(&self) -> f32 {
        self.dot(self).sqrt()
    }

    #[inline]
    pub fn normalized(&self) -> Vec3 {
        let l = self.length();
        if l > 1e-8 {
            Vec3 { x: self.x / l, y: self.y / l, z: self.z / l }
        } else {
            Vec3::new(0.0, 0.0, 1.0)
        }
    }
}

// ──────────────────────────────────────────────────────────────
// VERTEX
// ──────────────────────────────────────────────────────────────

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Vertex {
    pub x: f32, pub y: f32, pub z: f32, pub w: f32,
    pub nx: f32, pub ny: f32, pub nz: f32,
    pub u: f32, pub v: f32,
    pub r: f32, pub g: f32, pub b: f32,
}

impl Vertex {
    pub fn new(x: f32, y: f32, z: f32) -> Self {
        Vertex {
            x, y, z, w: 1.0,
            nx: 0.0, ny: 0.0, nz: 1.0,
            u: 0.0, v: 0.0,
            r: 1.0, g: 1.0, b: 1.0,
        }
    }

    pub fn with_color(mut self, r: f32, g: f32, b: f32) -> Self {
        self.r = r; self.g = g; self.b = b;
        self
    }

    pub fn with_normal(mut self, nx: f32, ny: f32, nz: f32) -> Self {
        self.nx = nx; self.ny = ny; self.nz = nz;
        self
    }
}

// ──────────────────────────────────────────────────────────────
// FRAME BUFFER
// ──────────────────────────────────────────────────────────────

#[repr(C)]
pub struct FrameBuffer {
    pub width: usize,
    pub height: usize,
    pub pixels: *mut u8,      // RGB flat: [R,G,B, R,G,B, ...]
    pub depth: *mut f32,      // Z-buffer
}

impl FrameBuffer {
    pub fn new(width: usize, height: usize) -> Self {
        let pixel_count = width * height;
        let pixels = vec![0u8; pixel_count * 3].leak().as_mut_ptr();
        let depth = (0..pixel_count).map(|_| 1.0f32).collect::<Vec<f32>>().leak().as_mut_ptr();
        FrameBuffer { width, height, pixels, depth }
    }

    pub fn clear(&mut self, r: u8, g: u8, b: u8) {
        unsafe {
            for i in 0..(self.width * self.height) {
                let p = self.pixels.add(i * 3);
                *p = r;
                *p.add(1) = g;
                *p.add(2) = b;
                self.depth.add(i).write(1.0);
            }
        }
    }

    #[inline]
    pub fn set_pixel(&mut self, x: usize, y: usize, depth: f32, r: u8, g: u8, b: u8) {
        if x >= self.width || y >= self.height { return; }
        let idx = y * self.width + x;
        unsafe {
            if depth < *self.depth.add(idx) {
                self.depth.add(idx).write(depth);
                let p = self.pixels.add(idx * 3);
                *p = r;
                *p.add(1) = g;
                *p.add(2) = b;
            }
        }
    }

    pub fn get_pixel(&self, x: usize, y: usize) -> (u8, u8, u8) {
        if x >= self.width || y >= self.height { return (0, 0, 0); }
        let idx = (y * self.width + x) * 3;
        unsafe {
            (*self.pixels.add(idx),
             *self.pixels.add(idx + 1),
             *self.pixels.add(idx + 2))
        }
    }
}

impl Drop for FrameBuffer {
    fn drop(&mut self) {
        unsafe {
            drop(Vec::from_raw_parts(self.pixels, self.width * self.height * 3, self.width * self.height * 3));
            drop(Vec::from_raw_parts(self.depth as *mut u8, self.width * self.height * 4, self.width * self.height * 4) as Vec<u8>);
        }
    }
}

// ──────────────────────────────────────────────────────────────
// RASTERIZER
// ──────────────────────────────────────────────────────────────

pub struct Rasterizer {
    pub fb: FrameBuffer,
    pub light_dir: Vec3,
    pub ambient: f32,
    pub fov: f32,
    pub tris_rendered: usize,
    pub tris_culled: usize,
}

impl Rasterizer {
    pub fn new(width: usize, height: usize) -> Self {
        Rasterizer {
            fb: FrameBuffer::new(width, height),
            light_dir: Vec3::new(0.5, 0.7, 0.3).normalized(),
            ambient: 0.15,
            fov: std::f32::consts::FRAC_PI_3,  // 60 degrees
            tris_rendered: 0,
            tris_culled: 0,
        }
    }

    pub fn clear(&mut self, r: u8, g: u8, b: u8) {
        self.fb.clear(r, g, b);
        self.tris_rendered = 0;
        self.tris_culled = 0;
    }

    #[inline]
    fn project(&self, vx: f32, vy: f32, vz: f32) -> (f32, f32, f32) {
        let vz = if vz <= 0.1 { 0.1 } else { vz };
        let aspect = self.fb.width as f32 / self.fb.height as f32;
        let f = 1.0 / (self.fov / 2.0).tan();
        let sx = (vx * f / aspect / vz + 1.0) * self.fb.width as f32 / 2.0;
        let sy = (1.0 - vy * f / vz) * self.fb.height as f32 / 2.0;
        let sz = vz / 100.0;  // Normalized depth
        (sx, sy, sz)
    }

    #[inline]
    fn backface_cull(&self, x0: f32, y0: f32, x1: f32, y1: f32, x2: f32, y2: f32) -> bool {
        (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0) >= 0.0
    }

    #[inline]
    fn edge(x0: f32, y0: f32, x1: f32, y1: f32, x2: f32, y2: f32) -> f32 {
        (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0)
    }

    pub fn draw_triangle(&mut self, v0: &Vertex, v1: &Vertex, v2: &Vertex, mode: u32) {
        // mode: 0 = flat, 1 = gouraud

        let (sx0, sy0, sz0) = self.project(v0.x, v0.y, v0.z);
        let (sx1, sy1, sz1) = self.project(v1.x, v1.y, v1.z);
        let (sx2, sy2, sz2) = self.project(v2.x, v2.y, v2.z);

        // Backface cull
        if self.backface_cull(sx0, sy0, sx1, sy1, sx2, sy2) {
            self.tris_culled += 1;
            return;
        }

        let min_x = (0.0_f32.max(sx0.min(sx1).min(sx2))) as usize;
        let max_x = ((self.fb.width as isize - 1) as f32).min(sx0.max(sx1).max(sx2)) as usize;
        let min_y = (0.0_f32.max(sy0.min(sy1).min(sy2))) as usize;
        let max_y = ((self.fb.height as isize - 1) as f32).min(sy0.max(sy1).max(sy2)) as usize;

        let area = Self::edge(sx0, sy0, sx1, sy1, sx2, sy2);
        if area.abs() < 0.5 { return; }
        let inv_area = 1.0 / area;

        for y in min_y..=max_y {
            for x in min_x..=max_x {
                let xf = x as f32;
                let yf = y as f32;

                let w0 = Self::edge(sx1, sy1, sx2, sy2, xf, yf) * inv_area;
                let w1 = Self::edge(sx2, sy2, sx0, sy0, xf, yf) * inv_area;
                let w2 = Self::edge(sx0, sy0, sx1, sy1, xf, yf) * inv_area;

                if w0 < 0.0 || w1 < 0.0 || w2 < 0.0 { continue; }

                // Perspective-correct depth
                let z0 = sz0 / v0.w;
                let z1 = sz1 / v1.w;
                let z2 = sz2 / v2.w;
                let depth = w0 * z0 + w1 * z1 + w2 * z2;

                let (r, g, b) = if mode == 1 {
                    // Gouraud: interpolate normals, then shade
                    let nx = w0 * v0.nx + w1 * v1.nx + w2 * v2.nx;
                    let ny = w0 * v0.ny + w1 * v1.ny + w2 * v2.ny;
                    let nz = w0 * v0.nz + w1 * v1.nz + w2 * v2.nz;
                    let nl = (nx * nx + ny * ny + nz * nz).sqrt();
                    let (nx, ny, nz) = if nl > 0.0 { (nx/nl, ny/nl, nz/nl) } else { (nx, ny, nz) };
                    let diff = (nx * self.light_dir.x + ny * self.light_dir.y + nz * self.light_dir.z).max(0.0);
                    let li = self.ambient + diff * (1.0 - self.ambient);
                    let cr = ((w0 * v0.r + w1 * v1.r + w2 * v2.r) * li * 255.0) as u8;
                    let cg = ((w0 * v0.g + w1 * v1.g + w2 * v2.g) * li * 255.0) as u8;
                    let cb = ((w0 * v0.b + w1 * v1.b + w2 * v2.b) * li * 255.0) as u8;
                    (cr, cg, cb)
                } else {
                    // Flat shading
                    ((v0.r * 255.0) as u8, (v0.g * 255.0) as u8, (v0.b * 255.0) as u8)
                };

                self.fb.set_pixel(x, y, depth, r, g, b);
            }
        }

        self.tris_rendered += 1;
    }
}

// ──────────────────────────────────────────────────────────────
// FFI INTERFACE
// ──────────────────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn manta_rasterizer_new(width: usize, height: usize) -> *mut Rasterizer {
    Box::into_raw(Box::new(Rasterizer::new(width, height)))
}

#[no_mangle]
pub extern "C" fn manta_rasterizer_free(rast: *mut Rasterizer) {
    if rast.is_null() { return; }
    unsafe { drop(Box::from_raw(rast)); }
}

#[no_mangle]
pub extern "C" fn manta_rasterizer_clear(rast: *mut Rasterizer, r: u8, g: u8, b: u8) {
    if rast.is_null() { return; }
    unsafe { (*rast).clear(r, g, b); }
}

#[no_mangle]
pub extern "C" fn manta_rasterizer_draw_tri(
    rast: *mut Rasterizer,
    v0: *const Vertex, v1: *const Vertex, v2: *const Vertex,
    mode: u32,
) {
    if rast.is_null() || v0.is_null() || v1.is_null() || v2.is_null() { return; }
    unsafe {
        (*rast).draw_triangle(&*v0, &*v1, &*v2, mode);
    }
}

#[no_mangle]
pub extern "C" fn manta_rasterizer_get_pixel(
    rast: *const Rasterizer,
    x: usize, y: usize,
    r: *mut u8, g: *mut u8, b: *mut u8,
) {
    if rast.is_null() || r.is_null() || g.is_null() || b.is_null() { return; }
    unsafe {
        let (pr, pg, pb) = (*rast).fb.get_pixel(x, y);
        *r = pr; *g = pg; *b = pb;
    }
}

#[no_mangle]
pub extern "C" fn manta_rasterizer_to_ascii(
    rast: *const Rasterizer,
    out_len: *mut usize,
    resolution: usize,
) -> *mut libc::c_char {
    if rast.is_null() || out_len.is_null() { return ptr::null_mut(); }
    let rast = unsafe { &*rast };
    let shade = b" .:-=+*#@";

    // First pass: compute total length
    let mut total_len: usize = 0;
    for y in (0..rast.fb.height).step_by(resolution) {
        let line_len = rast.fb.width.div_ceil(resolution);
        total_len += line_len + 1; // +1 for newline
    }

    let buf = unsafe { libc::malloc(total_len + 1) as *mut libc::c_char };
    if buf.is_null() { return ptr::null_mut(); }

    let mut pos = 0;
    let mut first = true;
    for y in (0..rast.fb.height).step_by(resolution) {
        if !first {
            unsafe { *buf.add(pos) = b'\n' as libc::c_char; }
            pos += 1;
        }
        first = false;
        for x in (0..rast.fb.width).step_by(resolution) {
            let (r, g, b) = rast.fb.get_pixel(x, y);
            let lum = (0.299 * r as f32 + 0.587 * g as f32 + 0.114 * b as f32) / 255.0;
            let idx = (lum * (shade.len() as f32 - 1.0)) as usize;
            unsafe { *buf.add(pos) = shade[idx.min(shade.len() - 1)] as libc::c_char; }
            pos += 1;
        }
    }
    unsafe { *buf.add(pos) = 0; }
    unsafe { *out_len = pos; }
    buf
}

#[no_mangle]
pub extern "C" fn manta_rasterizer_stats(
    rast: *const Rasterizer,
    rendered: *mut usize,
    culled: *mut usize,
) {
    if rast.is_null() || rendered.is_null() || culled.is_null() { return; }
    unsafe {
        *rendered = (*rast).tris_rendered;
        *culled = (*rast).tris_culled;
    }
}


// ──────────────────────────────────────────────────────────────
// BATCH SCENE RASTERIZER — Wright CAD / Intelligent World Modelling
// ──────────────────────────────────────────────────────────────

#[inline]
fn scene_edge(ax: f32, ay: f32, bx: f32, by: f32, cx: f32, cy: f32) -> f32 {
    (bx - ax) * (cy - ay) - (by - ay) * (cx - ax)
}

#[inline]
fn scene_transform_point(
    v: [f32; 3],
    center: [f32; 3],
    scale: f32,
    yaw_cos: f32,
    yaw_sin: f32,
    pitch_cos: f32,
    pitch_sin: f32,
) -> [f32; 3] {
    let nx = (v[0] - center[0]) * scale;
    let ny = (v[1] - center[1]) * scale;
    let nz = (v[2] - center[2]) * scale;
    let x1 = nx * yaw_cos + nz * yaw_sin;
    let z1 = -nx * yaw_sin + nz * yaw_cos;
    let y2 = ny * pitch_cos - z1 * pitch_sin;
    let z2 = ny * pitch_sin + z1 * pitch_cos;
    [x1, y2, z2]
}

#[inline]
fn scene_rotate_normal(
    n: [f32; 3],
    yaw_cos: f32,
    yaw_sin: f32,
    pitch_cos: f32,
    pitch_sin: f32,
) -> [f32; 3] {
    let x1 = n[0] * yaw_cos + n[2] * yaw_sin;
    let z1 = -n[0] * yaw_sin + n[2] * yaw_cos;
    let y2 = n[1] * pitch_cos - z1 * pitch_sin;
    let z2 = n[1] * pitch_sin + z1 * pitch_cos;
    [x1, y2, z2]
}

/// Batch-render a colored triangle soup into a top-down RGBA8 image.
///
/// Used by Wright MDE CAD as the Manta CPU z-buffer rasterizer. The mesh is
/// supplied as `triangle_count * 9` world-space f32 coordinates and
/// `triangle_count * 3` RGB bytes. `center`/`scale` normalize the mesh around
/// the camera target; yaw/pitch/zoom/pan/orthographic mirror the native
/// viewport camera. Untouched pixels are transparent (alpha 0) so reference
/// planes and HUD overlays can be composited underneath/over the mesh.
#[no_mangle]
pub extern "C" fn manta_rasterizer_render_mesh(
    width: usize,
    height: usize,
    positions: *const f32,
    tri_colors: *const u8,
    triangle_count: usize,
    center_x: f32,
    center_y: f32,
    center_z: f32,
    scale: f32,
    yaw_deg: f32,
    pitch_deg: f32,
    zoom: f32,
    pan_x: f32,
    pan_y: f32,
    orthographic: u32,
    out_rgba: *mut u8,
    out_len: usize,
) -> i32 {
    const ERR_ARGS: i32 = -1;
    const ERR_BUFFER: i32 = -2;
    const MAX_DIM: usize = 8192;
    const MAX_TRIS: usize = 200_000;

    if width == 0 || height == 0 || width > MAX_DIM || height > MAX_DIM {
        return ERR_ARGS;
    }
    let pixel_count = match width.checked_mul(height) {
        Some(v) => v,
        None => return ERR_ARGS,
    };
    let out_bytes = match pixel_count.checked_mul(4) {
        Some(v) => v,
        None => return ERR_ARGS,
    };
    if out_rgba.is_null() {
        return ERR_ARGS;
    }
    if out_len < out_bytes {
        return ERR_BUFFER;
    }
    if triangle_count > MAX_TRIS {
        return ERR_ARGS;
    }
    if !center_x.is_finite()
        || !center_y.is_finite()
        || !center_z.is_finite()
        || !scale.is_finite()
        || scale <= 0.0
        || !yaw_deg.is_finite()
        || !pitch_deg.is_finite()
        || !zoom.is_finite()
        || zoom <= 0.0
        || !pan_x.is_finite()
        || !pan_y.is_finite()
    {
        return ERR_ARGS;
    }
    if triangle_count > 0 && (positions.is_null() || tri_colors.is_null()) {
        return ERR_ARGS;
    }

    unsafe {
        std::ptr::write_bytes(out_rgba, 0, out_bytes);
    }
    if triangle_count == 0 {
        return 0;
    }

    let out = unsafe { std::slice::from_raw_parts_mut(out_rgba, out_bytes) };
    let pos = unsafe { std::slice::from_raw_parts(positions, triangle_count * 9) };
    let cols = unsafe { std::slice::from_raw_parts(tri_colors, triangle_count * 3) };

    let yaw = yaw_deg.to_radians();
    let pitch = pitch_deg.to_radians();
    let (yaw_sin, yaw_cos) = yaw.sin_cos();
    let (pitch_sin, pitch_cos) = pitch.sin_cos();
    let center = [center_x, center_y, center_z];

    let view_scale = (width.min(height) as f32) * 0.36 * zoom;
    let focal = 3.6_f32;
    let cx_screen = width as f32 * 0.5 + pan_x;
    let cy_screen = height as f32 * 0.5 + pan_y;

    let key_len = (0.45_f32 * 0.45 + 0.72 * 0.72 + 0.53 * 0.53).sqrt();
    let key = [0.45 / key_len, 0.72 / key_len, 0.53 / key_len];
    let fill_len = (0.55_f32 * 0.55 + 0.25 * 0.25 + 0.79 * 0.79).sqrt();
    let fill = [-0.55 / fill_len, -0.25 / fill_len, 0.79 / fill_len];

    let mut zbuf = vec![f32::INFINITY; pixel_count];
    let width_i32 = width as i32;
    let height_i32 = height as i32;

    for ti in 0..triangle_count {
        let p = ti * 9;
        let a = [pos[p], pos[p + 1], pos[p + 2]];
        let b = [pos[p + 3], pos[p + 4], pos[p + 5]];
        let c = [pos[p + 6], pos[p + 7], pos[p + 8]];
        if !a.iter().chain(b.iter()).chain(c.iter()).all(|v| v.is_finite()) {
            continue;
        }
        // Duplicate vertices project to zero screen area and can never rasterize.
        if a == b || b == c || c == a {
            continue;
        }

        let ab = [b[0] - a[0], b[1] - a[1], b[2] - a[2]];
        let ac = [c[0] - a[0], c[1] - a[1], c[2] - a[2]];
        let nw = [
            ab[1] * ac[2] - ab[2] * ac[1],
            ab[2] * ac[0] - ab[0] * ac[2],
            ab[0] * ac[1] - ab[1] * ac[0],
        ];
        let nlen = (nw[0] * nw[0] + nw[1] * nw[1] + nw[2] * nw[2]).sqrt();
        if !nlen.is_finite() {
            continue;
        }
        let n_cam = if nlen > 1e-12 {
            let r = scene_rotate_normal(
                [nw[0] / nlen, nw[1] / nlen, nw[2] / nlen],
                yaw_cos,
                yaw_sin,
                pitch_cos,
                pitch_sin,
            );
            let rlen = (r[0] * r[0] + r[1] * r[1] + r[2] * r[2]).sqrt();
            if rlen > 1e-12 {
                [r[0] / rlen, r[1] / rlen, r[2] / rlen]
            } else {
                [0.0, 0.0, 1.0]
            }
        } else {
            [0.0, 0.0, 1.0]
        };

        let diff1 = (n_cam[0] * key[0] + n_cam[1] * key[1] + n_cam[2] * key[2]).max(0.0);
        let diff2 = (n_cam[0] * fill[0] + n_cam[1] * fill[1] + n_cam[2] * fill[2]).max(0.0);
        let rim = (1.0 - n_cam[2].clamp(0.0, 1.0)).powi(2) * 0.22;
        let back_scale = if n_cam[2] < 0.0 { 0.55_f32 } else { 1.0_f32 };
        let lum = ((0.20 + 0.62 * diff1 + 0.24 * diff2 + rim) * back_scale).clamp(0.10, 1.0);
        let shade = 0.45 + 0.75 * lum;
        let cr = (cols[ti * 3] as f32 * shade).clamp(0.0, 255.0).round() as u8;
        let cg = (cols[ti * 3 + 1] as f32 * shade).clamp(0.0, 255.0).round() as u8;
        let cb = (cols[ti * 3 + 2] as f32 * shade).clamp(0.0, 255.0).round() as u8;

        let mut screen = [(0.0_f32, 0.0_f32, 0.0_f32); 3];
        let mut finite = true;
        for (vi, world) in [a, b, c].into_iter().enumerate() {
            let rv = scene_transform_point(
                world,
                center,
                scale,
                yaw_cos,
                yaw_sin,
                pitch_cos,
                pitch_sin,
            );
            let persp = if orthographic != 0 {
                1.0
            } else {
                focal / (focal - rv[2]).max(0.35)
            };
            let sx = cx_screen + rv[0] * view_scale * persp;
            let sy = cy_screen - rv[1] * view_scale * persp;
            let depth = if orthographic != 0 {
                -rv[2]
            } else {
                -1.0 / (focal - rv[2]).max(0.35)
            };
            if !sx.is_finite() || !sy.is_finite() || !depth.is_finite() {
                finite = false;
                break;
            }
            screen[vi] = (sx, sy, depth);
        }
        if !finite {
            continue;
        }

        let (sx0, sy0, d0) = screen[0];
        let (sx1, sy1, d1) = screen[1];
        let (sx2, sy2, d2) = screen[2];
        let area = scene_edge(sx0, sy0, sx1, sy1, sx2, sy2);
        if !area.is_finite() || area.abs() < 0.5 {
            continue;
        }
        let inv_area = 1.0 / area;

        let min_x = sx0.min(sx1).min(sx2).floor() as i32;
        let max_x = sx0.max(sx1).max(sx2).ceil() as i32;
        let min_y = sy0.min(sy1).min(sy2).floor() as i32;
        let max_y = sy0.max(sy1).max(sy2).ceil() as i32;
        if max_x < 0 || max_y < 0 || min_x >= width_i32 || min_y >= height_i32 {
            continue;
        }
        let x_start = min_x.max(0) as usize;
        let x_end = max_x.min(width_i32 - 1) as usize;
        let y_start = min_y.max(0) as usize;
        let y_end = max_y.min(height_i32 - 1) as usize;
        if x_start > x_end || y_start > y_end {
            continue;
        }
        let area_positive = area > 0.0;

        // Screen-space edge derivatives for the three edge functions:
        //   w0 = edge(P1, P2, P), w1 = edge(P2, P0, P), w2 = edge(P0, P1, P)
        // Each edge is linear in pixel center (x + 0.5, y + 0.5), so evaluating
        // once at the first pixel center and stepping by constant dx/dy avoids
        // three edge evaluations per pixel.
        let dx0 = sy1 - sy2;
        let dy0 = sx2 - sx1;
        let dx1 = sy2 - sy0;
        let dy1 = sx0 - sx2;
        let dx2 = sy0 - sy1;
        let dy2 = sx1 - sx0;
        if !dx0.is_finite()
            || !dy0.is_finite()
            || !dx1.is_finite()
            || !dy1.is_finite()
            || !dx2.is_finite()
            || !dy2.is_finite()
        {
            continue;
        }
        let start_px = x_start as f32 + 0.5;
        let start_py = y_start as f32 + 0.5;
        let mut row_w0 = scene_edge(sx1, sy1, sx2, sy2, start_px, start_py);
        let mut row_w1 = scene_edge(sx2, sy2, sx0, sy0, start_px, start_py);
        let mut row_w2 = scene_edge(sx0, sy0, sx1, sy1, start_px, start_py);
        if !row_w0.is_finite() || !row_w1.is_finite() || !row_w2.is_finite() {
            continue;
        }

        // Safety: x_start..=x_end and y_start..=y_end are clipped to the
        // framebuffer, so every idx written below is < width * height.
        let out_ptr = out.as_mut_ptr();
        let zbuf_ptr = zbuf.as_mut_ptr();

        for y in y_start..=y_end {
            let mut w0 = row_w0;
            let mut w1 = row_w1;
            let mut w2 = row_w2;
            let mut idx = y * width + x_start;
            for _x in x_start..=x_end {
                let inside = if area_positive {
                    w0 >= 0.0 && w1 >= 0.0 && w2 >= 0.0
                } else {
                    w0 <= 0.0 && w1 <= 0.0 && w2 <= 0.0
                };
                if inside {
                    let depth = (w0 * d0 + w1 * d1 + w2 * d2) * inv_area;
                    unsafe {
                        let zslot = zbuf_ptr.add(idx);
                        if depth < *zslot {
                            *zslot = depth;
                            let o = idx * 4;
                            *out_ptr.add(o) = cr;
                            *out_ptr.add(o + 1) = cg;
                            *out_ptr.add(o + 2) = cb;
                            *out_ptr.add(o + 3) = 255;
                        }
                    }
                }
                w0 += dx0;
                w1 += dx1;
                w2 += dx2;
                idx += 1;
            }
            row_w0 += dy0;
            row_w1 += dy1;
            row_w2 += dy2;
        }
    }
    0
}

#[cfg(test)]
mod scene_render_tests {
    use super::*;

    #[test]
    fn batch_scene_rasterizer_renders_colored_triangle_with_alpha_mask() {
        let width = 64usize;
        let height = 64usize;
        let verts: [f32; 9] = [
            -0.8, -0.8, 0.0,
             0.8, -0.8, 0.0,
             0.0,  0.8, 0.0,
        ];
        let colors: [u8; 3] = [255, 0, 0];
        let mut out = vec![0u8; width * height * 4];
        let rc = manta_rasterizer_render_mesh(
            width,
            height,
            verts.as_ptr(),
            colors.as_ptr(),
            1,
            0.0,
            0.0,
            0.0,
            1.0,
            0.0,
            0.0,
            1.0,
            0.0,
            0.0,
            1,
            out.as_mut_ptr(),
            out.len(),
        );
        assert_eq!(rc, 0);
        let center = ((height / 2) * width + width / 2) * 4;
        assert_eq!(out[center + 3], 255, "center pixel must be opaque");
        assert!(out[center] > 0, "center pixel must carry red albedo");
        assert_eq!(out[0 * 4 + 3], 0, "corner must stay transparent");
    }

    #[test]
    fn batch_scene_rasterizer_depth_tests_and_rejects_short_buffer() {
        let width = 32usize;
        let height = 32usize;
        // Back red triangle then front blue triangle covering the same area.
        let verts: [f32; 18] = [
            -0.8, -0.8, 0.0,
             0.8, -0.8, 0.0,
             0.0,  0.8, 0.0,
            -0.8, -0.8, 1.0,
             0.8, -0.8, 1.0,
             0.0,  0.8, 1.0,
        ];
        let colors: [u8; 6] = [255, 0, 0, 0, 0, 255];
        let mut out = vec![0u8; width * height * 4];
        let rc = manta_rasterizer_render_mesh(
            width,
            height,
            verts.as_ptr(),
            colors.as_ptr(),
            2,
            0.0,
            0.0,
            0.0,
            1.0,
            0.0,
            0.0,
            1.0,
            0.0,
            0.0,
            1,
            out.as_mut_ptr(),
            out.len(),
        );
        assert_eq!(rc, 0);
        let center = ((height / 2) * width + width / 2) * 4;
        assert_eq!(out[center + 3], 255);
        assert!(out[center + 2] > out[center], "front blue triangle must win z-buffer");

        let rc = manta_rasterizer_render_mesh(
            width,
            height,
            verts.as_ptr(),
            colors.as_ptr(),
            1,
            0.0,
            0.0,
            0.0,
            1.0,
            0.0,
            0.0,
            1.0,
            0.0,
            0.0,
            1,
            out.as_mut_ptr(),
            8,
        );
        assert_eq!(rc, -2);
    }

    #[test]
    fn batch_scene_rasterizer_incremental_edge_stepping_matches_reference_coverage() {
        let width = 48usize;
        let height = 40usize;
        let colors: [u8; 3] = [200, 120, 40];
        let center = [0.1_f32, -0.2, 0.05];
        let scale = 1.15_f32;
        let yaw_deg = 25.0_f32;
        let pitch_deg = -15.0_f32;
        let zoom = 1.2_f32;
        let pan_x = 2.5_f32;
        let pan_y = -1.5_f32;
        let orthographic = 0u32;

        let yaw = yaw_deg.to_radians();
        let pitch = pitch_deg.to_radians();
        let (yaw_sin, yaw_cos) = yaw.sin_cos();
        let (pitch_sin, pitch_cos) = pitch.sin_cos();
        let view_scale = width.min(height) as f32 * 0.36 * zoom;
        let focal = 3.6_f32;
        let cx_screen = width as f32 * 0.5 + pan_x;
        let cy_screen = height as f32 * 0.5 + pan_y;
        let key_len = (0.45_f32 * 0.45 + 0.72 * 0.72 + 0.53 * 0.53).sqrt();
        let key = [0.45 / key_len, 0.72 / key_len, 0.53 / key_len];
        let fill_len = (0.55_f32 * 0.55 + 0.25 * 0.25 + 0.79 * 0.79).sqrt();
        let fill = [-0.55 / fill_len, -0.25 / fill_len, 0.79 / fill_len];

        let cases: [[f32; 9]; 2] = [
            [-0.7, -0.3, 0.2, 0.6, -0.5, 0.1, 0.1, 0.8, 0.35],
            [-0.7, -0.3, 0.2, 0.1, 0.8, 0.35, 0.6, -0.5, 0.1],
        ];

        for (case_idx, positions) in cases.iter().enumerate() {
            let a = [positions[0], positions[1], positions[2]];
            let b = [positions[3], positions[4], positions[5]];
            let c = [positions[6], positions[7], positions[8]];

            let ab = [b[0] - a[0], b[1] - a[1], b[2] - a[2]];
            let ac = [c[0] - a[0], c[1] - a[1], c[2] - a[2]];
            let nw = [
                ab[1] * ac[2] - ab[2] * ac[1],
                ab[2] * ac[0] - ab[0] * ac[2],
                ab[0] * ac[1] - ab[1] * ac[0],
            ];
            let nlen = (nw[0] * nw[0] + nw[1] * nw[1] + nw[2] * nw[2]).sqrt();
            let n_cam = if nlen > 1e-12 {
                let r = scene_rotate_normal(
                    [nw[0] / nlen, nw[1] / nlen, nw[2] / nlen],
                    yaw_cos,
                    yaw_sin,
                    pitch_cos,
                    pitch_sin,
                );
                let rlen = (r[0] * r[0] + r[1] * r[1] + r[2] * r[2]).sqrt();
                if rlen > 1e-12 {
                    [r[0] / rlen, r[1] / rlen, r[2] / rlen]
                } else {
                    [0.0, 0.0, 1.0]
                }
            } else {
                [0.0, 0.0, 1.0]
            };
            let diff1 = (n_cam[0] * key[0] + n_cam[1] * key[1] + n_cam[2] * key[2]).max(0.0);
            let diff2 = (n_cam[0] * fill[0] + n_cam[1] * fill[1] + n_cam[2] * fill[2]).max(0.0);
            let rim = (1.0 - n_cam[2].clamp(0.0, 1.0)).powi(2) * 0.22;
            let back_scale = if n_cam[2] < 0.0 { 0.55_f32 } else { 1.0_f32 };
            let lum = ((0.20 + 0.62 * diff1 + 0.24 * diff2 + rim) * back_scale).clamp(0.10, 1.0);
            let shade = 0.45 + 0.75 * lum;
            let cr = (colors[0] as f32 * shade).clamp(0.0, 255.0).round() as u8;
            let cg = (colors[1] as f32 * shade).clamp(0.0, 255.0).round() as u8;
            let cb = (colors[2] as f32 * shade).clamp(0.0, 255.0).round() as u8;

            let mut screen = [(0.0_f32, 0.0_f32, 0.0_f32); 3];
            for (vi, world) in [a, b, c].into_iter().enumerate() {
                let rv = scene_transform_point(
                    world,
                    center,
                    scale,
                    yaw_cos,
                    yaw_sin,
                    pitch_cos,
                    pitch_sin,
                );
                let persp = if orthographic != 0 {
                    1.0
                } else {
                    focal / (focal - rv[2]).max(0.35)
                };
                let sx = cx_screen + rv[0] * view_scale * persp;
                let sy = cy_screen - rv[1] * view_scale * persp;
                let depth = if orthographic != 0 {
                    -rv[2]
                } else {
                    -1.0 / (focal - rv[2]).max(0.35)
                };
                screen[vi] = (sx, sy, depth);
            }
            let (sx0, sy0, _d0) = screen[0];
            let (sx1, sy1, _d1) = screen[1];
            let (sx2, sy2, _d2) = screen[2];
            let area = scene_edge(sx0, sy0, sx1, sy1, sx2, sy2);
            assert!(area.is_finite() && area.abs() >= 0.5);
            let area_positive = area > 0.0;

            let min_x = sx0.min(sx1).min(sx2).floor() as i32;
            let max_x = sx0.max(sx1).max(sx2).ceil() as i32;
            let min_y = sy0.min(sy1).min(sy2).floor() as i32;
            let max_y = sy0.max(sy1).max(sy2).ceil() as i32;
            let x_start = min_x.max(0) as usize;
            let x_end = max_x.min(width as i32 - 1) as usize;
            let y_start = min_y.max(0) as usize;
            let y_end = max_y.min(height as i32 - 1) as usize;

            let mut out = vec![0u8; width * height * 4];
            let rc = manta_rasterizer_render_mesh(
                width,
                height,
                positions.as_ptr(),
                colors.as_ptr(),
                1,
                center[0],
                center[1],
                center[2],
                scale,
                yaw_deg,
                pitch_deg,
                zoom,
                pan_x,
                pan_y,
                orthographic,
                out.as_mut_ptr(),
                out.len(),
            );
            assert_eq!(rc, 0);

            let mut covered = 0usize;
            for y in 0..height {
                let py = y as f32 + 0.5;
                for x in 0..width {
                    let px = x as f32 + 0.5;
                    let w0 = scene_edge(sx1, sy1, sx2, sy2, px, py);
                    let w1 = scene_edge(sx2, sy2, sx0, sy0, px, py);
                    let w2 = scene_edge(sx0, sy0, sx1, sy1, px, py);
                    let inside = (if area_positive {
                        w0 >= 0.0 && w1 >= 0.0 && w2 >= 0.0
                    } else {
                        w0 <= 0.0 && w1 <= 0.0 && w2 <= 0.0
                    }) && x >= x_start
                        && x <= x_end
                        && y >= y_start
                        && y <= y_end;
                    let o = (y * width + x) * 4;
                    if inside {
                        covered += 1;
                        assert_eq!(out[o + 3], 255, "case {case_idx} pixel ({x},{y}) must be covered");
                        assert_eq!(
                            (out[o], out[o + 1], out[o + 2]),
                            (cr, cg, cb),
                            "case {case_idx} pixel ({x},{y}) color mismatch"
                        );
                    } else {
                        assert_eq!(out[o + 3], 0, "case {case_idx} pixel ({x},{y}) must be transparent");
                        assert_eq!(
                            (out[o], out[o + 1], out[o + 2]),
                            (0, 0, 0),
                            "case {case_idx} pixel ({x},{y}) must be untouched"
                        );
                    }
                }
            }
            assert!(covered > 100, "case {case_idx} must cover a meaningful area");
        }
    }
}
