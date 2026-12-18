// MANTA RAY — CPU Ray Tracer (Rust, CPU-only)
//
// Simple CPU ray tracer for 3D perception training.
// Not for pretty pictures — for the undisclosed proprietary model to learn spatial relationships,
// depth perception, occlusion, and material properties.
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
    pub fn new(x: f32, y: f32, z: f32) -> Self { Vec3 { x, y, z } }

    #[inline]
    pub fn dot(&self, o: &Vec3) -> f32 { self.x*o.x + self.y*o.y + self.z*o.z }

    #[inline]
    pub fn length(&self) -> f32 { self.dot(self).sqrt() }

    #[inline]
    pub fn normalized(&self) -> Vec3 {
        let l = self.length();
        if l > 1e-10 { Vec3 { x: self.x/l, y: self.y/l, z: self.z/l } }
        else { Vec3::new(0.0, 0.0, 1.0) }
    }

    #[inline]
    pub fn add(&self, o: &Vec3) -> Vec3 { Vec3 { x: self.x+o.x, y: self.y+o.y, z: self.z+o.z } }
    #[inline]
    pub fn sub(&self, o: &Vec3) -> Vec3 { Vec3 { x: self.x-o.x, y: self.y-o.y, z: self.z-o.z } }
    #[inline]
    pub fn scale(&self, s: f32) -> Vec3 { Vec3 { x: self.x*s, y: self.y*s, z: self.z*s } }
}

// ──────────────────────────────────────────────────────────────
// RAY
// ──────────────────────────────────────────────────────────────

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Ray {
    pub origin: Vec3,
    pub direction: Vec3,
}

// ──────────────────────────────────────────────────────────────
// HIT RECORD
// ──────────────────────────────────────────────────────────────

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HitRecord {
    pub t: f32,
    pub px: f32, pub py: f32, pub pz: f32,
    pub nx: f32, pub ny: f32, pub nz: f32,
    pub r: u8, pub g: u8, pub b: u8,
    pub material: u32, // 0=diffuse, 1=metallic
    pub object_id: u32,
}

// ──────────────────────────────────────────────────────────────
// SPHERE
// ──────────────────────────────────────────────────────────────

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sphere {
    pub cx: f32, pub cy: f32, pub cz: f32,
    pub radius: f32,
    pub r: u8, pub g: u8, pub b: u8,
    pub material: u32,
    pub object_id: u32,
}

impl Sphere {
    fn hit(&self, ray: &Ray, t_min: f32, t_max: f32) -> Option<HitRecord> {
        let oc = Vec3::new(ray.origin.x-self.cx, ray.origin.y-self.cy, ray.origin.z-self.cz);
        let a = ray.direction.dot(&ray.direction);
        let b = oc.dot(&ray.direction);
        let c = oc.dot(&oc) - self.radius * self.radius;
        let disc = b*b - a*c;
        if disc < 0.0 { return None; }
        let sqrt_disc = disc.sqrt();
        let mut t = (-b - sqrt_disc) / a;
        if t < t_min || t > t_max {
            t = (-b + sqrt_disc) / a;
            if t < t_min || t > t_max { return None; }
        }
        let px = ray.origin.x + ray.direction.x * t;
        let py = ray.origin.y + ray.direction.y * t;
        let pz = ray.origin.z + ray.direction.z * t;
        let inv_r = 1.0 / self.radius;
        let nx = (px - self.cx) * inv_r;
        let ny = (py - self.cy) * inv_r;
        let nz = (pz - self.cz) * inv_r;
        Some(HitRecord {
            t, px, py, pz, nx, ny, nz,
            r: self.r, g: self.g, b: self.b,
            material: self.material,
            object_id: self.object_id,
        })
    }
}

// ──────────────────────────────────────────────────────────────
// PLANE
// ──────────────────────────────────────────────────────────────

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Plane {
    pub px: f32, pub py: f32, pub pz: f32,
    pub nx: f32, pub ny: f32, pub nz: f32,
    pub r: u8, pub g: u8, pub b: u8,
    pub material: u32,
    pub object_id: u32,
}

impl Plane {
    fn hit(&self, ray: &Ray, t_min: f32, t_max: f32) -> Option<HitRecord> {
        let denom = self.nx*ray.direction.x + self.ny*ray.direction.y + self.nz*ray.direction.z;
        if denom.abs() < 1e-10 { return None; }
        let t = ((self.px - ray.origin.x)*self.nx + (self.py - ray.origin.y)*self.ny + (self.pz - ray.origin.z)*self.nz) / denom;
        if t < t_min || t > t_max { return None; }
        let px = ray.origin.x + ray.direction.x * t;
        let py = ray.origin.y + ray.direction.y * t;
        let pz = ray.origin.z + ray.direction.z * t;
        // Checkerboard
        let checker = if ((px as i32) + (pz as i32)) % 2 == 0 { 1.0 } else { 0.7 };
        Some(HitRecord {
            t, px, py, pz,
            nx: self.nx, ny: self.ny, nz: self.nz,
            r: ((self.r as f32) * checker) as u8,
            g: ((self.g as f32) * checker) as u8,
            b: ((self.b as f32) * checker) as u8,
            material: self.material,
            object_id: self.object_id,
        })
    }
}

// ──────────────────────────────────────────────────────────────
// LIGHT
// ──────────────────────────────────────────────────────────────

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Light {
    pub px: f32, pub py: f32, pub pz: f32,
    pub r: u8, pub g: u8, pub b: u8,
    pub intensity: f32,
}

// ──────────────────────────────────────────────────────────────
// RAY TRACER
// ──────────────────────────────────────────────────────────────

const MAX_SPHERES: usize = 256;
const MAX_PLANES: usize = 16;
const MAX_LIGHTS: usize = 8;

pub struct RayTracer {
    pub width: usize,
    pub height: usize,
    pub max_depth: u32,
    pub samples: u32,
    pub spheres: Vec<Sphere>,
    pub planes: Vec<Plane>,
    pub lights: Vec<Light>,
    pub cam_origin: Vec3,
    pub cam_target: Vec3,
    pub fov: f32,
    pub rays_cast: usize,
    pub hits: usize,
}

impl RayTracer {
    pub fn new(width: usize, height: usize) -> Self {
        RayTracer {
            width, height,
            max_depth: 2,
            samples: 1,
            spheres: Vec::with_capacity(MAX_SPHERES),
            planes: Vec::with_capacity(MAX_PLANES),
            lights: vec![Light { px: 5.0, py: 10.0, pz: 5.0, r: 255, g: 255, b: 255, intensity: 1.0 }],
            cam_origin: Vec3::new(0.0, 2.0, 5.0),
            cam_target: Vec3::new(0.0, 0.0, 0.0),
            fov: std::f32::consts::FRAC_PI_4,
            rays_cast: 0,
            hits: 0,
        }
    }

    pub fn add_sphere(&mut self, s: Sphere) {
        if self.spheres.len() < MAX_SPHERES {
            self.spheres.push(s);
        }
    }

    pub fn add_plane(&mut self, p: Plane) {
        if self.planes.len() < MAX_PLANES {
            self.planes.push(p);
        }
    }

    pub fn add_light(&mut self, l: Light) {
        if self.lights.len() < MAX_LIGHTS {
            self.lights.push(l);
        }
    }

    pub fn set_camera(&mut self, ox: f32, oy: f32, oz: f32, tx: f32, ty: f32, tz: f32) {
        self.cam_origin = Vec3::new(ox, oy, oz);
        self.cam_target = Vec3::new(tx, ty, tz);
    }

    pub fn clear(&mut self) {
        self.spheres.clear();
        self.rays_cast = 0;
        self.hits = 0;
    }

    fn get_ray(&self, x: usize, y: usize) -> Ray {
        let aspect = self.width as f32 / self.height as f32;
        let focal_len = 1.0 / (self.fov / 2.0).tan();
        // Camera basis
        let mut w = Vec3::new(
            self.cam_origin.x - self.cam_target.x,
            self.cam_origin.y - self.cam_target.y,
            self.cam_origin.z - self.cam_target.z,
        ).normalized();
        w = Vec3::new(-w.x, -w.y, -w.z);  // flip to point forward
        let mut u = Vec3::new(0.0, 1.0, 0.0);
        // cross(up, w)
        u = Vec3::new(1.0*w.z - 0.0*w.y, 0.0*w.x - 1.0*w.z, 1.0*w.y - 0.0*w.x).normalized();
        let v = Vec3::new(w.y*u.z - w.z*u.y, w.z*u.x - w.x*u.z, w.x*u.y - w.y*u.x);

        let px = (2.0 * (x as f32 + 0.5) / self.width as f32 - 1.0) / (aspect * focal_len);
        let py = (1.0 - 2.0 * (y as f32 + 0.5) / self.height as f32) / focal_len;

        let dir = Vec3::new(
            u.x*px + v.x*py + w.x*(-1.0),
            u.y*px + v.y*py + w.y*(-1.0),
            u.z*px + v.z*py + w.z*(-1.0),
        ).normalized();

        Ray { origin: self.cam_origin, direction: dir }
    }

    fn closest_hit(&self, ray: &Ray, t_min: f32, t_max: f32) -> Option<HitRecord> {
        let mut best_t = t_max;
        let mut best_rec: Option<HitRecord> = None;

        for s in &self.spheres {
            if let Some(rec) = s.hit(ray, t_min, best_t) {
                best_t = rec.t;
                best_rec = Some(rec);
            }
        }
        for p in &self.planes {
            if let Some(rec) = p.hit(ray, t_min, best_t) {
                best_t = rec.t;
                best_rec = Some(rec);
            }
        }
        best_rec
    }

    fn trace(&mut self, ray: &Ray, depth: u32) -> (u8, u8, u8) {
        self.rays_cast += 1;
        if depth >= self.max_depth { return (0, 0, 0); }

        match self.closest_hit(ray, 0.001, 1000.0) {
            None => {
                // Sky gradient
                let t = 0.5 * (ray.direction.y + 1.0);
                ((255.0 * (1.0-t) * 0.3) as u8, (255.0 * (1.0-t) * 0.4) as u8, (255.0 * (0.7 + t * 0.3)) as u8)
            }
            Some(rec) => {
                self.hits += 1;
                let (mut r, mut g, mut b) = (0u8, 0u8, 0u8);

                for light in &self.lights {
                    let lx = light.px - rec.px;
                    let ly = light.py - rec.py;
                    let lz = light.pz - rec.pz;
                    let light_dist = (lx*lx + ly*ly + lz*lz).sqrt();
                    let ldx = lx / light_dist;
                    let ldy = ly / light_dist;
                    let ldz = lz / light_dist;

                    // Shadow ray
                    let shadow_ray = Ray {
                        origin: Vec3::new(rec.px + rec.nx*0.01, rec.py + rec.ny*0.01, rec.pz + rec.nz*0.01),
                        direction: Vec3::new(ldx, ldy, ldz),
                    };
                    let shadowed = self.closest_hit(&shadow_ray, 0.01, light_dist).is_some();

                    if !shadowed {
                        let diff = (rec.nx*ldx + rec.ny*ldy + rec.nz*ldz).max(0.0);
                        let li = light.intensity * diff;
                        r = (r as f32 + rec.r as f32 * li) as u8;
                        g = (g as f32 + rec.g as f32 * li) as u8;
                        b = (b as f32 + rec.b as f32 * li) as u8;

                        // Specular for metallic
                        if rec.material == 1 {
                            let vx = -ray.direction.x;
                            let vy = -ray.direction.y;
                            let vz = -ray.direction.z;
                            let hx = ldx + vx;
                            let hy = ldy + vy;
                            let hz = ldz + vz;
                            let hl = (hx*hx + hy*hy + hz*hz).sqrt();
                            if hl > 0.0 {
                                let hx = hx/hl; let hy = hy/hl; let hz = hz/hl;
                                let spec = (rec.nx*hx + rec.ny*hy + rec.nz*hz).max(0.0).powi(32);
                                r = (r as f32 + light.r as f32 * spec * 0.5) as u8;
                                g = (g as f32 + light.g as f32 * spec * 0.5) as u8;
                                b = (b as f32 + light.b as f32 * spec * 0.5) as u8;
                            }
                        }
                    }
                }
                (r.min(255), g.min(255), b.min(255))
            }
        }
    }

    pub fn render_pixel(&mut self, x: usize, y: usize) -> (u8, u8, u8) {
        let ray = self.get_ray(x, y);
        self.trace(&ray, 0)
    }

    pub fn render_to_ascii(&mut self, resolution: usize) -> String {
        let shade = b" .:-=+*#@";
        let mut lines = Vec::new();

        for y in (0..self.height).step_by(resolution) {
            let mut line = String::new();
            for x in (0..self.width).step_by(resolution) {
                let ray = self.get_ray(x, y);
                self.rays_cast += 1; // already counted in trace, but track for stats
                let (r, g, b) = self.trace(&ray, 0);
                let lum = (0.299 * r as f32 + 0.587 * g as f32 + 0.114 * b as f32) / 255.0;
                let idx = (lum * (shade.len() as f32 - 1.0)) as usize;
                line.push(shade[idx.min(shade.len() - 1)] as char);
            }
            lines.push(line);
        }
        lines.join("\n")
    }
}

// ──────────────────────────────────────────────────────────────
// FFI INTERFACE
// ──────────────────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn manta_raytracer_new(width: usize, height: usize) -> *mut RayTracer {
    Box::into_raw(Box::new(RayTracer::new(width, height)))
}

#[no_mangle]
pub extern "C" fn manta_raytracer_free(rt: *mut RayTracer) {
    if rt.is_null() { return; }
    unsafe { drop(Box::from_raw(rt)); }
}

#[no_mangle]
pub extern "C" fn manta_raytracer_add_sphere(rt: *mut RayTracer, s: Sphere) {
    if rt.is_null() { return; }
    unsafe { (*rt).add_sphere(s); }
}

#[no_mangle]
pub extern "C" fn manta_raytracer_add_plane(rt: *mut RayTracer, p: Plane) {
    if rt.is_null() { return; }
    unsafe { (*rt).add_plane(p); }
}

#[no_mangle]
pub extern "C" fn manta_raytracer_set_camera(
    rt: *mut RayTracer,
    ox: f32, oy: f32, oz: f32, tx: f32, ty: f32, tz: f32,
) {
    if rt.is_null() { return; }
    unsafe { (*rt).set_camera(ox, oy, oz, tx, ty, tz); }
}

#[no_mangle]
pub extern "C" fn manta_raytracer_clear(rt: *mut RayTracer) {
    if rt.is_null() { return; }
    unsafe { (*rt).clear(); }
}

#[no_mangle]
pub extern "C" fn manta_raytracer_render_ascii(
    rt: *mut RayTracer,
    out_len: *mut usize,
    resolution: usize,
) -> *mut libc::c_char {
    if rt.is_null() || out_len.is_null() { return ptr::null_mut(); }
    let rt = unsafe { &mut *rt };
    let result = rt.render_to_ascii(resolution);
    let len = result.len();
    let buf = unsafe { libc::malloc(len + 1) as *mut libc::c_char };
    if buf.is_null() { return ptr::null_mut(); }
    unsafe {
        ptr::copy_nonoverlapping(result.as_ptr(), buf as *mut u8, len);
        *buf.add(len) = 0;
        *out_len = len;
    }
    buf
}

#[no_mangle]
pub extern "C" fn manta_raytracer_stats(
    rt: *const RayTracer,
    rays_cast: *mut usize,
    hits: *mut usize,
) {
    if rt.is_null() || rays_cast.is_null() || hits.is_null() { return; }
    unsafe {
        *rays_cast = (*rt).rays_cast;
        *hits = (*rt).hits;
    }
}
