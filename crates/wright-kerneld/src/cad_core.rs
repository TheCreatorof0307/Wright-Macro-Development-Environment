//! Full-stack 3D CAD core for Wright MDE (P4.3 CAD suite).
//!
//! Deterministic, dependency-free solid/mesh geometry kernel:
//! * Primitives: box, cylinder, cone, sphere, torus, wedge, tube, capsule.
//! * Sketch operations: polygon extrusion and profile revolution.
//! * Affine transforms with winding correction, duplicate/mirror/linear pattern.
//! * BSP constructive solid geometry (union, difference, intersection).
//! * Exact mesh measurements (bounds, signed volume, surface area, centroid,
//!   manifold edge check) and binary content-addressed mesh blobs.
//! * Authenticated CAD project documents + operations + exports
//!   (STL/OBJ/PLY/OFF/glTF 2.0).
//!
//! All coordinates are millimetres (`f64`). Geometry operations are pure and
//! deterministic; persistence writes only under `<workspace>/.wright/cad/`.

use crate::creative_suite::{
    CreativeError, Json, blake3_file_hex, ensure_private_dir, expect_keys, field, j_bool, j_str,
    j_u32, j_u64, json_obj, parse_json, publish_content_addressed, read_bounded_private_file,
    run_bounded, stderr_excerpt, timestamp_ms, validate_id, validate_output_filename,
    validate_required_name, verify_workspace_root, MAX_CAPTURE_BYTES,
};
use crate::flight_recorder::journal::{self, Stream, blocked, digest, id, invalid};
use std::os::unix::fs::OpenOptionsExt;
use crate::maia_ir::sealed;
use crate::vcs::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

journal::engine_error!(CadError);

impl CadError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl From<CreativeError> for CadError {
    fn from(e: CreativeError) -> Self {
        Self {
            code: e.code,
            message: e.message,
        }
    }
}

// ============================================================================
// Bounds and constants
// ============================================================================

pub const CAD_DOC_FORMAT_VERSION: u32 = 1;
pub const CAD_LEDGER_STREAM_NAME: &str = "cad_ledger";
pub const CAD_DIR: &str = ".wright/cad";
pub const MAX_CAD_DOCS: usize = 64;
pub const MAX_CAD_BODIES: usize = 512;
pub const MAX_CAD_TRIANGLES: usize = 200_000;
pub const MAX_CAD_VERTICES: usize = 300_000;
pub const MAX_CAD_DOC_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_MESH_BLOB_BYTES: usize = 64 * 1024 * 1024;
pub const CSG_MAX_OPERAND_TRIANGLES: usize = 4096;
pub const MAX_PATTERN_COUNT: u32 = 128;
pub const MIN_DIM_MM: f64 = 0.01;
pub const MAX_DIM_MM: f64 = 100_000.0;
pub const GEOM_EPS: f64 = 1e-7;
pub const CSG_EPS: f64 = 1e-6;
const MESH_MAGIC: &[u8; 8] = b"WCADM001";
const MESH_HEADER_BYTES: usize = 8 + 4 + 4;
const MAX_EXPORT_BYTES: usize = 256 * 1024 * 1024;

// ============================================================================
// Vector / affine transform helpers
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Vec3 {
    pub x: f64,
    pub y: f64,
    pub z: f64,
}

impl Vec3 {
    pub const ZERO: Self = Self { x: 0.0, y: 0.0, z: 0.0 };

    pub const fn new(x: f64, y: f64, z: f64) -> Self {
        Self { x, y, z }
    }

    pub fn from_arr(a: [f64; 3]) -> Self {
        Self { x: a[0], y: a[1], z: a[2] }
    }

    pub fn arr(self) -> [f64; 3] {
        [self.x, self.y, self.z]
    }

    fn finite(self) -> bool {
        self.x.is_finite() && self.y.is_finite() && self.z.is_finite()
    }

    fn add(self, o: Self) -> Self {
        Self::new(self.x + o.x, self.y + o.y, self.z + o.z)
    }

    fn sub(self, o: Self) -> Self {
        Self::new(self.x - o.x, self.y - o.y, self.z - o.z)
    }

    fn mul(self, s: f64) -> Self {
        Self::new(self.x * s, self.y * s, self.z * s)
    }

    fn dot(self, o: Self) -> f64 {
        self.x * o.x + self.y * o.y + self.z * o.z
    }

    fn cross(self, o: Self) -> Self {
        Self::new(
            self.y * o.z - self.z * o.y,
            self.z * o.x - self.x * o.z,
            self.x * o.y - self.y * o.x,
        )
    }

    fn length(self) -> f64 {
        self.dot(self).sqrt()
    }

    fn normalized(self) -> Option<Self> {
        let len = self.length();
        if len > GEOM_EPS && len.is_finite() {
            Some(self.mul(1.0 / len))
        } else {
            None
        }
    }

    fn lerp(self, o: Self, t: f64) -> Self {
        self.add(o.sub(self).mul(t))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Mat4 {
    pub m: [[f64; 4]; 4],
}

impl Mat4 {
    pub fn identity() -> Self {
        let mut m = [[0.0; 4]; 4];
        for (i, row) in m.iter_mut().enumerate() {
            row[i] = 1.0;
        }
        Self { m }
    }

    pub fn multiply(&self, o: &Self) -> Self {
        let mut r = [[0.0; 4]; 4];
        for i in 0..4 {
            for j in 0..4 {
                let mut sum = 0.0;
                for k in 0..4 {
                    sum += self.m[i][k] * o.m[k][j];
                }
                r[i][j] = sum;
            }
        }
        Self { m: r }
    }

    pub fn translate(x: f64, y: f64, z: f64) -> Self {
        let mut m = Self::identity();
        m.m[0][3] = x;
        m.m[1][3] = y;
        m.m[2][3] = z;
        m
    }

    pub fn scale(x: f64, y: f64, z: f64) -> Self {
        let mut m = Self::identity();
        m.m[0][0] = x;
        m.m[1][1] = y;
        m.m[2][2] = z;
        m
    }

    pub fn rotate_x(deg: f64) -> Self {
        let (s, c) = deg.to_radians().sin_cos();
        let mut m = Self::identity();
        m.m[1][1] = c;
        m.m[1][2] = -s;
        m.m[2][1] = s;
        m.m[2][2] = c;
        m
    }

    pub fn rotate_y(deg: f64) -> Self {
        let (s, c) = deg.to_radians().sin_cos();
        let mut m = Self::identity();
        m.m[0][0] = c;
        m.m[0][2] = s;
        m.m[2][0] = -s;
        m.m[2][2] = c;
        m
    }

    pub fn rotate_z(deg: f64) -> Self {
        let (s, c) = deg.to_radians().sin_cos();
        let mut m = Self::identity();
        m.m[0][0] = c;
        m.m[0][1] = -s;
        m.m[1][0] = s;
        m.m[1][1] = c;
        m
    }

    pub fn euler_translate_scale(
        translate: [f64; 3],
        rotate_deg: [f64; 3],
        scale: [f64; 3],
    ) -> Result<Self, CadError> {
        for v in translate.into_iter().chain(rotate_deg).chain(scale) {
            if !v.is_finite() {
                return Err(CadError::new("INVALID_ARGUMENT", "transform contains non-finite value"));
            }
        }
        if translate.iter().any(|v| v.abs() > 1e7)
            || rotate_deg.iter().any(|v| v.abs() > 1e6)
            || scale.iter().any(|v| v.abs() > 1e5)
        {
            return Err(CadError::new("LIMIT_EXCEEDED", "transform magnitude out of bounds"));
        }
        if scale.iter().any(|v| v.abs() < 1e-6) {
            return Err(CadError::new(
                "INVALID_ARGUMENT",
                "scale components must have magnitude >= 1e-6",
            ));
        }
        // Scale, then rotate X,Y,Z, then translate.
        let t = Self::translate(translate[0], translate[1], translate[2]);
        let r = Self::rotate_z(rotate_deg[2])
            .multiply(&Self::rotate_y(rotate_deg[1]))
            .multiply(&Self::rotate_x(rotate_deg[0]));
        let s = Self::scale(scale[0], scale[1], scale[2]);
        Ok(t.multiply(&r).multiply(&s))
    }

    pub fn determinant3(&self) -> f64 {
        let m = &self.m;
        m[0][0] * (m[1][1] * m[2][2] - m[1][2] * m[2][1])
            - m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0])
            + m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0])
    }

    pub fn transform_point(&self, p: Vec3) -> Vec3 {
        let m = &self.m;
        Vec3::new(
            m[0][0] * p.x + m[0][1] * p.y + m[0][2] * p.z + m[0][3],
            m[1][0] * p.x + m[1][1] * p.y + m[1][2] * p.z + m[1][3],
            m[2][0] * p.x + m[2][1] * p.y + m[2][2] * p.z + m[2][3],
        )
    }
}

// ============================================================================
// Mesh representation and measurements
// ============================================================================

#[derive(Clone, Debug, PartialEq)]
pub struct Bounds3 {
    pub min: [f64; 3],
    pub max: [f64; 3],
}

impl Bounds3 {
    pub fn size(&self) -> [f64; 3] {
        [
            self.max[0] - self.min[0],
            self.max[1] - self.min[1],
            self.max[2] - self.min[2],
        ]
    }

    pub fn center(&self) -> [f64; 3] {
        [
            (self.min[0] + self.max[0]) * 0.5,
            (self.min[1] + self.max[1]) * 0.5,
            (self.min[2] + self.max[2]) * 0.5,
        ]
    }

    pub fn diagonal(&self) -> f64 {
        let s = self.size();
        (s[0] * s[0] + s[1] * s[1] + s[2] * s[2]).sqrt()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CadMesh {
    pub vertices: Vec<[f64; 3]>,
    pub triangles: Vec<[u32; 3]>,
}

impl CadMesh {
    pub fn vertex_count(&self) -> usize {
        self.vertices.len()
    }

    pub fn triangle_count(&self) -> usize {
        self.triangles.len()
    }

    pub fn validate(&self) -> Result<(), CadError> {
        if self.vertices.is_empty() || self.triangles.is_empty() {
            return Err(CadError::new("INVALID_ARGUMENT", "mesh is empty"));
        }
        if self.vertices.len() > MAX_CAD_VERTICES || self.triangles.len() > MAX_CAD_TRIANGLES {
            return Err(CadError::new(
                "LIMIT_EXCEEDED",
                format!(
                    "mesh exceeds bounds ({} vertices, {} triangles; max {MAX_CAD_VERTICES}/{MAX_CAD_TRIANGLES})",
                    self.vertices.len(),
                    self.triangles.len()
                ),
            ));
        }
        for (i, v) in self.vertices.iter().enumerate() {
            if !Vec3::from_arr(*v).finite() {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    format!("mesh vertex {i} contains non-finite coordinate"),
                ));
            }
        }
        let vc = self.vertices.len() as u32;
        for (i, t) in self.triangles.iter().enumerate() {
            if t[0] == t[1] || t[1] == t[2] || t[0] == t[2] {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    format!("mesh triangle {i} references duplicate vertices"),
                ));
            }
            if t[0] >= vc || t[1] >= vc || t[2] >= vc {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    format!("mesh triangle {i} index out of range"),
                ));
            }
        }
        Ok(())
    }

    pub fn bounds(&self) -> Option<Bounds3> {
        let mut min = [f64::INFINITY; 3];
        let mut max = [f64::NEG_INFINITY; 3];
        for v in &self.vertices {
            for i in 0..3 {
                if v[i] < min[i] {
                    min[i] = v[i];
                }
                if v[i] > max[i] {
                    max[i] = v[i];
                }
            }
        }
        if min[0].is_finite() {
            Some(Bounds3 { min, max })
        } else {
            None
        }
    }

    pub fn signed_volume(&self) -> f64 {
        let mut sum = 0.0;
        for t in &self.triangles {
            let a = Vec3::from_arr(self.vertices[t[0] as usize]);
            let b = Vec3::from_arr(self.vertices[t[1] as usize]);
            let c = Vec3::from_arr(self.vertices[t[2] as usize]);
            sum += a.dot(b.cross(c));
        }
        sum / 6.0
    }

    pub fn volume(&self) -> f64 {
        self.signed_volume().abs()
    }

    pub fn surface_area(&self) -> f64 {
        let mut area = 0.0;
        for t in &self.triangles {
            let a = Vec3::from_arr(self.vertices[t[0] as usize]);
            let b = Vec3::from_arr(self.vertices[t[1] as usize]);
            let c = Vec3::from_arr(self.vertices[t[2] as usize]);
            area += b.sub(a).cross(c.sub(a)).length() * 0.5;
        }
        area
    }

    pub fn centroid(&self) -> Option<[f64; 3]> {
        let mut vol6 = 0.0;
        let mut acc = Vec3::ZERO;
        for t in &self.triangles {
            let a = Vec3::from_arr(self.vertices[t[0] as usize]);
            let b = Vec3::from_arr(self.vertices[t[1] as usize]);
            let c = Vec3::from_arr(self.vertices[t[2] as usize]);
            let v6 = a.dot(b.cross(c));
            vol6 += v6;
            acc = acc.add(a.add(b).add(c).mul(v6));
        }
        if vol6.abs() <= GEOM_EPS {
            return None;
        }
        let c = acc.mul(1.0 / (4.0 * vol6));
        Some(c.arr())
    }

    pub fn flip_winding(&mut self) {
        for t in &mut self.triangles {
            t.swap(1, 2);
        }
    }

    fn fix_orientation(&mut self) {
        if self.signed_volume() < 0.0 {
            self.flip_winding();
        }
    }

    pub fn transformed(&self, mat: &Mat4) -> Result<Self, CadError> {
        let mut out = self.clone();
        for (i, v) in out.vertices.iter_mut().enumerate() {
            let p = mat.transform_point(Vec3::from_arr(*v));
            if !p.finite() {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    format!("transform produced non-finite vertex {i}"),
                ));
            }
            *v = p.arr();
        }
        if mat.determinant3() < 0.0 {
            out.flip_winding();
        }
        out.validate()?;
        Ok(out)
    }

    pub fn is_watertight(&self, tolerance: f64) -> bool {
        let quant = 1.0 / tolerance.max(1e-9);
        let key = |v: [f64; 3]| -> (i64, i64, i64) {
            (
                (v[0] * quant).round() as i64,
                (v[1] * quant).round() as i64,
                (v[2] * quant).round() as i64,
            )
        };
        let mut edges: BTreeMap<((i64, i64, i64), (i64, i64, i64)), u32> = BTreeMap::new();
        for t in &self.triangles {
            let ks = [
                key(self.vertices[t[0] as usize]),
                key(self.vertices[t[1] as usize]),
                key(self.vertices[t[2] as usize]),
            ];
            for e in 0..3 {
                let a = ks[e];
                let b = ks[(e + 1) % 3];
                if a == b {
                    return false;
                }
                let (lo, hi) = if a < b { (a, b) } else { (b, a) };
                *edges.entry((lo, hi)).or_insert(0) += 1;
            }
        }
        !edges.is_empty() && edges.values().all(|c| *c == 2)
    }

    pub fn merge(&self, other: &CadMesh) -> Result<CadMesh, CadError> {
        let offset = u32::try_from(self.vertices.len())
            .map_err(|_| CadError::new("LIMIT_EXCEEDED", "vertex index overflow"))?;
        let mut out = self.clone();
        out.vertices.extend_from_slice(&other.vertices);
        for t in &other.triangles {
            out.triangles.push([
                t[0] + offset,
                t[1] + offset,
                t[2] + offset,
            ]);
        }
        out.validate()?;
        Ok(out)
    }

    /// Deterministic binary mesh encoding (`WCADM001` little-endian f64/u32).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            MESH_HEADER_BYTES + self.vertices.len() * 24 + self.triangles.len() * 12,
        );
        out.extend_from_slice(MESH_MAGIC);
        out.extend_from_slice(&(self.vertices.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.triangles.len() as u32).to_le_bytes());
        for v in &self.vertices {
            for c in v {
                let bits = if *c == 0.0 { 0.0f64.to_bits() } else { c.to_bits() };
                out.extend_from_slice(&bits.to_le_bytes());
            }
        }
        for t in &self.triangles {
            for idx in t {
                out.extend_from_slice(&idx.to_le_bytes());
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CadError> {
        if bytes.len() < MESH_HEADER_BYTES || &bytes[..8] != MESH_MAGIC {
            return Err(CadError::new("INTEGRITY_ERROR", "invalid CAD mesh blob magic"));
        }
        let vc = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let tc = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        if vc > MAX_CAD_VERTICES || tc > MAX_CAD_TRIANGLES {
            return Err(CadError::new("LIMIT_EXCEEDED", "CAD mesh blob exceeds bounds"));
        }
        let expected = MESH_HEADER_BYTES
            .checked_add(vc.checked_mul(24).ok_or_else(|| CadError::new("LIMIT_EXCEEDED", "mesh size"))?)
            .and_then(|n| n.checked_add(tc.checked_mul(12)?))
            .ok_or_else(|| CadError::new("LIMIT_EXCEEDED", "mesh size overflow"))?;
        if bytes.len() != expected {
            return Err(CadError::new("INTEGRITY_ERROR", "CAD mesh blob length mismatch"));
        }
        let mut pos = MESH_HEADER_BYTES;
        let mut vertices = Vec::with_capacity(vc);
        for _ in 0..vc {
            let mut v = [0.0f64; 3];
            for c in &mut v {
                let bits = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
                *c = f64::from_bits(bits);
                pos += 8;
            }
            vertices.push(v);
        }
        let mut triangles = Vec::with_capacity(tc);
        for _ in 0..tc {
            let mut t = [0u32; 3];
            for idx in &mut t {
                *idx = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
                pos += 4;
            }
            triangles.push(t);
        }
        let mesh = CadMesh { vertices, triangles };
        mesh.validate()?;
        Ok(mesh)
    }
}

// ============================================================================
// Primitives
// ============================================================================

fn validate_dim(value: f64, name: &str) -> Result<f64, CadError> {
    if !value.is_finite() || value < MIN_DIM_MM || value > MAX_DIM_MM {
        return Err(CadError::new(
            "INVALID_ARGUMENT",
            format!("{name} must be a finite dimension in {MIN_DIM_MM}..={MAX_DIM_MM} mm"),
        ));
    }
    Ok(value)
}

fn validate_segments(value: u32, min: u32, max: u32, name: &str) -> Result<usize, CadError> {
    if !(min..=max).contains(&value) {
        return Err(CadError::new(
            "INVALID_ARGUMENT",
            format!("{name} must be in {min}..={max}"),
        ));
    }
    Ok(value as usize)
}

pub fn box_mesh(sx: f64, sy: f64, sz: f64) -> Result<CadMesh, CadError> {
    let sx = validate_dim(sx, "size_x")?;
    let sy = validate_dim(sy, "size_y")?;
    let sz = validate_dim(sz, "size_z")?;
    let (hx, hy, hz) = (sx / 2.0, sy / 2.0, sz / 2.0);
    let vertices = vec![
        [-hx, -hy, -hz],
        [hx, -hy, -hz],
        [hx, hy, -hz],
        [-hx, hy, -hz],
        [-hx, -hy, hz],
        [hx, -hy, hz],
        [hx, hy, hz],
        [-hx, hy, hz],
    ];
    let triangles = vec![
        [0, 3, 2], [0, 2, 1], // -Z
        [4, 5, 6], [4, 6, 7], // +Z
        [0, 1, 5], [0, 5, 4], // -Y
        [2, 3, 7], [2, 7, 6], // +Y
        [0, 4, 7], [0, 7, 3], // -X
        [1, 2, 6], [1, 6, 5], // +X
    ];
    let mut mesh = CadMesh { vertices, triangles };
    mesh.validate()?;
    mesh.fix_orientation();
    Ok(mesh)
}

pub fn cylinder_mesh(radius: f64, height: f64, segments: u32) -> Result<CadMesh, CadError> {
    let r = validate_dim(radius, "radius")?;
    let h = validate_dim(height, "height")?;
    let n = validate_segments(segments, 3, 256, "segments")?;
    let mut vertices = Vec::with_capacity(2 * n + 2);
    for z in [-h / 2.0, h / 2.0] {
        for i in 0..n {
            let theta = std::f64::consts::TAU * (i as f64) / (n as f64);
            vertices.push([r * theta.cos(), r * theta.sin(), z]);
        }
    }
    let bottom_center = (2 * n) as u32;
    let top_center = (2 * n + 1) as u32;
    vertices.push([0.0, 0.0, -h / 2.0]);
    vertices.push([0.0, 0.0, h / 2.0]);
    let mut triangles = Vec::new();
    for i in 0..n {
        let j = (i + 1) % n;
        let bi = i as u32;
        let bj = j as u32;
        let ti = (n + i) as u32;
        let tj = (n + j) as u32;
        triangles.push([bi, bj, tj]);
        triangles.push([bi, tj, ti]);
        triangles.push([bottom_center, bj, bi]);
        triangles.push([top_center, ti, tj]);
    }
    let mut mesh = CadMesh { vertices, triangles };
    mesh.validate()?;
    mesh.fix_orientation();
    Ok(mesh)
}

pub fn cone_mesh(radius: f64, height: f64, segments: u32) -> Result<CadMesh, CadError> {
    let r = validate_dim(radius, "radius")?;
    let h = validate_dim(height, "height")?;
    let n = validate_segments(segments, 3, 256, "segments")?;
    let mut vertices = Vec::with_capacity(n + 2);
    for i in 0..n {
        let theta = std::f64::consts::TAU * (i as f64) / (n as f64);
        vertices.push([r * theta.cos(), r * theta.sin(), -h / 2.0]);
    }
    let base_center = n as u32;
    let apex = (n + 1) as u32;
    vertices.push([0.0, 0.0, -h / 2.0]);
    vertices.push([0.0, 0.0, h / 2.0]);
    let mut triangles = Vec::new();
    for i in 0..n {
        let j = (i + 1) % n;
        let bi = i as u32;
        let bj = j as u32;
        triangles.push([bi, bj, apex]);
        triangles.push([base_center, bj, bi]);
    }
    let mut mesh = CadMesh { vertices, triangles };
    mesh.validate()?;
    mesh.fix_orientation();
    Ok(mesh)
}

pub fn sphere_mesh(radius: f64, lat_segments: u32, lon_segments: u32) -> Result<CadMesh, CadError> {
    let r = validate_dim(radius, "radius")?;
    let lat = validate_segments(lat_segments, 2, 128, "lat_segments")?;
    let lon = validate_segments(lon_segments, 3, 256, "lon_segments")?;
    let mut vertices = Vec::with_capacity(2 + (lat - 1) * lon);
    vertices.push([0.0, 0.0, -r]);
    for j in 1..lat {
        let phi = -std::f64::consts::FRAC_PI_2 + std::f64::consts::PI * (j as f64) / (lat as f64);
        let rr = r * phi.cos();
        let z = r * phi.sin();
        for i in 0..lon {
            let theta = std::f64::consts::TAU * (i as f64) / (lon as f64);
            vertices.push([rr * theta.cos(), rr * theta.sin(), z]);
        }
    }
    let top_index = (1 + (lat - 1) * lon) as u32;
    vertices.push([0.0, 0.0, r]);
    let mut triangles = Vec::new();
    let ring = |j: usize, i: usize| -> u32 { (1 + (j - 1) * lon + (i % lon)) as u32 };
    let south = 0u32;
    for i in 0..lon {
        triangles.push([south, ring(1, i + 1), ring(1, i)]);
    }
    for j in 1..lat - 1 {
        for i in 0..lon {
            let a = ring(j, i);
            let b = ring(j, i + 1);
            let c = ring(j + 1, i + 1);
            let d = ring(j + 1, i);
            triangles.push([a, b, c]);
            triangles.push([a, c, d]);
        }
    }
    for i in 0..lon {
        triangles.push([top_index, ring(lat - 1, i), ring(lat - 1, i + 1)]);
    }
    let mut mesh = CadMesh { vertices, triangles };
    mesh.validate()?;
    mesh.fix_orientation();
    Ok(mesh)
}

pub fn torus_mesh(
    major_radius: f64,
    minor_radius: f64,
    major_segments: u32,
    minor_segments: u32,
) -> Result<CadMesh, CadError> {
    let big_r = validate_dim(major_radius, "major_radius")?;
    let small_r = validate_dim(minor_radius, "minor_radius")?;
    if small_r >= big_r {
        return Err(CadError::new(
            "INVALID_ARGUMENT",
            "minor_radius must be smaller than major_radius",
        ));
    }
    let nu = validate_segments(major_segments, 3, 256, "major_segments")?;
    let nv = validate_segments(minor_segments, 3, 128, "minor_segments")?;
    let mut vertices = Vec::with_capacity(nu * nv);
    for i in 0..nu {
        let u = std::f64::consts::TAU * (i as f64) / (nu as f64);
        let (su, cu) = u.sin_cos();
        for j in 0..nv {
            let v = std::f64::consts::TAU * (j as f64) / (nv as f64);
            let (sv, cv) = v.sin_cos();
            let rr = big_r + small_r * cv;
            vertices.push([rr * cu, rr * su, small_r * sv]);
        }
    }
    let idx = |i: usize, j: usize| -> u32 { ((i % nu) * nv + (j % nv)) as u32 };
    let mut triangles = Vec::with_capacity(nu * nv * 2);
    for i in 0..nu {
        for j in 0..nv {
            let a = idx(i, j);
            let b = idx(i + 1, j);
            let c = idx(i + 1, j + 1);
            let d = idx(i, j + 1);
            triangles.push([a, b, c]);
            triangles.push([a, c, d]);
        }
    }
    let mut mesh = CadMesh { vertices, triangles };
    mesh.validate()?;
    mesh.fix_orientation();
    Ok(mesh)
}

pub fn wedge_mesh(size_x: f64, size_y: f64, size_z: f64) -> Result<CadMesh, CadError> {
    let sx = validate_dim(size_x, "size_x")?;
    let sy = validate_dim(size_y, "size_y")?;
    let sz = validate_dim(size_z, "size_z")?;
    let (hx, hy, hz) = (sx / 2.0, sy / 2.0, sz / 2.0);
    let vertices = vec![
        [-hx, -hy, -hz],
        [hx, -hy, -hz],
        [-hx, -hy, hz],
        [-hx, hy, -hz],
        [hx, hy, -hz],
        [-hx, hy, hz],
    ];
    let triangles = vec![
        [0, 1, 2],
        [3, 5, 4],
        [0, 4, 1],
        [0, 3, 4],
        [0, 5, 3],
        [0, 2, 5],
        [2, 1, 4],
        [2, 4, 5],
    ];
    let mut mesh = CadMesh { vertices, triangles };
    mesh.validate()?;
    mesh.fix_orientation();
    Ok(mesh)
}

pub fn tube_mesh(
    outer_radius: f64,
    inner_radius: f64,
    height: f64,
    segments: u32,
) -> Result<CadMesh, CadError> {
    let outer = validate_dim(outer_radius, "outer_radius")?;
    let inner = validate_dim(inner_radius, "inner_radius")?;
    let h = validate_dim(height, "height")?;
    if inner >= outer {
        return Err(CadError::new(
            "INVALID_ARGUMENT",
            "inner_radius must be smaller than outer_radius",
        ));
    }
    let profile = [
        [inner, -h / 2.0],
        [outer, -h / 2.0],
        [outer, h / 2.0],
        [inner, h / 2.0],
        [inner, -h / 2.0],
    ];
    revolve_profile(&profile, segments)
}

pub fn capsule_mesh(radius: f64, height: f64, segments: u32) -> Result<CadMesh, CadError> {
    let r = validate_dim(radius, "radius")?;
    let h = validate_dim(height, "height")?;
    let arc_steps = ((segments as usize) / 4).clamp(4, 16);
    let mut profile: Vec<[f64; 2]> = Vec::with_capacity(2 * arc_steps + 2);
    let half_pi = std::f64::consts::FRAC_PI_2;
    for i in 0..=arc_steps {
        let phi = -half_pi + half_pi * (i as f64) / (arc_steps as f64);
        let rr = (r * phi.cos()).max(0.0);
        let z = -h / 2.0 + r * phi.sin();
        profile.push([if rr <= GEOM_EPS { 0.0 } else { rr }, z]);
    }
    for i in 0..=arc_steps {
        let phi = half_pi * (i as f64) / (arc_steps as f64);
        let rr = (r * phi.cos()).max(0.0);
        let z = h / 2.0 + r * phi.sin();
        profile.push([if rr <= GEOM_EPS { 0.0 } else { rr }, z]);
    }
    revolve_profile(&profile, segments)
}

// ============================================================================
// Sketch extrusion and revolution
// ============================================================================

fn polygon_area_2d(points: &[[f64; 2]]) -> f64 {
    let mut area = 0.0;
    for i in 0..points.len() {
        let a = points[i];
        let b = points[(i + 1) % points.len()];
        area += a[0] * b[1] - b[0] * a[1];
    }
    area * 0.5
}

fn point_in_triangle_2d(p: [f64; 2], a: [f64; 2], b: [f64; 2], c: [f64; 2]) -> bool {
    let cross = |p1: [f64; 2], p2: [f64; 2], p3: [f64; 2]| -> f64 {
        (p2[0] - p1[0]) * (p3[1] - p1[1]) - (p2[1] - p1[1]) * (p3[0] - p1[0])
    };
    let c1 = cross(a, b, p);
    let c2 = cross(b, c, p);
    let c3 = cross(c, a, p);
    c1 >= -GEOM_EPS && c2 >= -GEOM_EPS && c3 >= -GEOM_EPS
}

fn segments_intersect(a: [f64; 2], b: [f64; 2], c: [f64; 2], d: [f64; 2]) -> bool {
    let orient = |p: [f64; 2], q: [f64; 2], r: [f64; 2]| -> f64 {
        (q[0] - p[0]) * (r[1] - p[1]) - (q[1] - p[1]) * (r[0] - p[0])
    };
    let o1 = orient(a, b, c);
    let o2 = orient(a, b, d);
    let o3 = orient(c, d, a);
    let o4 = orient(c, d, b);
    if ((o1 > GEOM_EPS && o2 < -GEOM_EPS) || (o1 < -GEOM_EPS && o2 > GEOM_EPS))
        && ((o3 > GEOM_EPS && o4 < -GEOM_EPS) || (o3 < -GEOM_EPS && o4 > GEOM_EPS))
    {
        return true;
    }
    let on_seg = |p: [f64; 2], q: [f64; 2], r: [f64; 2], o: f64| -> bool {
        o.abs() <= GEOM_EPS
            && r[0] >= p[0].min(q[0]) - GEOM_EPS
            && r[0] <= p[0].max(q[0]) + GEOM_EPS
            && r[1] >= p[1].min(q[1]) - GEOM_EPS
            && r[1] <= p[1].max(q[1]) + GEOM_EPS
    };
    on_seg(a, b, c, o1) || on_seg(a, b, d, o2) || on_seg(c, d, a, o3) || on_seg(c, d, b, o4)
}

fn normalize_polygon(points_in: &[[f64; 2]]) -> Result<Vec<[f64; 2]>, CadError> {
    if points_in.len() < 3 || points_in.len() > 256 {
        return Err(CadError::new(
            "INVALID_ARGUMENT",
            "polygon requires 3..=256 points",
        ));
    }
    let mut pts: Vec<[f64; 2]> = Vec::with_capacity(points_in.len());
    for p in points_in {
        if !p[0].is_finite() || !p[1].is_finite() || p[0].abs() > 1e6 || p[1].abs() > 1e6 {
            return Err(CadError::new("INVALID_ARGUMENT", "polygon coordinate out of bounds"));
        }
        if let Some(last) = pts.last()
            && (last[0] - p[0]).abs() <= GEOM_EPS
            && (last[1] - p[1]).abs() <= GEOM_EPS
        {
            continue;
        }
        pts.push(*p);
    }
    if pts.len() > 1
        && (pts[0][0] - pts[pts.len() - 1][0]).abs() <= GEOM_EPS
        && (pts[0][1] - pts[pts.len() - 1][1]).abs() <= GEOM_EPS
    {
        pts.pop();
    }
    if pts.len() < 3 {
        return Err(CadError::new("INVALID_ARGUMENT", "polygon has too few distinct points"));
    }
    for i in 0..pts.len() {
        for j in (i + 1)..pts.len() {
            if j == i + 1 || (i == 0 && j == pts.len() - 1) {
                continue;
            }
            if segments_intersect(pts[i], pts[(i + 1) % pts.len()], pts[j], pts[(j + 1) % pts.len()]) {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    "polygon must be simple (edges must not cross)",
                ));
            }
        }
    }
    let area = polygon_area_2d(&pts);
    if area.abs() < 1e-6 {
        return Err(CadError::new("INVALID_ARGUMENT", "polygon has zero area"));
    }
    if area < 0.0 {
        pts.reverse();
    }
    Ok(pts)
}

fn triangulate_polygon(pts: &[[f64; 2]]) -> Result<Vec<[usize; 3]>, CadError> {
    let mut remaining: Vec<usize> = (0..pts.len()).collect();
    let mut tris = Vec::with_capacity(pts.len() - 2);
    let mut guard = pts.len() * pts.len() + 16;
    while remaining.len() > 3 {
        if guard == 0 {
            return Err(CadError::new("INVALID_ARGUMENT", "polygon triangulation did not converge"));
        }
        guard -= 1;
        let n = remaining.len();
        let mut ear_found = false;
        for k in 0..n {
            let i0 = remaining[(k + n - 1) % n];
            let i1 = remaining[k];
            let i2 = remaining[(k + 1) % n];
            let a = pts[i0];
            let b = pts[i1];
            let c = pts[i2];
            let cross = (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0]);
            if cross <= GEOM_EPS {
                continue;
            }
            let mut contains = false;
            for &idx in &remaining {
                if idx == i0 || idx == i1 || idx == i2 {
                    continue;
                }
                if point_in_triangle_2d(pts[idx], a, b, c) {
                    contains = true;
                    break;
                }
            }
            if contains {
                continue;
            }
            tris.push([i0, i1, i2]);
            remaining.remove(k);
            ear_found = true;
            break;
        }
        if !ear_found {
            return Err(CadError::new(
                "INVALID_ARGUMENT",
                "polygon triangulation failed (self-intersection or degenerate ear)",
            ));
        }
    }
    let a = remaining[0];
    let b = remaining[1];
    let c = remaining[2];
    let cross = (pts[b][0] - pts[a][0]) * (pts[c][1] - pts[a][1])
        - (pts[b][1] - pts[a][1]) * (pts[c][0] - pts[a][0]);
    if cross.abs() <= GEOM_EPS {
        return Err(CadError::new("INVALID_ARGUMENT", "degenerate final polygon triangle"));
    }
    tris.push([a, b, c]);
    Ok(tris)
}

pub fn extrude_polygon(points: &[[f64; 2]], height: f64) -> Result<CadMesh, CadError> {
    let h = validate_dim(height, "height")?;
    let pts = normalize_polygon(points)?;
    let tris2d = triangulate_polygon(&pts)?;
    let n = pts.len();
    let mut vertices = Vec::with_capacity(2 * n);
    for p in &pts {
        vertices.push([p[0], p[1], 0.0]);
    }
    for p in &pts {
        vertices.push([p[0], p[1], h]);
    }
    let mut triangles = Vec::new();
    for [a, b, c] in tris2d {
        // Bottom cap (normal -Z) and top cap (normal +Z).
        triangles.push([a as u32, c as u32, b as u32]);
        triangles.push([(n + a) as u32, (n + b) as u32, (n + c) as u32]);
    }
    for i in 0..n {
        let j = (i + 1) % n;
        let bi = i as u32;
        let bj = j as u32;
        let ti = (n + i) as u32;
        let tj = (n + j) as u32;
        triangles.push([bi, bj, tj]);
        triangles.push([bi, tj, ti]);
    }
    let mut mesh = CadMesh { vertices, triangles };
    mesh.validate()?;
    mesh.fix_orientation();
    Ok(mesh)
}

pub fn revolve_profile(profile: &[[f64; 2]], segments: u32) -> Result<CadMesh, CadError> {
    if profile.len() < 2 || profile.len() > 256 {
        return Err(CadError::new(
            "INVALID_ARGUMENT",
            "revolve profile requires 2..=256 [radius,z] points",
        ));
    }
    let n = validate_segments(segments, 3, 256, "segments")?;
    for p in profile {
        if !p[0].is_finite() || !p[1].is_finite() || p[0] < 0.0 || p[0] > MAX_DIM_MM || p[1].abs() > MAX_DIM_MM {
            return Err(CadError::new(
                "INVALID_ARGUMENT",
                "revolve profile points must have radius >= 0 and coordinates within bounds",
            ));
        }
    }
    let closed = profile.len() > 2
        && (profile[0][0] - profile[profile.len() - 1][0]).abs() <= GEOM_EPS
        && (profile[0][1] - profile[profile.len() - 1][1]).abs() <= GEOM_EPS;
    let mut pts: Vec<[f64; 2]> = profile.to_vec();
    if closed {
        pts.pop();
    } else {
        let touches_axis = |p: [f64; 2]| p[0].abs() <= GEOM_EPS;
        if !(touches_axis(pts[0]) && touches_axis(pts[pts.len() - 1])) {
            return Err(CadError::new(
                "INVALID_ARGUMENT",
                "open revolve profile must touch the axis (radius 0) at both ends or be closed",
            ));
        }
    }
    let m = pts.len();
    if m < 2 {
        return Err(CadError::new("INVALID_ARGUMENT", "revolve profile too short"));
    }
    let mut vertices: Vec<[f64; 3]> = Vec::new();
    // ring vertex index map: point index -> either single pole index or ring start.
    let mut rings: Vec<Option<usize>> = Vec::with_capacity(m);
    let mut pole_indices: Vec<Option<usize>> = Vec::with_capacity(m);
    for p in &pts {
        if p[0].abs() <= GEOM_EPS {
            let idx = vertices.len();
            vertices.push([0.0, 0.0, p[1]]);
            rings.push(None);
            pole_indices.push(Some(idx));
        } else {
            let start = vertices.len();
            for i in 0..n {
                let theta = std::f64::consts::TAU * (i as f64) / (n as f64);
                vertices.push([p[0] * theta.cos(), p[0] * theta.sin(), p[1]]);
            }
            rings.push(Some(start));
            pole_indices.push(None);
        }
    }
    let get_v = |pi: usize, si: usize| -> u32 {
        if let Some(pole) = pole_indices[pi] {
            pole as u32
        } else {
            rings[pi].unwrap() as u32 + (si % n) as u32
        }
    };
    let mut triangles = Vec::new();
    let edge_count = if closed { m } else { m - 1 };
    for pi in 0..edge_count {
        let pj = (pi + 1) % m;
        let pi_pole = pole_indices[pi].is_some();
        let pj_pole = pole_indices[pj].is_some();
        if pi_pole && pj_pole {
            continue;
        }
        for i in 0..n {
            let j = (i + 1) % n;
            let a = get_v(pi, i);
            let b = get_v(pi, j);
            let c = get_v(pj, j);
            let d = get_v(pj, i);
            if pi_pole {
                triangles.push([a, c, d]);
            } else if pj_pole {
                triangles.push([a, b, c]);
            } else {
                triangles.push([a, b, c]);
                triangles.push([a, c, d]);
            }
        }
    }
    if triangles.is_empty() {
        return Err(CadError::new(
            "INVALID_ARGUMENT",
            "revolve profile produced no faces",
        ));
    }
    let mut mesh = CadMesh { vertices, triangles };
    mesh.validate()?;
    mesh.fix_orientation();
    Ok(mesh)
}

// ============================================================================
// BSP CSG
// ============================================================================

#[derive(Clone, Copy, Debug)]
struct CPlane {
    normal: Vec3,
    w: f64,
}

impl CPlane {
    fn from_points(a: Vec3, b: Vec3, c: Vec3) -> Option<Self> {
        let normal = b.sub(a).cross(c.sub(a)).normalized()?;
        Some(Self { normal, w: normal.dot(a) })
    }

    fn flip(&mut self) {
        self.normal = self.normal.mul(-1.0);
        self.w = -self.w;
    }

    fn split_polygon(
        &self,
        polygon: &CPoly,
        coplanar_front: &mut Vec<CPoly>,
        coplanar_back: &mut Vec<CPoly>,
        front: &mut Vec<CPoly>,
        back: &mut Vec<CPoly>,
    ) {
        const COPLANAR: u8 = 0;
        const FRONT: u8 = 1;
        const BACK: u8 = 2;
        const SPANNING: u8 = 3;
        let mut poly_type = 0u8;
        let mut types = Vec::with_capacity(polygon.vertices.len());
        for v in &polygon.vertices {
            let t = self.normal.dot(*v) - self.w;
            let ty = if t < -CSG_EPS {
                BACK
            } else if t > CSG_EPS {
                FRONT
            } else {
                COPLANAR
            };
            poly_type |= ty;
            types.push(ty);
        }
        match poly_type {
            COPLANAR => {
                if self.normal.dot(polygon.plane.normal) > 0.0 {
                    coplanar_front.push(polygon.clone());
                } else {
                    coplanar_back.push(polygon.clone());
                }
            }
            FRONT => front.push(polygon.clone()),
            BACK => back.push(polygon.clone()),
            _ => {
                let mut f: Vec<Vec3> = Vec::new();
                let mut b: Vec<Vec3> = Vec::new();
                let len = polygon.vertices.len();
                for i in 0..len {
                    let j = (i + 1) % len;
                    let ti = types[i];
                    let tj = types[j];
                    let vi = polygon.vertices[i];
                    let vj = polygon.vertices[j];
                    if ti != BACK {
                        f.push(vi);
                    }
                    if ti != FRONT {
                        b.push(vi);
                    }
                    if (ti | tj) == SPANNING {
                        let denom = self.normal.dot(vj.sub(vi));
                        if denom.abs() > 1e-15 {
                            let t = (self.w - self.normal.dot(vi)) / denom;
                            let v = vi.lerp(vj, t.clamp(0.0, 1.0));
                            f.push(v);
                            b.push(v);
                        }
                    }
                }
                if f.len() >= 3 {
                    front.push(CPoly { vertices: f, plane: polygon.plane });
                }
                if b.len() >= 3 {
                    back.push(CPoly { vertices: b, plane: polygon.plane });
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
struct CPoly {
    vertices: Vec<Vec3>,
    plane: CPlane,
}

impl CPoly {
    fn from_triangle(a: Vec3, b: Vec3, c: Vec3) -> Option<Self> {
        let plane = CPlane::from_points(a, b, c)?;
        Some(Self { vertices: vec![a, b, c], plane })
    }

    fn flip(&mut self) {
        self.vertices.reverse();
        self.plane.flip();
    }
}

#[derive(Clone, Debug)]
enum CsgNode {
    Empty,
    Branch(Box<CsgBranch>),
}

#[derive(Clone, Debug)]
struct CsgBranch {
    plane: CPlane,
    front: CsgNode,
    back: CsgNode,
    polygons: Vec<CPoly>,
}

impl CsgNode {
    fn from_polygons(polygons: Vec<CPoly>) -> Self {
        Self::build(polygons, 0)
    }

    fn build(polygons: Vec<CPoly>, depth: usize) -> Self {
        if polygons.is_empty() {
            return Self::Empty;
        }
        if depth > 512 {
            // Fail-safe: remaining polygons become a single coplanar bucket at this plane.
            return Self::Branch(Box::new(CsgBranch {
                plane: polygons[0].plane,
                front: Self::Empty,
                back: Self::Empty,
                polygons,
            }));
        }
        let plane = polygons[0].plane;
        let mut node_cf = Vec::new();
        let mut node_cb = Vec::new();
        let mut front_polys = Vec::new();
        let mut back_polys = Vec::new();
        for p in polygons {
            plane.split_polygon(&p, &mut node_cf, &mut node_cb, &mut front_polys, &mut back_polys);
        }
        let mut node_polys = node_cf;
        node_polys.extend(node_cb);
        let front = if front_polys.is_empty() {
            Self::Empty
        } else {
            Self::build(front_polys, depth + 1)
        };
        let back = if back_polys.is_empty() {
            Self::Empty
        } else {
            Self::build(back_polys, depth + 1)
        };
        Self::Branch(Box::new(CsgBranch { plane, front, back, polygons: node_polys }))
    }

    fn invert(&mut self) {
        if let Self::Branch(b) = self {
            for p in &mut b.polygons {
                p.flip();
            }
            b.plane.flip();
            b.front.invert();
            b.back.invert();
            std::mem::swap(&mut b.front, &mut b.back);
        }
    }

    fn clipped_polygons(&self, polygons: Vec<CPoly>, depth: usize) -> Vec<CPoly> {
        if depth > 512 {
            return polygons;
        }
        match self {
            Self::Empty => polygons,
            Self::Branch(b) => {
                let mut coplanar_front = Vec::new();
                let mut coplanar_back = Vec::new();
                let mut split_front = Vec::new();
                let mut split_back = Vec::new();
                for p in polygons {
                    b.plane.split_polygon(
                        &p,
                        &mut coplanar_front,
                        &mut coplanar_back,
                        &mut split_front,
                        &mut split_back,
                    );
                }
                let mut front_in = coplanar_front;
                front_in.extend(split_front);
                let mut back_in = coplanar_back;
                back_in.extend(split_back);
                let mut front = b.front.clipped_polygons(front_in, depth + 1);
                let mut back = match &b.back {
                    Self::Empty => Vec::new(),
                    node => node.clipped_polygons(back_in, depth + 1),
                };
                front.append(&mut back);
                front
            }
        }
    }

    fn clip_to(&mut self, bsp: &CsgNode) {
        if let Self::Branch(b) = self {
            b.polygons = bsp.clipped_polygons(std::mem::take(&mut b.polygons), 0);
            b.front.clip_to(bsp);
            b.back.clip_to(bsp);
        }
    }

    fn all_polygons(&self) -> Vec<CPoly> {
        let mut out = Vec::new();
        self.collect_polygons(&mut out);
        out
    }

    fn collect_polygons(&self, out: &mut Vec<CPoly>) {
        if let Self::Branch(b) = self {
            out.extend(b.polygons.iter().cloned());
            b.front.collect_polygons(out);
            b.back.collect_polygons(out);
        }
    }

    fn build_into(&mut self, polygons: Vec<CPoly>, depth: usize) {
        if polygons.is_empty() {
            return;
        }
        if depth > 512 {
            return;
        }
        if matches!(self, Self::Empty) {
            *self = Self::from_polygons(polygons);
            return;
        }
        if let Self::Branch(b) = self {
            let mut coplanar = Vec::new();
            let mut coplanar_other = Vec::new();
            let mut front = Vec::new();
            let mut back = Vec::new();
            for p in polygons {
                b.plane.split_polygon(
                    &p,
                    &mut coplanar,
                    &mut coplanar_other,
                    &mut front,
                    &mut back,
                );
            }
            b.polygons.extend(coplanar);
            b.polygons.extend(coplanar_other);
            if !front.is_empty() {
                b.front.build_into(front, depth + 1);
            }
            if !back.is_empty() {
                b.back.build_into(back, depth + 1);
            }
        }
    }
}

fn mesh_to_polys(mesh: &CadMesh) -> Result<Vec<CPoly>, CadError> {
    mesh.validate()?;
    if mesh.triangles.len() > CSG_MAX_OPERAND_TRIANGLES {
        return Err(CadError::new(
            "LIMIT_EXCEEDED",
            format!(
                "CSG operand has {} triangles (max {CSG_MAX_OPERAND_TRIANGLES}); reduce primitive segments",
                mesh.triangles.len()
            ),
        ));
    }
    let mut out = Vec::with_capacity(mesh.triangles.len());
    for t in &mesh.triangles {
        let a = Vec3::from_arr(mesh.vertices[t[0] as usize]);
        let b = Vec3::from_arr(mesh.vertices[t[1] as usize]);
        let c = Vec3::from_arr(mesh.vertices[t[2] as usize]);
        if let Some(poly) = CPoly::from_triangle(a, b, c) {
            out.push(poly);
        }
    }
    if out.is_empty() {
        return Err(CadError::new("INVALID_ARGUMENT", "CSG operand has no valid faces"));
    }
    Ok(out)
}

fn intern_vertex(
    p: Vec3,
    quant: f64,
    vertex_map: &mut BTreeMap<(i64, i64, i64), u32>,
    vertices: &mut Vec<[f64; 3]>,
) -> u32 {
    let key = (
        (p.x * quant).round() as i64,
        (p.y * quant).round() as i64,
        (p.z * quant).round() as i64,
    );
    if let Some(idx) = vertex_map.get(&key) {
        return *idx;
    }
    let idx = vertices.len() as u32;
    vertices.push([p.x, p.y, p.z]);
    vertex_map.insert(key, idx);
    idx
}

fn polys_to_mesh(polys: &[CPoly]) -> Result<CadMesh, CadError> {
    let quant = 1e7;
    let mut vertex_map: BTreeMap<(i64, i64, i64), u32> = BTreeMap::new();
    let mut vertices: Vec<[f64; 3]> = Vec::new();
    let mut triangles: Vec<[u32; 3]> = Vec::new();
    for poly in polys {
        if poly.vertices.len() < 3 {
            continue;
        }
        let idx: Vec<u32> = poly
            .vertices
            .iter()
            .map(|v| intern_vertex(*v, quant, &mut vertex_map, &mut vertices))
            .collect();
        for i in 1..idx.len() - 1 {
            let t = [idx[0], idx[i], idx[i + 1]];
            if t[0] == t[1] || t[1] == t[2] || t[0] == t[2] {
                continue;
            }
            let a = Vec3::from_arr(vertices[t[0] as usize]);
            let b = Vec3::from_arr(vertices[t[1] as usize]);
            let c = Vec3::from_arr(vertices[t[2] as usize]);
            if b.sub(a).cross(c.sub(a)).length() * 0.5 <= 1e-12 {
                continue;
            }
            if triangles.len() >= MAX_CAD_TRIANGLES {
                return Err(CadError::new("LIMIT_EXCEEDED", "CSG result exceeds triangle limit"));
            }
            triangles.push(t);
        }
    }
    if vertices.is_empty() || triangles.is_empty() {
        return Err(CadError::new("INVALID_ARGUMENT", "CSG operation produced empty geometry"));
    }
    // Compact unused vertices deterministically.
    let mut remap: BTreeMap<u32, u32> = BTreeMap::new();
    let mut compact_vertices = Vec::new();
    let mut remapped_tris = Vec::with_capacity(triangles.len());
    for t in triangles {
        let mut nt = [0u32; 3];
        for (k, old) in t.iter().enumerate() {
            let new_idx = *remap.entry(*old).or_insert_with(|| {
                let idx = compact_vertices.len() as u32;
                compact_vertices.push(vertices[*old as usize]);
                idx
            });
            nt[k] = new_idx;
        }
        remapped_tris.push(nt);
    }
    let mut mesh = CadMesh {
        vertices: compact_vertices,
        triangles: remapped_tris,
    };
    mesh.validate()?;
    mesh.fix_orientation();
    Ok(mesh)
}

fn csg_operate(a: &CadMesh, b: &CadMesh, op: &str) -> Result<CadMesh, CadError> {
    let pa = mesh_to_polys(a)?;
    let pb = mesh_to_polys(b)?;
    let mut na = CsgNode::from_polygons(pa);
    let mut nb = CsgNode::from_polygons(pb);
    let result = match op {
        "union" => {
            na.clip_to(&nb);
            nb.clip_to(&na);
            nb.invert();
            nb.clip_to(&na);
            nb.invert();
            na.build_into(nb.all_polygons(), 0);
            na.all_polygons()
        }
        "difference" => {
            na.invert();
            na.clip_to(&nb);
            nb.clip_to(&na);
            nb.invert();
            nb.clip_to(&na);
            nb.invert();
            na.build_into(nb.all_polygons(), 0);
            na.invert();
            na.all_polygons()
        }
        "intersection" => {
            na.invert();
            nb.clip_to(&na);
            nb.invert();
            na.clip_to(&nb);
            nb.clip_to(&na);
            na.build_into(nb.all_polygons(), 0);
            na.invert();
            na.all_polygons()
        }
        _ => {
            return Err(CadError::new(
                "INVALID_ARGUMENT",
                "CSG op must be union, difference, or intersection",
            ));
        }
    };
    polys_to_mesh(&result)
}

// ============================================================================
// CAD document model and authenticated persistence
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CadBody {
    pub body_id: String,
    pub name: String,
    pub color: String,
    pub mesh_hash: String,
    pub triangle_count: u32,
    pub vertex_count: u32,
}

impl CadBody {
    fn validate(&self, ctx: &str) -> Result<(), CadError> {
        validate_id(&self.body_id, &format!("{ctx}.body_id"))?;
        validate_required_name(&self.name, &format!("{ctx}.name"))?;
        validate_cad_color(&self.color, &format!("{ctx}.color"))?;
        if !digest(&self.mesh_hash) || self.triangle_count == 0 || self.vertex_count == 0 {
            return Err(CadError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}: invalid mesh reference/counts"),
            ));
        }
        if self.triangle_count as usize > MAX_CAD_TRIANGLES
            || self.vertex_count as usize > MAX_CAD_VERTICES
        {
            return Err(CadError::new("LIMIT_EXCEEDED", format!("{ctx}: mesh counts exceed limits")));
        }
        Ok(())
    }

    fn to_json(&self) -> Json {
        Json::Object(vec![
            ("body_id".into(), Json::Str(self.body_id.clone())),
            ("name".into(), Json::Str(self.name.clone())),
            ("color".into(), Json::Str(self.color.clone())),
            ("mesh_hash".into(), Json::Str(self.mesh_hash.clone())),
            ("triangle_count".into(), Json::Uint(u64::from(self.triangle_count))),
            ("vertex_count".into(), Json::Uint(u64::from(self.vertex_count))),
        ])
    }

    fn from_json(j: &Json, ctx: &str) -> Result<Self, CadError> {
        const KEYS: [&str; 6] = [
            "body_id",
            "name",
            "color",
            "mesh_hash",
            "triangle_count",
            "vertex_count",
        ];
        let fields = json_obj(j, ctx)?;
        expect_keys(fields, &KEYS, ctx)?;
        let body = Self {
            body_id: j_str(field(fields, "body_id", ctx)?, "body.body_id")?.to_owned(),
            name: j_str(field(fields, "name", ctx)?, "body.name")?.to_owned(),
            color: j_str(field(fields, "color", ctx)?, "body.color")?.to_owned(),
            mesh_hash: j_str(field(fields, "mesh_hash", ctx)?, "body.mesh_hash")?.to_owned(),
            triangle_count: j_u32(field(fields, "triangle_count", ctx)?, "body.triangle_count")?,
            vertex_count: j_u32(field(fields, "vertex_count", ctx)?, "body.vertex_count")?,
        };
        body.validate(ctx)?;
        Ok(body)
    }
}

fn validate_cad_color(color: &str, ctx: &str) -> Result<(), CadError> {
    let bytes = color.as_bytes();
    if bytes.len() != 7
        || bytes[0] != b'#'
        || !bytes[1..].iter().all(|b| b.is_ascii_hexdigit())
    {
        return Err(CadError::new(
            "INVALID_ARGUMENT",
            format!("{ctx} must be `#RRGGBB` hex color"),
        ));
    }
    Ok(())
}

fn normalize_color(color: Option<&str>, default_palette_idx: usize) -> Result<String, CadError> {
    let palette = [
        "#5AA9E6", "#F6AE2D", "#7BD389", "#E06377", "#B39DDB", "#67C6C2", "#D8A48F",
        "#9EA7B3",
    ];
    match color {
        Some(c) => {
            validate_cad_color(c, "color")?;
            Ok(c.to_ascii_lowercase())
        }
        None => Ok(palette[default_palette_idx % palette.len()].to_string()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CadDocument {
    pub format_version: u32,
    pub doc_id: String,
    pub name: String,
    pub units: String,
    pub created_epoch_ms: u64,
    pub updated_epoch_ms: u64,
    pub bodies: Vec<CadBody>,
}

impl CadDocument {
    pub fn canonical_json(&self) -> String {
        self.to_json().stringify()
    }

    fn to_json(&self) -> Json {
        Json::Object(vec![
            ("format_version".into(), Json::Uint(u64::from(self.format_version))),
            ("doc_id".into(), Json::Str(self.doc_id.clone())),
            ("name".into(), Json::Str(self.name.clone())),
            ("units".into(), Json::Str(self.units.clone())),
            ("created_epoch_ms".into(), Json::Uint(self.created_epoch_ms)),
            ("updated_epoch_ms".into(), Json::Uint(self.updated_epoch_ms)),
            ("bodies".into(), Json::Array(self.bodies.iter().map(CadBody::to_json).collect())),
        ])
    }

    pub fn validate(&self) -> Result<(), CadError> {
        if self.format_version != CAD_DOC_FORMAT_VERSION {
            return Err(CadError::new(
                "INVALID_ARGUMENT",
                format!(
                    "unsupported CAD document format_version {} (expected {CAD_DOC_FORMAT_VERSION})",
                    self.format_version
                ),
            ));
        }
        validate_id(&self.doc_id, "doc.doc_id")?;
        validate_required_name(&self.name, "doc.name")?;
        if self.units != "mm" {
            return Err(CadError::new("INVALID_ARGUMENT", "CAD units must be `mm`"));
        }
        if self.created_epoch_ms == 0 || self.updated_epoch_ms < self.created_epoch_ms {
            return Err(CadError::new("INVALID_ARGUMENT", "CAD document timestamps invalid"));
        }
        if self.bodies.len() > MAX_CAD_BODIES {
            return Err(CadError::new(
                "LIMIT_EXCEEDED",
                format!("CAD document exceeds {MAX_CAD_BODIES} bodies"),
            ));
        }
        let mut ids = BTreeSet::new();
        for (i, body) in self.bodies.iter().enumerate() {
            body.validate(&format!("doc.bodies[{i}]"))?;
            if !ids.insert(body.body_id.as_str()) {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    format!("duplicate body_id `{}`", body.body_id),
                ));
            }
        }
        Ok(())
    }

    pub fn from_json_str(text: &str) -> Result<Self, CadError> {
        if text.len() > MAX_CAD_DOC_BYTES {
            return Err(CadError::new("LIMIT_EXCEEDED", "CAD document exceeds size bound"));
        }
        let root = parse_json(text)?;
        let fields = json_obj(&root, "cad_doc")?;
        const KEYS: [&str; 7] = [
            "format_version",
            "doc_id",
            "name",
            "units",
            "created_epoch_ms",
            "updated_epoch_ms",
            "bodies",
        ];
        expect_keys(fields, &KEYS, "cad_doc")?;
        let bodies_json = match field(fields, "bodies", "cad_doc")? {
            Json::Array(items) => items,
            _ => return Err(CadError::new("INVALID_ARGUMENT", "cad_doc.bodies must be an array")),
        };
        let mut bodies = Vec::with_capacity(bodies_json.len());
        for (i, bj) in bodies_json.iter().enumerate() {
            bodies.push(CadBody::from_json(bj, &format!("cad_doc.bodies[{i}]"))?);
        }
        let doc = Self {
            format_version: j_u32(field(fields, "format_version", "cad_doc")?, "format_version")?,
            doc_id: j_str(field(fields, "doc_id", "cad_doc")?, "doc_id")?.to_owned(),
            name: j_str(field(fields, "name", "cad_doc")?, "name")?.to_owned(),
            units: j_str(field(fields, "units", "cad_doc")?, "units")?.to_owned(),
            created_epoch_ms: j_u64(
                field(fields, "created_epoch_ms", "cad_doc")?,
                "created_epoch_ms",
            )?,
            updated_epoch_ms: j_u64(
                field(fields, "updated_epoch_ms", "cad_doc")?,
                "updated_epoch_ms",
            )?,
            bodies,
        };
        doc.validate()?;
        Ok(doc)
    }
}

#[derive(Clone, Debug, Default)]
struct CadLedger {
    state: CadLedgerState,
}

#[derive(Clone, Debug, Default)]
struct CadLedgerState {
    docs: BTreeMap<String, String>,
    doc_seqs: BTreeMap<String, u64>,
}

impl Stream for CadLedger {
    const NAME: &'static str = CAD_LEDGER_STREAM_NAME;
    const LIMIT: u64 = 2048;

    fn apply(
        &mut self,
        _signer: &sealed::Signer,
        seq: u64,
        kind: &str,
        fields: &[&str],
    ) -> Result<(), crate::maia_ir::MaiaError> {
        match (kind, fields) {
            ("doc", [doc_id, snapshot_hash]) => {
                if !id(doc_id) || !digest(snapshot_hash) {
                    return Err(invalid("invalid CAD ledger event"));
                }
                if !self.state.docs.contains_key(*doc_id) && self.state.docs.len() >= MAX_CAD_DOCS {
                    return Err(blocked("CAD document limit reached"));
                }
                if self.state.docs.get(*doc_id).is_some_and(|prev| prev == snapshot_hash) {
                    return Err(blocked("CAD snapshot already published"));
                }
                self.state.docs.insert((*doc_id).to_owned(), (*snapshot_hash).to_owned());
                self.state.doc_seqs.insert((*doc_id).to_owned(), seq);
                Ok(())
            }
            _ => Err(invalid("unknown CAD ledger event")),
        }
    }
}

fn cad_dir(root: &Path, sub: Option<&str>) -> Result<PathBuf, CadError> {
    let wright = root.join(".wright");
    ensure_private_dir(&wright)?;
    let base = root.join(CAD_DIR);
    ensure_private_dir(&base)?;
    match sub {
        None => Ok(base),
        Some(sub) => {
            if sub.is_empty() || sub.contains('/') || sub.contains("..") {
                return Err(CadError::new("INVALID_ARGUMENT", "invalid CAD subdir"));
            }
            let dir = base.join(sub);
            ensure_private_dir(&dir)?;
            Ok(dir)
        }
    }
}

/// Provision the sealed CAD ledger and private CAD directories.
pub fn initialize_cad_store(workspace_root: &Path) -> Result<(), CadError> {
    let root = verify_workspace_root(workspace_root)?;
    sealed::provision_journal_named(&root, CAD_LEDGER_STREAM_NAME)?;
    let _ = cad_dir(&root, Some("docs"))?;
    let _ = cad_dir(&root, Some("meshes"))?;
    let _ = cad_dir(&root, Some("exports"))?;
    Ok(())
}

fn read_cad_ledger(root: &Path) -> Result<CadLedgerState, CadError> {
    let (ledger, _anchor) = journal::read::<CadLedger>(root)?;
    Ok(ledger.state)
}

fn store_mesh(root: &Path, mesh: &CadMesh) -> Result<String, CadError> {
    mesh.validate()?;
    let bytes = mesh.encode();
    if bytes.len() > MAX_MESH_BLOB_BYTES {
        return Err(CadError::new("LIMIT_EXCEEDED", "encoded mesh exceeds blob bound"));
    }
    let hash = blake3_hex(&bytes);
    let dir = cad_dir(root, Some("meshes"))?;
    publish_content_addressed(&dir, &hash, "wcadm", &bytes)?;
    Ok(hash)
}

fn load_mesh(root: &Path, hash: &str) -> Result<CadMesh, CadError> {
    if !digest(hash) {
        return Err(CadError::new("INVALID_ARGUMENT", "invalid mesh hash"));
    }
    let dir = cad_dir(root, Some("meshes"))?;
    let placement = dir.join(format!("{hash}.wcadm"));
    let bytes = read_bounded_private_file(&placement, MAX_MESH_BLOB_BYTES)?;
    if blake3_hex(&bytes) != hash {
        return Err(CadError::new("INTEGRITY_ERROR", "CAD mesh blob hash mismatch"));
    }
    CadMesh::decode(&bytes)
}

fn doc_snapshot_path(root: &Path, doc_id: &str, hash: &str) -> Result<PathBuf, CadError> {
    validate_id(doc_id, "doc_id")?;
    if !digest(hash) {
        return Err(CadError::new("INVALID_ARGUMENT", "invalid CAD snapshot hash"));
    }
    let dir = cad_dir(root, Some("docs"))?.join(doc_id);
    ensure_private_dir(&dir)?;
    Ok(dir.join(format!("{hash}.json")))
}

fn commit_cad_snapshot(
    root: &Path,
    doc: &CadDocument,
) -> Result<(CadDocument, String, u64), CadError> {
    doc.validate()?;
    let json = doc.canonical_json();
    if json.len() > MAX_CAD_DOC_BYTES {
        return Err(CadError::new("LIMIT_EXCEEDED", "CAD document exceeds size bound"));
    }
    let hash = blake3_hex(json.as_bytes());
    let dir = cad_dir(root, Some("docs"))?.join(&doc.doc_id);
    ensure_private_dir(&dir)?;
    publish_content_addressed(&dir, &hash, "json", json.as_bytes())?;
    let updated = journal::update::<CadLedger, _>(root, |edit| {
        if edit.state.state.docs.get(&doc.doc_id) == Some(&hash) {
            return Ok(*edit.state.state.doc_seqs.get(&doc.doc_id).unwrap_or(&0));
        }
        let (ledger, _anchor) = edit.append("doc", &[&doc.doc_id, &hash])?;
        Ok(*ledger
            .state
            .doc_seqs
            .get(&doc.doc_id)
            .ok_or_else(|| invalid("CAD head missing after commit"))?)
    })?;
    Ok((doc.clone(), hash, updated))
}

fn load_cad_snapshot(root: &Path, doc_id: &str) -> Result<(CadDocument, String, u64), CadError> {
    validate_id(doc_id, "doc_id")?;
    let ledger = read_cad_ledger(root)?;
    let hash = ledger
        .docs
        .get(doc_id)
        .ok_or_else(|| CadError::new("NOT_FOUND", format!("unknown CAD document `{doc_id}`")))?
        .clone();
    let seq = *ledger.doc_seqs.get(doc_id).unwrap_or(&0);
    let path = doc_snapshot_path(root, doc_id, &hash)?;
    let bytes = read_bounded_private_file(&path, MAX_CAD_DOC_BYTES)?;
    if blake3_hex(&bytes) != hash {
        return Err(CadError::new("INTEGRITY_ERROR", "CAD snapshot hash mismatch"));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| CadError::new("INTEGRITY_ERROR", "CAD snapshot is not UTF-8"))?;
    let doc = CadDocument::from_json_str(text)?;
    if doc.doc_id != doc_id {
        return Err(CadError::new(
            "INTEGRITY_ERROR",
            "CAD snapshot id does not match authenticated head",
        ));
    }
    Ok((doc, hash, seq))
}

fn append_body_with_mesh(
    root: &Path,
    doc: &mut CadDocument,
    name: String,
    color: Option<&str>,
    mesh: &CadMesh,
) -> Result<usize, CadError> {
    mesh.validate()?;
    if doc.bodies.len() >= MAX_CAD_BODIES {
        return Err(CadError::new(
            "LIMIT_EXCEEDED",
            format!("CAD body limit reached ({MAX_CAD_BODIES})"),
        ));
    }
    validate_required_name(&name, "name")?;
    let mesh_hash = store_mesh(root, mesh)?;
    let mut max_num = 0u64;
    for b in &doc.bodies {
        if let Some(rest) = b.body_id.strip_prefix("body-")
            && let Ok(n) = rest.parse::<u64>()
        {
            max_num = max_num.max(n);
        }
    }
    let body_id = format!("body-{:04}", max_num + 1);
    let color = normalize_color(color, doc.bodies.len())?;
    doc.bodies.push(CadBody {
        body_id,
        name,
        color,
        mesh_hash,
        triangle_count: u32::try_from(mesh.triangle_count())
            .map_err(|_| CadError::new("LIMIT_EXCEEDED", "triangle count overflow"))?,
        vertex_count: u32::try_from(mesh.vertex_count())
            .map_err(|_| CadError::new("LIMIT_EXCEEDED", "vertex count overflow"))?,
    });
    Ok(doc.bodies.len() - 1)
}

pub fn create_cad_document(
    workspace_root: &Path,
    name: &str,
) -> Result<(CadDocument, String, u64), CadError> {
    let root = verify_workspace_root(workspace_root)?;
    let ledger = read_cad_ledger(&root)?;
    validate_required_name(name, "name")?;
    let ts = timestamp_ms()?;
    let mut chosen = None;
    for attempt in 0..16u64 {
        let seed = format!(
            "{name}:{ts}:{}:{attempt}:{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let hex = blake3_hex(seed.as_bytes());
        let id = format!("cad-{}", &hex[..12]);
        if !ledger.docs.contains_key(&id) {
            chosen = Some(id);
            break;
        }
    }
    let doc_id = chosen.ok_or_else(|| CadError::new("IO_ERROR", "unable to allocate CAD document id"))?;
    let doc = CadDocument {
        format_version: CAD_DOC_FORMAT_VERSION,
        doc_id,
        name: name.to_string(),
        units: "mm".into(),
        created_epoch_ms: ts,
        updated_epoch_ms: ts,
        bodies: Vec::new(),
    };
    doc.validate()?;
    commit_cad_snapshot(&root, &doc)
}

pub fn load_cad_document(
    workspace_root: &Path,
    doc_id: &str,
) -> Result<(CadDocument, String, u64), CadError> {
    let root = verify_workspace_root(workspace_root)?;
    load_cad_snapshot(&root, doc_id)
}

pub fn save_cad_document(
    workspace_root: &Path,
    doc: &CadDocument,
) -> Result<(CadDocument, String, u64), CadError> {
    let root = verify_workspace_root(workspace_root)?;
    let _ledger = read_cad_ledger(&root)?;
    let mut doc = doc.clone();
    doc.validate()?;
    for body in &doc.bodies {
        let dir = cad_dir(&root, Some("meshes"))?;
        let path = dir.join(format!("{}.wcadm", body.mesh_hash));
        if !path.is_file() {
            return Err(CadError::new(
                "INTEGRITY_ERROR",
                format!("body {} mesh blob missing", body.body_id),
            ));
        }
    }
    let ts = timestamp_ms()?;
    doc.updated_epoch_ms = ts.max(doc.updated_epoch_ms.saturating_add(1)).max(doc.created_epoch_ms);
    doc.validate()?;
    commit_cad_snapshot(&root, &doc)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CadDocSummary {
    pub doc_id: String,
    pub name: String,
    pub snapshot_hash: String,
    pub seq: u64,
    pub updated_epoch_ms: u64,
    pub body_count: u32,
}

pub fn list_cad_documents(workspace_root: &Path) -> Result<Vec<CadDocSummary>, CadError> {
    let root = verify_workspace_root(workspace_root)?;
    let ledger = read_cad_ledger(&root)?;
    let mut out = Vec::with_capacity(ledger.docs.len());
    for doc_id in ledger.docs.keys() {
        let (doc, hash, seq) = load_cad_snapshot(&root, doc_id)?;
        out.push(CadDocSummary {
            doc_id: doc.doc_id.clone(),
            name: doc.name.clone(),
            snapshot_hash: hash,
            seq,
            updated_epoch_ms: doc.updated_epoch_ms,
            body_count: doc.bodies.len() as u32,
        });
    }
    Ok(out)
}

// ============================================================================
// CAD document operations
// ============================================================================

fn json_f64_array(j: &Json, len: usize, ctx: &str) -> Result<Vec<f64>, CadError> {
    let Json::Array(items) = j else {
        return Err(CadError::new("INVALID_ARGUMENT", format!("{ctx} must be an array")));
    };
    if items.len() != len {
        return Err(CadError::new(
            "INVALID_ARGUMENT",
            format!("{ctx} must contain {len} numbers"),
        ));
    }
    let mut out = Vec::with_capacity(len);
    for (i, item) in items.iter().enumerate() {
        let v = match item {
            Json::Uint(n) => *n as f64,
            Json::Int(n) => *n as f64,
            Json::Float(v) => *v,
            _ => {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    format!("{ctx}[{i}] must be a number"),
                ));
            }
        };
        if !v.is_finite() {
            return Err(CadError::new("INVALID_ARGUMENT", format!("{ctx}[{i}] non-finite")));
        }
        out.push(v);
    }
    Ok(out)
}

fn json_number(j: &Json, ctx: &str) -> Result<f64, CadError> {
    let v = match j {
        Json::Uint(n) => *n as f64,
        Json::Int(n) => *n as f64,
        Json::Float(v) => *v,
        _ => return Err(CadError::new("INVALID_ARGUMENT", format!("{ctx} must be a number"))),
    };
    if !v.is_finite() {
        return Err(CadError::new("INVALID_ARGUMENT", format!("{ctx} non-finite")));
    }
    Ok(v)
}

fn params_obj<'a>(fields: &'a [(String, Json)], ctx: &str) -> Result<&'a [(String, Json)], CadError> {
    let p = field(fields, "params", ctx)?;
    Ok(json_obj(p, "params")?)
}

fn primitive_from_params(shape: &str, params: &[(String, Json)]) -> Result<CadMesh, CadError> {
    match shape {
        "box" => {
            expect_keys(params, &["size_x", "size_y", "size_z"], "params")?;
            box_mesh(
                json_number(field(params, "size_x", "params")?, "size_x")?,
                json_number(field(params, "size_y", "params")?, "size_y")?,
                json_number(field(params, "size_z", "params")?, "size_z")?,
            )
        }
        "cylinder" => {
            expect_keys(params, &["radius", "height", "segments"], "params")?;
            cylinder_mesh(
                json_number(field(params, "radius", "params")?, "radius")?,
                json_number(field(params, "height", "params")?, "height")?,
                j_u32(field(params, "segments", "params")?, "segments")?,
            )
        }
        "cone" => {
            expect_keys(params, &["radius", "height", "segments"], "params")?;
            cone_mesh(
                json_number(field(params, "radius", "params")?, "radius")?,
                json_number(field(params, "height", "params")?, "height")?,
                j_u32(field(params, "segments", "params")?, "segments")?,
            )
        }
        "sphere" => {
            expect_keys(params, &["radius", "lat_segments", "lon_segments"], "params")?;
            sphere_mesh(
                json_number(field(params, "radius", "params")?, "radius")?,
                j_u32(field(params, "lat_segments", "params")?, "lat_segments")?,
                j_u32(field(params, "lon_segments", "params")?, "lon_segments")?,
            )
        }
        "torus" => {
            expect_keys(
                params,
                &["major_radius", "minor_radius", "major_segments", "minor_segments"],
                "params",
            )?;
            torus_mesh(
                json_number(field(params, "major_radius", "params")?, "major_radius")?,
                json_number(field(params, "minor_radius", "params")?, "minor_radius")?,
                j_u32(field(params, "major_segments", "params")?, "major_segments")?,
                j_u32(field(params, "minor_segments", "params")?, "minor_segments")?,
            )
        }
        "wedge" => {
            expect_keys(params, &["size_x", "size_y", "size_z"], "params")?;
            wedge_mesh(
                json_number(field(params, "size_x", "params")?, "size_x")?,
                json_number(field(params, "size_y", "params")?, "size_y")?,
                json_number(field(params, "size_z", "params")?, "size_z")?,
            )
        }
        "tube" => {
            expect_keys(
                params,
                &["outer_radius", "inner_radius", "height", "segments"],
                "params",
            )?;
            tube_mesh(
                json_number(field(params, "outer_radius", "params")?, "outer_radius")?,
                json_number(field(params, "inner_radius", "params")?, "inner_radius")?,
                json_number(field(params, "height", "params")?, "height")?,
                j_u32(field(params, "segments", "params")?, "segments")?,
            )
        }
        "capsule" => {
            expect_keys(params, &["radius", "height", "segments"], "params")?;
            capsule_mesh(
                json_number(field(params, "radius", "params")?, "radius")?,
                json_number(field(params, "height", "params")?, "height")?,
                j_u32(field(params, "segments", "params")?, "segments")?,
            )
        }
        _ => Err(CadError::new(
            "INVALID_ARGUMENT",
            format!(
                "unknown primitive `{shape}` (expected box|cylinder|cone|sphere|torus|wedge|tube|capsule)"
            ),
        )),
    }
}

fn parse_points_array(j: &Json, ctx: &str, max_points: usize) -> Result<Vec<[f64; 2]>, CadError> {
    let Json::Array(items) = j else {
        return Err(CadError::new("INVALID_ARGUMENT", format!("{ctx} must be an array")));
    };
    if items.len() < 2 || items.len() > max_points {
        return Err(CadError::new(
            "INVALID_ARGUMENT",
            format!("{ctx} requires 2..={max_points} points"),
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let vals = json_f64_array(item, 2, &format!("{ctx}[{i}]"))?;
        out.push([vals[0], vals[1]]);
    }
    Ok(out)
}

fn parse_transform_arrays(
    fields: &[(String, Json)],
) -> Result<([f64; 3], [f64; 3], [f64; 3]), CadError> {
    let translate: [f64; 3] = fields
        .iter()
        .find(|(k, _)| k == "translate")
        .map(|(_, v)| json_f64_array(v, 3, "translate"))
        .transpose()?
        .unwrap_or_else(|| vec![0.0, 0.0, 0.0])
        .try_into()
        .map_err(|_| CadError::new("INVALID_ARGUMENT", "translate must have 3 numbers"))?;
    let rotate: [f64; 3] = fields
        .iter()
        .find(|(k, _)| k == "rotate_deg")
        .map(|(_, v)| json_f64_array(v, 3, "rotate_deg"))
        .transpose()?
        .unwrap_or_else(|| vec![0.0, 0.0, 0.0])
        .try_into()
        .map_err(|_| CadError::new("INVALID_ARGUMENT", "rotate_deg must have 3 numbers"))?;
    let scale: [f64; 3] = fields
        .iter()
        .find(|(k, _)| k == "scale")
        .map(|(_, v)| json_f64_array(v, 3, "scale"))
        .transpose()?
        .unwrap_or_else(|| vec![1.0, 1.0, 1.0])
        .try_into()
        .map_err(|_| CadError::new("INVALID_ARGUMENT", "scale must have 3 numbers"))?;
    Ok((translate, rotate, scale))
}

fn derived_body_name(base: &str, suffix: &str) -> String {
    let candidate = format!("{base} {suffix}");
    if candidate.len() <= 128
        && candidate.trim() == candidate
        && !candidate.chars().any(char::is_control)
    {
        candidate
    } else {
        format!("Body {suffix}").chars().take(128).collect()
    }
}

fn parse_obj_mesh(text: &str) -> Result<CadMesh, CadError> {
    let mut vertices: Vec<[f64; 3]> = Vec::new();
    let mut triangles: Vec<[u32; 3]> = Vec::new();
    for (line_no, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("v ") {
            let p: Vec<&str> = rest.split_whitespace().collect();
            if p.len() < 3 {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    format!("invalid OBJ vertex on line {}", line_no + 1),
                ));
            }
            let x: f64 = p[0].parse().map_err(|_| CadError::new("INVALID_ARGUMENT", "bad OBJ vertex"))?;
            let y: f64 = p[1].parse().map_err(|_| CadError::new("INVALID_ARGUMENT", "bad OBJ vertex"))?;
            let z: f64 = p[2].parse().map_err(|_| CadError::new("INVALID_ARGUMENT", "bad OBJ vertex"))?;
            if vertices.len() >= MAX_CAD_VERTICES {
                return Err(CadError::new("LIMIT_EXCEEDED", "OBJ vertex limit reached"));
            }
            vertices.push([x, y, z]);
        } else if let Some(rest) = line.strip_prefix("f ") {
            let mut idx = Vec::new();
            for tok in rest.split_whitespace() {
                let vtok = tok.split('/').next().unwrap_or("");
                let n: i64 = vtok.parse().map_err(|_| CadError::new("INVALID_ARGUMENT", "bad OBJ face"))?;
                if n == 0 {
                    return Err(CadError::new("INVALID_ARGUMENT", "OBJ face index 0 is invalid"));
                }
                let zero = if n > 0 {
                    n - 1
                } else {
                    (vertices.len() as i64) + n
                };
                if zero < 0 || zero >= vertices.len() as i64 {
                    return Err(CadError::new("INVALID_ARGUMENT", "OBJ face index out of range"));
                }
                idx.push(zero as u32);
            }
            if idx.len() < 3 {
                continue;
            }
            for i in 1..idx.len() - 1 {
                if triangles.len() >= MAX_CAD_TRIANGLES {
                    return Err(CadError::new("LIMIT_EXCEEDED", "OBJ face limit reached"));
                }
                triangles.push([idx[0], idx[i], idx[i + 1]]);
            }
        }
    }
    let mut mesh = CadMesh { vertices, triangles };
    mesh.validate()?;
    mesh.fix_orientation();
    Ok(mesh)
}

fn parse_stl_mesh(raw: &[u8]) -> Result<CadMesh, CadError> {
    let mut vertices: Vec<[f64; 3]> = Vec::new();
    let mut triangles: Vec<[u32; 3]> = Vec::new();
    let mut binary = false;
    if raw.len() >= 84 {
        let count = u32::from_le_bytes(raw[80..84].try_into().unwrap()) as u64;
        if 84 + count * 50 == raw.len() as u64 {
            binary = true;
        } else if !String::from_utf8_lossy(&raw[..raw.len().min(64)])
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("solid")
        {
            binary = true;
        }
    }
    if binary {
        let count = u32::from_le_bytes(raw[80..84].try_into().unwrap()) as usize;
        if count > MAX_CAD_TRIANGLES {
            return Err(CadError::new("LIMIT_EXCEEDED", "STL triangle limit reached"));
        }
        for i in 0..count {
            let rec = &raw[84 + i * 50..84 + (i + 1) * 50];
            for v in 0..3 {
                let mut f = [0.0f32; 3];
                for c in 0..3 {
                    let off = 12 + v * 12 + c * 4;
                    f[c] = f32::from_le_bytes(rec[off..off + 4].try_into().unwrap());
                }
                vertices.push([f[0] as f64, f[1] as f64, f[2] as f64]);
            }
            let base = (i * 3) as u32;
            triangles.push([base, base + 1, base + 2]);
        }
    } else {
        let text = String::from_utf8_lossy(raw);
        let mut cur: Vec<[f64; 3]> = Vec::new();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.to_ascii_lowercase().starts_with("vertex ") {
                let p: Vec<&str> = line.split_whitespace().collect();
                if p.len() >= 4 {
                    let x: f64 = p[1].parse().map_err(|_| CadError::new("INVALID_ARGUMENT", "bad STL vertex"))?;
                    let y: f64 = p[2].parse().map_err(|_| CadError::new("INVALID_ARGUMENT", "bad STL vertex"))?;
                    let z: f64 = p[3].parse().map_err(|_| CadError::new("INVALID_ARGUMENT", "bad STL vertex"))?;
                    cur.push([x, y, z]);
                }
            } else if line.to_ascii_lowercase().starts_with("endfacet") {
                if cur.len() >= 3 {
                    let base = vertices.len() as u32;
                    vertices.extend_from_slice(&cur[..3]);
                    triangles.push([base, base + 1, base + 2]);
                    if triangles.len() > MAX_CAD_TRIANGLES {
                        return Err(CadError::new("LIMIT_EXCEEDED", "STL triangle limit reached"));
                    }
                }
                cur.clear();
            }
        }
    }
    let mut mesh = CadMesh { vertices, triangles };
    mesh.validate()?;
    mesh.fix_orientation();
    Ok(mesh)
}

fn parse_ply_ascii(raw: &[u8]) -> Result<CadMesh, CadError> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| CadError::new("INVALID_ARGUMENT", "PLY is not ASCII UTF-8"))?;
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some("ply") {
        return Err(CadError::new("INVALID_ARGUMENT", "not a PLY file"));
    }
    let mut vertex_count = 0usize;
    let mut face_count = 0usize;
    for line in lines.by_ref() {
        let l = line.trim();
        if l == "end_header" {
            break;
        }
        let parts: Vec<&str> = l.split_whitespace().collect();
        if parts.len() >= 3 && parts[0] == "element" {
            match parts[1] {
                "vertex" => {
                    vertex_count = parts[2]
                        .parse()
                        .map_err(|_| CadError::new("INVALID_ARGUMENT", "bad PLY vertex count"))?;
                }
                "face" => {
                    face_count = parts[2]
                        .parse()
                        .map_err(|_| CadError::new("INVALID_ARGUMENT", "bad PLY face count"))?;
                }
                _ => {}
            }
        }
    }
    if vertex_count == 0 || vertex_count > MAX_CAD_VERTICES || face_count == 0 || face_count > MAX_CAD_TRIANGLES {
        return Err(CadError::new("LIMIT_EXCEEDED", "PLY counts out of bounds"));
    }
    let mut vertices = Vec::with_capacity(vertex_count);
    for _ in 0..vertex_count {
        let line = lines
            .next()
            .ok_or_else(|| CadError::new("INVALID_ARGUMENT", "truncated PLY vertex data"))?;
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() < 3 {
            return Err(CadError::new("INVALID_ARGUMENT", "invalid PLY vertex"));
        }
        let x: f64 = p[0].parse().map_err(|_| CadError::new("INVALID_ARGUMENT", "bad PLY vertex"))?;
        let y: f64 = p[1].parse().map_err(|_| CadError::new("INVALID_ARGUMENT", "bad PLY vertex"))?;
        let z: f64 = p[2].parse().map_err(|_| CadError::new("INVALID_ARGUMENT", "bad PLY vertex"))?;
        vertices.push([x, y, z]);
    }
    let mut triangles = Vec::new();
    for _ in 0..face_count {
        let line = lines
            .next()
            .ok_or_else(|| CadError::new("INVALID_ARGUMENT", "truncated PLY face data"))?;
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() < 4 {
            return Err(CadError::new("INVALID_ARGUMENT", "invalid PLY face"));
        }
        let n: usize = p[0].parse().map_err(|_| CadError::new("INVALID_ARGUMENT", "bad PLY face count"))?;
        if n < 3 || p.len() < 1 + n {
            return Err(CadError::new("INVALID_ARGUMENT", "invalid PLY polygon"));
        }
        let mut face_idx = Vec::with_capacity(n);
        for tok in &p[1..1 + n] {
            let idx: u32 = tok.parse().map_err(|_| CadError::new("INVALID_ARGUMENT", "bad PLY face index"))?;
            if idx as usize >= vertex_count {
                return Err(CadError::new("INVALID_ARGUMENT", "PLY face index out of range"));
            }
            face_idx.push(idx);
        }
        for i in 1..face_idx.len() - 1 {
            if triangles.len() >= MAX_CAD_TRIANGLES {
                return Err(CadError::new("LIMIT_EXCEEDED", "PLY triangle limit reached"));
            }
            triangles.push([face_idx[0], face_idx[i], face_idx[i + 1]]);
        }
    }
    let mut mesh = CadMesh { vertices, triangles };
    mesh.validate()?;
    mesh.fix_orientation();
    Ok(mesh)
}

fn unit_scale_to_mm(unit: &str) -> Result<f64, CadError> {
    match unit.trim().to_ascii_lowercase().as_str() {
        "" | "mm" | "millimeter" | "millimeters" | "millimetre" | "millimetres" => Ok(1.0),
        "cm" | "centimeter" | "centimeters" | "centimetre" | "centimetres" => Ok(10.0),
        "m" | "meter" | "meters" | "metre" | "metres" => Ok(1000.0),
        "in" | "inch" | "inches" => Ok(25.4),
        "ft" | "foot" | "feet" => Ok(304.8),
        "yd" | "yard" | "yards" => Ok(914.4),
        other => Err(CadError::new(
            "INVALID_ARGUMENT",
            format!("unsupported source_units `{other}` (expected mm|cm|m|inches|feet|yards)"),
        )),
    }
}

/// SketchUp's OBJ exporter declares units in a header comment, for example
/// `# File units = inches`. Only an explicit declaration is honored; absent
/// one, callers must pass `source_units` (default millimetres).
fn detect_obj_units(text: &str) -> Option<&'static str> {
    for line in text.lines().take(64) {
        let lower = line.to_ascii_lowercase();
        let Some(rest) = lower.trim_start_matches('#').trim().strip_prefix("file units =") else {
            continue;
        };
        let declared = rest.trim();
        return match declared {
            "inches" | "inch" => Some("inches"),
            "feet" | "foot" => Some("feet"),
            "yards" | "yard" => Some("yards"),
            "millimeters" | "millimetres" | "mm" => Some("mm"),
            "centimeters" | "centimetres" | "cm" => Some("cm"),
            "meters" | "metres" | "m" => Some("m"),
            _ => None,
        };
    }
    None
}

fn scale_mesh_vertices(mesh: &mut CadMesh, scale: f64) {
    if scale == 1.0 {
        return;
    }
    for v in &mut mesh.vertices {
        v[0] *= scale;
        v[1] *= scale;
        v[2] *= scale;
    }
}

/// Every mesh extension the CAD importer understands, shared by directory
/// resolution and status reporting.
const MESH_IMPORT_EXTENSIONS: &[&str] = &[
    "obj", "stl", "ply", "off", "gltf", "glb", "fbx", "dae", "3ds", "x", "blend", "skp",
];

/// Resolves a directory-shaped import (for example a SketchUp OBJ export with
/// its MTL and texture folder) to its single supported mesh file.
fn resolve_import_source(source_path: &Path) -> Result<PathBuf, CadError> {
    let md = fs::symlink_metadata(source_path)
        .map_err(|e| CadError::new("INVALID_ARGUMENT", format!("stat import source: {e}")))?;
    if md.file_type().is_symlink() {
        return Err(CadError::new("INVALID_ARGUMENT", "symlink import sources are rejected"));
    }
    if !md.is_dir() {
        return Ok(source_path.to_path_buf());
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    let entries = fs::read_dir(source_path)
        .map_err(|e| CadError::new("INVALID_ARGUMENT", format!("read import directory: {e}")))?;
    for (i, entry) in entries.enumerate() {
        if i >= 4096 {
            return Err(CadError::new(
                "LIMIT_EXCEEDED",
                "import directory has too many entries",
            ));
        }
        let entry = entry.map_err(|e| CadError::new("INVALID_ARGUMENT", format!("read dir entry: {e}")))?;
        let ft = entry
            .file_type()
            .map_err(|e| CadError::new("INVALID_ARGUMENT", format!("stat dir entry: {e}")))?;
        let path = entry.path();
        let supported = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| {
                let lower = e.to_ascii_lowercase();
                MESH_IMPORT_EXTENSIONS.contains(&lower.as_str())
            })
            .unwrap_or(false);
        if supported && ft.is_file() {
            candidates.push(path);
        }
    }
    match candidates.len() {
        1 => Ok(candidates.pop().expect("one candidate")),
        0 => Err(CadError::new(
            "INVALID_ARGUMENT",
            "import directory contains no supported mesh file",
        )),
        n => {
            candidates.sort();
            let sample: Vec<String> = candidates
                .iter()
                .take(5)
                .map(|c| c.file_name().unwrap_or_default().to_string_lossy().into_owned())
                .collect();
            Err(CadError::new(
                "INVALID_ARGUMENT",
                format!(
                    "import directory is ambiguous: {n} supported mesh files ({}); pass the file explicitly",
                    sample.join(", ")
                ),
            ))
        }
    }
}

fn import_mesh_file(
    root: &Path,
    source_path: &Path,
    source_units: Option<&str>,
) -> Result<CadMesh, CadError> {
    let source_path = resolve_import_source(source_path)?;
    let source_path = source_path.as_path();
    let text = source_path.to_string_lossy();
    if text.to_ascii_lowercase().contains("/.wright")
        || text.to_ascii_lowercase().contains("credential")
        || text.to_ascii_lowercase().contains("secret")
        || text.to_ascii_lowercase().contains(".key")
    {
        return Err(CadError::new("POLICY_BLOCKED", "import source path is denylisted"));
    }
    if let Ok(md) = fs::symlink_metadata(source_path)
        && md.file_type().is_symlink()
    {
        return Err(CadError::new("INVALID_ARGUMENT", "symlink import sources are rejected"));
    }
    let src = fs::canonicalize(source_path)
        .map_err(|e| CadError::new("INVALID_ARGUMENT", format!("invalid import source: {e}")))?;
    let md = fs::symlink_metadata(&src)
        .map_err(|e| CadError::new("INVALID_ARGUMENT", format!("stat import source: {e}")))?;
    if !md.file_type().is_file() || md.len() == 0 || md.len() > 512 * 1024 * 1024 {
        return Err(CadError::new(
            "INVALID_ARGUMENT",
            "import source must be a non-empty regular file <= 512 MiB",
        ));
    }
    let ext = src
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let (mut mesh, native_units) = match ext.as_str() {
        "obj" => {
            let raw = read_bounded_private_file(&src, 128 * 1024 * 1024)
                .map_err(|e| CadError::new("INVALID_ARGUMENT", e.message))?;
            let text = std::str::from_utf8(&raw)
                .map_err(|_| CadError::new("INVALID_ARGUMENT", "OBJ must be UTF-8"))?;
            let units = detect_obj_units(text).unwrap_or("mm");
            (parse_obj_mesh(text)?, units)
        }
        "stl" => {
            let raw = read_bounded_private_file(&src, 128 * 1024 * 1024)
                .map_err(|e| CadError::new("INVALID_ARGUMENT", e.message))?;
            (parse_stl_mesh(&raw)?, "mm")
        }
        "ply" => {
            let raw = read_bounded_private_file(&src, 128 * 1024 * 1024)
                .map_err(|e| CadError::new("INVALID_ARGUMENT", e.message))?;
            (parse_ply_ascii(&raw)?, "mm")
        }
        "skp" => {
            // SketchUp models are read by the pure-Rust `openskp` parser and
            // baked into a world-space scene, then handed to the validated OBJ
            // importer. The scene is metres in glTF's Y-up frame; rotate to
            // SketchUp's native Z-up frame here and let the shared unit step
            // below convert metres to millimetres.
            let file = openskp::SkpFile::open(&src).map_err(|e| {
                CadError::new("INVALID_ARGUMENT", format!("SketchUp open failed: {e}"))
            })?;
            let options = openskp::ParseOptions::default();
            let scene = file.build_scene(&options).map_err(|e| {
                CadError::new("INVALID_ARGUMENT", format!("SketchUp parse failed: {e}"))
            })?;
            let obj_text = openskp::to_obj(&scene, "");
            let mut mesh = parse_obj_mesh(&obj_text)?;
            for v in &mut mesh.vertices {
                *v = [v[0], -v[2], v[1]];
            }
            (mesh, "m")
        }
        "gltf" | "glb" | "fbx" | "dae" | "3ds" | "x" | "blend" | "off" => {
            let tmp_dir = cad_dir(root, Some("meshes"))?;
            let temp_obj = tmp_dir.join(format!(
                ".import-{}-{}.obj",
                std::process::id(),
                crate::creative_suite::TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            let args: Vec<String> = vec![
                "export".into(),
                src.to_string_lossy().into_owned(),
                temp_obj.to_string_lossy().into_owned(),
                "-f".into(),
                "obj".into(),
            ];
            let out = run_bounded(
                "assimp",
                &args,
                Duration::from_millis(60_000),
                MAX_CAPTURE_BYTES,
            )?;
            if !out.success || !temp_obj.is_file() {
                let _ = fs::remove_file(&temp_obj);
                return Err(CadError::new(
                    "TOOL_ERROR",
                    format!("assimp import failed for .{ext}: {}", stderr_excerpt(&out.stderr)),
                ));
            }
            let raw = read_bounded_private_file(&temp_obj, 128 * 1024 * 1024);
            let _ = fs::remove_file(&temp_obj);
            let raw = raw.map_err(|e| CadError::new("INVALID_ARGUMENT", e.message))?;
            let text = std::str::from_utf8(&raw)
                .map_err(|_| CadError::new("INVALID_ARGUMENT", "assimp OBJ output not UTF-8"))?;
            (parse_obj_mesh(text)?, "mm")
        }
        _ => {
            return Err(CadError::new(
                "INVALID_ARGUMENT",
                format!("unsupported CAD import extension `.{ext}`"),
            ))
        }
    };
    let units = source_units.unwrap_or(native_units);
    scale_mesh_vertices(&mut mesh, unit_scale_to_mm(units)?);
    Ok(mesh)
}

fn manta_world_bridge_path(workspace_root: &Path) -> PathBuf {
    if let Ok(path) = std::env::var("WRIGHT_MANTA_BRIDGE") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    // Prefer the Manta-Ray copy integrated into the workspace itself.
    let integrated = workspace_root
        .join("integrations")
        .join("manta")
        .join("wright_world.py");
    if integrated.is_file() {
        return integrated;
    }
    match std::env::var_os("HOME") {
        Some(home) => PathBuf::from(home)
            .join("konektika-unified")
            .join("manta")
            .join("wright_world.py"),
        None => integrated,
    }
}

fn apply_world_plan_json(
    root: &Path,
    doc: &mut CadDocument,
    plan_json: &str,
) -> Result<u32, CadError> {
    let parsed = parse_json(plan_json)?;
    let plan = json_obj(&parsed, "manta_world")?;
    let bodies_val = field(plan, "bodies", "manta_world")?;
    let Json::Array(body_items) = bodies_val else {
        return Err(CadError::new(
            "INVALID_ARGUMENT",
            "manta_world.bodies must be an array",
        ));
    };
    if body_items.is_empty() {
        return Err(CadError::new(
            "INVALID_ARGUMENT",
            "manta_world.bodies must not be empty",
        ));
    }
    if doc.bodies.len().saturating_add(body_items.len()) > MAX_CAD_BODIES {
        return Err(CadError::new(
            "LIMIT_EXCEEDED",
            format!("Manta world exceeds CAD body limit ({MAX_CAD_BODIES})"),
        ));
    }
    let mut added = 0u32;
    for (idx, item) in body_items.iter().enumerate() {
        let body = json_obj(item, &format!("manta_world.bodies[{idx}]"))?;
        for (k, _) in body {
            if ![
                "name",
                "shape",
                "params",
                "color",
                "translate",
                "rotate_deg",
                "scale",
            ]
            .contains(&k.as_str())
            {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    format!("manta_world body {idx}: unknown field `{k}`"),
                ));
            }
        }
        let name = j_str(field(body, "name", "manta_world body")?, "name")?.to_owned();
        let shape = j_str(field(body, "shape", "manta_world body")?, "shape")?;
        let params = json_obj(field(body, "params", "manta_world body")?, "params")?;
        let color = match body.iter().find(|(k, _)| k == "color") {
            Some((_, Json::Str(s))) => Some(s.as_str()),
            Some((_, _)) => {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    format!("manta_world body {idx}: color must be a string"),
                ));
            }
            None => None,
        };
        let vec3 = |key: &str, default: [f64; 3]| -> Result<[f64; 3], CadError> {
            match body.iter().find(|(k, _)| k == key) {
                Some((_, value)) => json_f64_array(value, 3, key)?
                    .try_into()
                    .map_err(|_| CadError::new("INVALID_ARGUMENT", format!("{key} must have 3 numbers"))),
                None => Ok(default),
            }
        };
        let translate = vec3("translate", [0.0, 0.0, 0.0])?;
        let rotate = vec3("rotate_deg", [0.0, 0.0, 0.0])?;
        let scale = vec3("scale", [1.0, 1.0, 1.0])?;
        let mesh = primitive_from_params(shape, params)?;
        let needs_transform = translate != [0.0, 0.0, 0.0]
            || rotate != [0.0, 0.0, 0.0]
            || scale != [1.0, 1.0, 1.0];
        let mesh = if needs_transform {
            let mat = Mat4::euler_translate_scale(translate, rotate, scale)?;
            mesh.transformed(&mat)?
        } else {
            mesh
        };
        append_body_with_mesh(root, doc, name, color, &mesh)?;
        added += 1;
    }
    Ok(added)
}

// ============================================================================
// Deterministic world simulation (translation-only rigid bodies)
// ============================================================================

const MAX_SIM_STEPS: u32 = 100_000;
const MAX_SIM_DT_MS: u32 = 1000;
const DEFAULT_DENSITY_KG_M3: f64 = 1000.0;
const MAX_GRAVITY_MM_S2: f64 = 1_000_000.0;

/// Gravity presets in mm/s^2 along -Z (1 g = 9810 mm/s^2).
fn gravity_preset(name: &str) -> Option<f64> {
    match name {
        "zero" => Some(0.0),
        "moon" => Some(1620.0),
        "mars" => Some(3720.0),
        "earth" => Some(9810.0),
        "jupiter" => Some(24790.0),
        _ => None,
    }
}

fn dot3(a: [f64; 3], b: [f64; 3]) -> f64 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

struct SimBody {
    mesh: CadMesh,
    mass_kg: f64,
    base_pos: [f64; 3],
    pos: [f64; 3],
    vel: [f64; 3],
    bounds_min: [f64; 3],
}

fn sim_energy(body: &SimBody, gravity: [f64; 3]) -> f64 {
    0.5 * body.mass_kg * dot3(body.vel, body.vel)
        - body.mass_kg * dot3(gravity, body.pos)
}

/// Integrates every body with semi-implicit Euler (the same force -> velocity
/// -> contact -> position order Manta uses), bakes the final translation into
/// the body meshes, and returns a JSON report.
#[allow(clippy::too_many_arguments)]
fn simulate_bodies(
    root: &Path,
    doc: &mut CadDocument,
    gravity: [f64; 3],
    dt_ms: u32,
    steps: u32,
    ground_z: Option<f64>,
    restitution: f64,
    friction: f64,
    density_kg_m3: f64,
) -> Result<String, CadError> {
    if doc.bodies.is_empty() {
        return Err(CadError::new(
            "INVALID_ARGUMENT",
            "simulate requires at least one body",
        ));
    }
    let dt = f64::from(dt_ms) / 1000.0;
    let mut sim: Vec<SimBody> = Vec::with_capacity(doc.bodies.len());
    for body in &doc.bodies {
        let mesh = load_mesh(root, &body.mesh_hash)?;
        let volume_mm3 = mesh.volume();
        if !volume_mm3.is_finite() || volume_mm3 <= 0.0 {
            return Err(CadError::new(
                "INVALID_ARGUMENT",
                format!("body '{}' has no computable volume for simulation", body.body_id),
            ));
        }
        let mass_kg = (density_kg_m3 * volume_mm3 / 1.0e9).max(1.0e-12);
        let pos = mesh
            .centroid()
            .ok_or_else(|| CadError::new("INVALID_ARGUMENT", "body mesh has no centroid"))?;
        let bounds = mesh
            .bounds()
            .ok_or_else(|| CadError::new("INVALID_ARGUMENT", "body mesh has no bounds"))?;
        sim.push(SimBody {
            mesh,
            mass_kg,
            base_pos: pos,
            pos,
            vel: [0.0; 3],
            bounds_min: bounds.min,
        });
    }
    let energy_initial: f64 = sim.iter().map(|b| sim_energy(b, gravity)).sum();
    let mut correction_budget: f64 = 0.0;
    let mut contacts: u64 = 0;
    let mut max_drift_rel: f64 = 0.0;
    let mut max_gain_rel: f64 = 0.0;
    let mut prev_energy: f64 = energy_initial;
    let mut max_speed: f64 = 0.0;
    for _ in 0..steps {
        for body in &mut sim {
            for k in 0..3 {
                body.vel[k] += gravity[k] * dt;
            }
            for k in 0..3 {
                body.pos[k] += body.vel[k] * dt;
            }
            if let Some(ground) = ground_z {
                let min_z = body.bounds_min[2] + (body.pos[2] - body.base_pos[2]);
                if min_z < ground && body.vel[2] < 0.0 {
                    let push = ground - min_z;
                    body.pos[2] += push;
                    body.vel[2] = -body.vel[2] * restitution;
                    let keep = (1.0 - friction).clamp(0.0, 1.0);
                    body.vel[0] *= keep;
                    body.vel[1] *= keep;
                    correction_budget += body.mass_kg * gravity[2].abs() * push;
                    contacts += 1;
                }
            }
        }
        let energy: f64 = sim.iter().map(|b| sim_energy(b, gravity)).sum();
        let denom = energy_initial.abs().max(1.0);
        max_drift_rel = max_drift_rel.max(((energy - energy_initial) / denom).abs());
        let gain = energy - prev_energy;
        if gain > 0.0 {
            max_gain_rel = max_gain_rel.max(gain / prev_energy.abs().max(1.0));
        }
        prev_energy = energy;
        // Invariant: only ground penetration corrections may add energy;
        // restitution <= 1 and friction >= 0 can only remove it.
        if !energy.is_finite()
            || energy > energy_initial + correction_budget + denom * 1.0e-9
        {
            return Err(CadError::new(
                "INTEGRITY_ERROR",
                format!(
                    "simulation violated the energy invariant (energy={energy}, initial={energy_initial}, correction_budget={correction_budget})"
                ),
            ));
        }
        for body in &sim {
            if !body.pos.iter().all(|v| v.is_finite())
                || !body.vel.iter().all(|v| v.is_finite())
            {
                return Err(CadError::new(
                    "INTEGRITY_ERROR",
                    "simulation produced a non-finite state",
                ));
            }
            max_speed = max_speed.max(dot3(body.vel, body.vel).sqrt());
        }
    }
    let energy_final: f64 = sim.iter().map(|b| sim_energy(b, gravity)).sum();
    let mut moved = 0usize;
    for (body, state) in doc.bodies.iter_mut().zip(sim.iter()) {
        let delta = [
            state.pos[0] - state.base_pos[0],
            state.pos[1] - state.base_pos[1],
            state.pos[2] - state.base_pos[2],
        ];
        if delta == [0.0, 0.0, 0.0] {
            continue;
        }
        let mat = Mat4::translate(delta[0], delta[1], delta[2]);
        let mesh = state.mesh.transformed(&mat)?;
        let hash = store_mesh(root, &mesh)?;
        body.mesh_hash = hash;
        body.vertex_count = mesh.vertex_count() as u32;
        body.triangle_count = mesh.triangle_count() as u32;
        body.validate("simulate")?;
        moved += 1;
    }
    Ok(format!(
        "{{\"steps\":{steps},\"dt_ms\":{dt_ms},\"gravity_mm_s2\":[{},{},{}],\"bodies\":{},\"moved_bodies\":{moved},\"contacts\":{contacts},\"energy_initial\":{energy_initial},\"energy_final\":{energy_final},\"max_energy_drift_rel\":{max_drift_rel},\"max_energy_gain_rel\":{max_gain_rel},\"max_speed_mm_s\":{max_speed}}}",
        gravity[0],
        gravity[1],
        gravity[2],
        sim.len()
    ))
}

pub fn apply_cad_op(
    workspace_root: &Path,
    doc_id: &str,
    op_json: &str,
) -> Result<(CadDocument, String, u64), CadError> {
    let (doc, hash, seq, _report) = apply_cad_op_report(workspace_root, doc_id, op_json)?;
    Ok((doc, hash, seq))
}

/// Same as [`apply_cad_op`], plus an optional JSON report for ops that
/// produce one (currently `simulate`).
pub fn apply_cad_op_report(
    workspace_root: &Path,
    doc_id: &str,
    op_json: &str,
) -> Result<(CadDocument, String, u64, Option<String>), CadError> {
    let root = verify_workspace_root(workspace_root)?;
    let (mut doc, _head, _seq) = load_cad_snapshot(&root, doc_id)?;
    let parsed = parse_json(op_json)?;
    let fields = json_obj(&parsed, "cad_op")?;
    let op = j_str(field(fields, "op", "cad_op")?, "cad_op.op")?.to_owned();
    validate_required_name(&op, "op")?;
    let mut op_report: Option<String> = None;
    match op.as_str() {
        "generate_world" => {
            for (k, _) in fields {
                if !["op", "seed", "rooms", "size_m"].contains(&k.as_str()) {
                    return Err(CadError::new(
                        "INVALID_ARGUMENT",
                        format!("cad_op: unknown field `{k}`"),
                    ));
                }
            }
            let seed = match fields.iter().find(|(k, _)| k == "seed") {
                Some((_, v)) => j_u64(v, "seed")?,
                None => 42,
            };
            if seed > 1_000_000 {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    "seed must be in 0..=1000000",
                ));
            }
            let rooms = match fields.iter().find(|(k, _)| k == "rooms") {
                Some((_, v)) => j_u32(v, "rooms")?,
                None => 8,
            };
            if !(3..=24).contains(&rooms) {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    "rooms must be in 3..=24",
                ));
            }
            let size_m = match fields.iter().find(|(k, _)| k == "size_m") {
                Some((_, v)) => json_number(v, "size_m")?,
                None => 80.0,
            };
            if !(20.0..=100.0).contains(&size_m) {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    "size_m must be in 20..=100",
                ));
            }
            let script = manta_world_bridge_path(&root);
            if !script.is_file() {
                return Err(CadError::new(
                    "TOOL_UNAVAILABLE",
                    format!("Manta world bridge not found: {}", script.display()),
                ));
            }
            let args = vec![
                script.to_string_lossy().into_owned(),
                "--seed".to_string(),
                seed.to_string(),
                "--rooms".to_string(),
                rooms.to_string(),
                "--size-m".to_string(),
                format!("{size_m}"),
            ];
            let out = run_bounded(
                "/usr/bin/python3",
                &args,
                Duration::from_millis(15_000),
                MAX_CAPTURE_BYTES,
            )?;
            if !out.success {
                return Err(CadError::new(
                    "TOOL_ERROR",
                    format!("Manta world bridge failed: {}", stderr_excerpt(&out.stderr)),
                ));
            }
            let text = String::from_utf8(out.stdout).map_err(|_| {
                CadError::new("TOOL_ERROR", "Manta world bridge output is not UTF-8")
            })?;
            apply_world_plan_json(&root, &mut doc, &text)?;
        }
        "add_primitive" => {
            expect_keys(fields, &["op", "shape", "name", "params", "color"], "cad_op")
                .or_else(|_| {
                    // `color` is optional.
                    for (k, _) in fields {
                        if !["op", "shape", "name", "params", "color"].contains(&k.as_str()) {
                            return Err(CadError::new(
                                "INVALID_ARGUMENT",
                                format!("cad_op: unknown field `{k}`"),
                            ));
                        }
                    }
                    Ok(())
                })
                .map_err(|e: CadError| e)?;
            let shape = j_str(field(fields, "shape", "cad_op")?, "shape")?;
            let name = j_str(field(fields, "name", "cad_op")?, "name")?.to_owned();
            let params = params_obj(fields, "cad_op")?;
            let color = fields
                .iter()
                .find(|(k, _)| k == "color")
                .and_then(|(_, v)| match v {
                    Json::Str(s) => Some(s.as_str()),
                    _ => None,
                });
            let mesh = primitive_from_params(shape, params)?;
            append_body_with_mesh(&root, &mut doc, name, color, &mesh)?;
        }
        "add_extrude" => {
            for (k, _) in fields {
                if !["op", "points", "height", "name", "color"].contains(&k.as_str()) {
                    return Err(CadError::new("INVALID_ARGUMENT", format!("cad_op: unknown field `{k}`")));
                }
            }
            let name = j_str(field(fields, "name", "cad_op")?, "name")?.to_owned();
            let points = parse_points_array(field(fields, "points", "cad_op")?, "points", 256)?;
            let height = json_number(field(fields, "height", "cad_op")?, "height")?;
            let color = fields
                .iter()
                .find(|(k, _)| k == "color")
                .and_then(|(_, v)| match v {
                    Json::Str(s) => Some(s.as_str()),
                    _ => None,
                });
            let mesh = extrude_polygon(&points, height)?;
            append_body_with_mesh(&root, &mut doc, name, color, &mesh)?;
        }
        "add_revolve" => {
            for (k, _) in fields {
                if !["op", "profile", "segments", "name", "color"].contains(&k.as_str()) {
                    return Err(CadError::new("INVALID_ARGUMENT", format!("cad_op: unknown field `{k}`")));
                }
            }
            let name = j_str(field(fields, "name", "cad_op")?, "name")?.to_owned();
            let profile = parse_points_array(field(fields, "profile", "cad_op")?, "profile", 256)?;
            let segments = match fields.iter().find(|(k, _)| k == "segments") {
                Some((_, v)) => j_u32(v, "segments")?,
                None => 48,
            };
            let color = fields
                .iter()
                .find(|(k, _)| k == "color")
                .and_then(|(_, v)| match v {
                    Json::Str(s) => Some(s.as_str()),
                    _ => None,
                });
            let mesh = revolve_profile(&profile, segments)?;
            append_body_with_mesh(&root, &mut doc, name, color, &mesh)?;
        }
        "import_mesh" => {
            for (k, _) in fields {
                if !["op", "source_path", "name", "color", "source_units"].contains(&k.as_str()) {
                    return Err(CadError::new("INVALID_ARGUMENT", format!("cad_op: unknown field `{k}`")));
                }
            }
            let source_path = j_str(field(fields, "source_path", "cad_op")?, "source_path")?;
            let name = j_str(field(fields, "name", "cad_op")?, "name")?.to_owned();
            let color = fields
                .iter()
                .find(|(k, _)| k == "color")
                .and_then(|(_, v)| match v {
                    Json::Str(s) => Some(s.as_str()),
                    _ => None,
                });
            let source_units = fields
                .iter()
                .find(|(k, _)| k == "source_units")
                .map(|(_, v)| match v {
                    Json::Str(s) => Ok(s.as_str()),
                    _ => Err(CadError::new(
                        "INVALID_ARGUMENT",
                        "cad_op.source_units must be a string",
                    )),
                })
                .transpose()?;
            let mesh = import_mesh_file(&root, Path::new(source_path), source_units)?;
            append_body_with_mesh(&root, &mut doc, name, color, &mesh)?;
        }
        "transform_body" => {
            for (k, _) in fields {
                if !["op", "body_id", "translate", "rotate_deg", "scale"].contains(&k.as_str()) {
                    return Err(CadError::new("INVALID_ARGUMENT", format!("cad_op: unknown field `{k}`")));
                }
            }
            let body_id = j_str(field(fields, "body_id", "cad_op")?, "body_id")?;
            let idx = doc
                .bodies
                .iter()
                .position(|b| b.body_id == body_id)
                .ok_or_else(|| CadError::new("NOT_FOUND", format!("unknown body `{body_id}`")))?;
            let translate: [f64; 3] = fields
                .iter()
                .find(|(k, _)| k == "translate")
                .map(|(_, v)| json_f64_array(v, 3, "translate"))
                .transpose()?
                .unwrap_or_else(|| vec![0.0, 0.0, 0.0])
                .try_into()
                .map_err(|_| CadError::new("INVALID_ARGUMENT", "translate must have 3 numbers"))?;
            let rotate: [f64; 3] = fields
                .iter()
                .find(|(k, _)| k == "rotate_deg")
                .map(|(_, v)| json_f64_array(v, 3, "rotate_deg"))
                .transpose()?
                .unwrap_or_else(|| vec![0.0, 0.0, 0.0])
                .try_into()
                .map_err(|_| CadError::new("INVALID_ARGUMENT", "rotate_deg must have 3 numbers"))?;
            let scale: [f64; 3] = fields
                .iter()
                .find(|(k, _)| k == "scale")
                .map(|(_, v)| json_f64_array(v, 3, "scale"))
                .transpose()?
                .unwrap_or_else(|| vec![1.0, 1.0, 1.0])
                .try_into()
                .map_err(|_| CadError::new("INVALID_ARGUMENT", "scale must have 3 numbers"))?;
            let mat = Mat4::euler_translate_scale(translate, rotate, scale)
                .map_err(|e| CadError::new(e.code, e.message))?;
            let mesh_in = load_mesh(&root, &doc.bodies[idx].mesh_hash)?;
            let mesh_out = mesh_in.transformed(&mat)?;
            let hash = store_mesh(&root, &mesh_out)?;
            doc.bodies[idx].mesh_hash = hash;
            doc.bodies[idx].triangle_count = mesh_out.triangle_count() as u32;
            doc.bodies[idx].vertex_count = mesh_out.vertex_count() as u32;
        }
        "duplicate_body" => {
            for (k, _) in fields {
                if ![
                    "op",
                    "body_id",
                    "name",
                    "color",
                    "translate",
                    "rotate_deg",
                    "scale",
                ]
                .contains(&k.as_str())
                {
                    return Err(CadError::new(
                        "INVALID_ARGUMENT",
                        format!("cad_op: unknown field `{k}`"),
                    ));
                }
            }
            let body_id = j_str(field(fields, "body_id", "cad_op")?, "body_id")?;
            let idx = doc
                .bodies
                .iter()
                .position(|b| b.body_id == body_id)
                .ok_or_else(|| CadError::new("NOT_FOUND", format!("unknown body `{body_id}`")))?;
            let source = doc.bodies[idx].clone();
            let (translate, rotate, scale) = parse_transform_arrays(fields)?;
            let mat = Mat4::euler_translate_scale(translate, rotate, scale)?;
            let mesh = load_mesh(&root, &source.mesh_hash)?.transformed(&mat)?;
            let name = match fields.iter().find(|(k, _)| k == "name") {
                Some((_, v)) => j_str(v, "name")?.to_owned(),
                None => derived_body_name(&source.name, "Copy"),
            };
            let color = match fields.iter().find(|(k, _)| k == "color") {
                Some((_, v)) => Some(j_str(v, "color")?.to_owned()),
                None => None,
            };
            append_body_with_mesh(
                &root,
                &mut doc,
                name,
                color.as_deref().or(Some(source.color.as_str())),
                &mesh,
            )?;
        }
        "mirror_body" => {
            for (k, _) in fields {
                if !["op", "body_id", "axis", "copy", "name", "color"].contains(&k.as_str()) {
                    return Err(CadError::new(
                        "INVALID_ARGUMENT",
                        format!("cad_op: unknown field `{k}`"),
                    ));
                }
            }
            let body_id = j_str(field(fields, "body_id", "cad_op")?, "body_id")?;
            let idx = doc
                .bodies
                .iter()
                .position(|b| b.body_id == body_id)
                .ok_or_else(|| CadError::new("NOT_FOUND", format!("unknown body `{body_id}`")))?;
            let axis_raw = j_str(field(fields, "axis", "cad_op")?, "axis")?;
            let axis_lc = axis_raw.to_ascii_lowercase();
            let factors: [f64; 3] = match axis_lc.as_str() {
                "x" => [-1.0, 1.0, 1.0],
                "y" => [1.0, -1.0, 1.0],
                "z" => [1.0, 1.0, -1.0],
                _ => {
                    return Err(CadError::new(
                        "INVALID_ARGUMENT",
                        "axis must be one of x|y|z",
                    ));
                }
            };
            let copy = match fields.iter().find(|(k, _)| k == "copy") {
                Some((_, v)) => j_bool(v, "copy")?,
                None => false,
            };
            if !copy && fields.iter().any(|(k, _)| k == "name" || k == "color") {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    "mirror_body name/color require copy=true",
                ));
            }
            let source = doc.bodies[idx].clone();
            let mat = Mat4::scale(factors[0], factors[1], factors[2]);
            let mesh = load_mesh(&root, &source.mesh_hash)?.transformed(&mat)?;
            if copy {
                let name = match fields.iter().find(|(k, _)| k == "name") {
                    Some((_, v)) => j_str(v, "name")?.to_owned(),
                    None => derived_body_name(
                        &source.name,
                        &format!("Mirror {}", axis_lc.to_ascii_uppercase()),
                    ),
                };
                let color = match fields.iter().find(|(k, _)| k == "color") {
                    Some((_, v)) => Some(j_str(v, "color")?.to_owned()),
                    None => None,
                };
                append_body_with_mesh(
                    &root,
                    &mut doc,
                    name,
                    color.as_deref().or(Some(source.color.as_str())),
                    &mesh,
                )?;
            } else {
                let hash = store_mesh(&root, &mesh)?;
                doc.bodies[idx].mesh_hash = hash;
                doc.bodies[idx].triangle_count = u32::try_from(mesh.triangle_count())
                    .map_err(|_| CadError::new("LIMIT_EXCEEDED", "triangle count overflow"))?;
                doc.bodies[idx].vertex_count = u32::try_from(mesh.vertex_count())
                    .map_err(|_| CadError::new("LIMIT_EXCEEDED", "vertex count overflow"))?;
            }
        }
        "pattern_body" => {
            for (k, _) in fields {
                if !["op", "body_id", "count", "translate", "rotate_deg"].contains(&k.as_str()) {
                    return Err(CadError::new(
                        "INVALID_ARGUMENT",
                        format!("cad_op: unknown field `{k}`"),
                    ));
                }
            }
            let body_id = j_str(field(fields, "body_id", "cad_op")?, "body_id")?;
            let idx = doc
                .bodies
                .iter()
                .position(|b| b.body_id == body_id)
                .ok_or_else(|| CadError::new("NOT_FOUND", format!("unknown body `{body_id}`")))?;
            let source = doc.bodies[idx].clone();
            let count = j_u32(field(fields, "count", "cad_op")?, "count")?;
            if !(2..=MAX_PATTERN_COUNT).contains(&count) {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    format!("count must be in 2..={MAX_PATTERN_COUNT}"),
                ));
            }
            let translate: [f64; 3] = fields
                .iter()
                .find(|(k, _)| k == "translate")
                .map(|(_, v)| json_f64_array(v, 3, "translate"))
                .transpose()?
                .unwrap_or_else(|| vec![0.0, 0.0, 0.0])
                .try_into()
                .map_err(|_| CadError::new("INVALID_ARGUMENT", "translate must have 3 numbers"))?;
            let rotate: [f64; 3] = fields
                .iter()
                .find(|(k, _)| k == "rotate_deg")
                .map(|(_, v)| json_f64_array(v, 3, "rotate_deg"))
                .transpose()?
                .unwrap_or_else(|| vec![0.0, 0.0, 0.0])
                .try_into()
                .map_err(|_| CadError::new("INVALID_ARGUMENT", "rotate_deg must have 3 numbers"))?;
            if translate.iter().all(|v| v.abs() <= GEOM_EPS)
                && rotate.iter().all(|v| v.abs() <= GEOM_EPS)
            {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    "pattern_body requires a non-zero translate or rotate_deg step",
                ));
            }
            if doc.bodies.len().saturating_add((count - 1) as usize) > MAX_CAD_BODIES {
                return Err(CadError::new(
                    "LIMIT_EXCEEDED",
                    format!("CAD body limit reached ({MAX_CAD_BODIES})"),
                ));
            }
            let base_mesh = load_mesh(&root, &source.mesh_hash)?;
            for i in 1..count {
                let factor = i as f64;
                let step_t = [translate[0] * factor, translate[1] * factor, translate[2] * factor];
                let step_r = [rotate[0] * factor, rotate[1] * factor, rotate[2] * factor];
                let mat = Mat4::euler_translate_scale(step_t, step_r, [1.0, 1.0, 1.0])?;
                let mesh = base_mesh.transformed(&mat)?;
                let name = derived_body_name(&source.name, &format!("{}", i + 1));
                append_body_with_mesh(
                    &root,
                    &mut doc,
                    name,
                    Some(source.color.as_str()),
                    &mesh,
                )?;
            }
        }
        "boolean" => {
            for (k, _) in fields {
                if ![
                    "op",
                    "boolean",
                    "target_body_id",
                    "tool_body_id",
                    "keep_tool",
                    "name",
                    "color",
                ]
                .contains(&k.as_str())
                {
                    return Err(CadError::new("INVALID_ARGUMENT", format!("cad_op: unknown field `{k}`")));
                }
            }
            let bool_op = j_str(field(fields, "boolean", "cad_op")?, "boolean")?;
            let target_id = j_str(field(fields, "target_body_id", "cad_op")?, "target_body_id")?;
            let tool_id = j_str(field(fields, "tool_body_id", "cad_op")?, "tool_body_id")?;
            if target_id == tool_id {
                return Err(CadError::new("INVALID_ARGUMENT", "boolean target and tool must differ"));
            }
            let target_idx = doc
                .bodies
                .iter()
                .position(|b| b.body_id == target_id)
                .ok_or_else(|| CadError::new("NOT_FOUND", format!("unknown target body `{target_id}`")))?;
            let tool_idx = doc
                .bodies
                .iter()
                .position(|b| b.body_id == tool_id)
                .ok_or_else(|| CadError::new("NOT_FOUND", format!("unknown tool body `{tool_id}`")))?;
            let keep_tool = fields
                .iter()
                .find(|(k, _)| k == "keep_tool")
                .map(|(_, v)| j_bool(v, "keep_tool"))
                .transpose()?
                .unwrap_or(false);
            let mesh_target = load_mesh(&root, &doc.bodies[target_idx].mesh_hash)?;
            let mesh_tool = load_mesh(&root, &doc.bodies[tool_idx].mesh_hash)?;
            let result_mesh = csg_operate(&mesh_target, &mesh_tool, bool_op)?;
            let hash = store_mesh(&root, &result_mesh)?;
            let new_name = fields
                .iter()
                .find(|(k, _)| k == "name")
                .map(|(_, v)| j_str(v, "name").map(str::to_owned))
                .transpose()?;
            let new_color = fields
                .iter()
                .find(|(k, _)| k == "color")
                .map(|(_, v)| j_str(v, "color").map(str::to_owned))
                .transpose()?;
            {
                let body = &mut doc.bodies[target_idx];
                body.mesh_hash = hash;
                body.triangle_count = result_mesh.triangle_count() as u32;
                body.vertex_count = result_mesh.vertex_count() as u32;
                if let Some(n) = new_name {
                    validate_required_name(&n, "name")?;
                    body.name = n;
                }
                if let Some(c) = new_color {
                    validate_cad_color(&c, "color")?;
                    body.color = c.to_ascii_lowercase();
                }
            }
            if !keep_tool {
                doc.bodies.remove(tool_idx);
            }
        }
        "delete_body" => {
            for (k, _) in fields {
                if !["op", "body_id"].contains(&k.as_str()) {
                    return Err(CadError::new("INVALID_ARGUMENT", format!("cad_op: unknown field `{k}`")));
                }
            }
            let body_id = j_str(field(fields, "body_id", "cad_op")?, "body_id")?;
            let idx = doc
                .bodies
                .iter()
                .position(|b| b.body_id == body_id)
                .ok_or_else(|| CadError::new("NOT_FOUND", format!("unknown body `{body_id}`")))?;
            doc.bodies.remove(idx);
        }
        "rename_body" => {
            let body_id = j_str(field(fields, "body_id", "cad_op")?, "body_id")?;
            let name = j_str(field(fields, "name", "cad_op")?, "name")?.to_owned();
            validate_required_name(&name, "name")?;
            let idx = doc
                .bodies
                .iter()
                .position(|b| b.body_id == body_id)
                .ok_or_else(|| CadError::new("NOT_FOUND", format!("unknown body `{body_id}`")))?;
            doc.bodies[idx].name = name;
        }
        "set_body_color" => {
            let body_id = j_str(field(fields, "body_id", "cad_op")?, "body_id")?;
            let color = j_str(field(fields, "color", "cad_op")?, "color")?;
            validate_cad_color(color, "color")?;
            let idx = doc
                .bodies
                .iter()
                .position(|b| b.body_id == body_id)
                .ok_or_else(|| CadError::new("NOT_FOUND", format!("unknown body `{body_id}`")))?;
            doc.bodies[idx].color = color.to_ascii_lowercase();
        }
        "rename_doc" => {
            let name = j_str(field(fields, "name", "cad_op")?, "name")?.to_owned();
            validate_required_name(&name, "name")?;
            doc.name = name;
        }
        "simulate" => {
            for (k, _) in fields {
                if ![
                    "op",
                    "gravity",
                    "gravity_level",
                    "dt_ms",
                    "steps",
                    "ground_z",
                    "restitution",
                    "friction",
                    "density_kg_m3",
                ]
                .contains(&k.as_str())
                {
                    return Err(CadError::new(
                        "INVALID_ARGUMENT",
                        format!("cad_op: unknown field `{k}`"),
                    ));
                }
            }
            let find = |key: &str| fields.iter().find(|(k, _)| k == key).map(|(_, v)| v);
            let gravity = match (find("gravity"), find("gravity_level")) {
                (Some(_), Some(_)) => {
                    return Err(CadError::new(
                        "INVALID_ARGUMENT",
                        "specify gravity or gravity_level, not both",
                    ))
                }
                (Some(v), None) => {
                    let arr = json_f64_array(v, 3, "gravity")?;
                    [arr[0], arr[1], arr[2]]
                }
                (None, Some(v)) => {
                    let level = j_str(v, "gravity_level")?;
                    let g = gravity_preset(level).ok_or_else(|| {
                        CadError::new(
                            "INVALID_ARGUMENT",
                            format!(
                                "unknown gravity_level `{level}` (expected earth|moon|mars|jupiter|zero)"
                            ),
                        )
                    })?;
                    [0.0, 0.0, -g]
                }
                (None, None) => [0.0, 0.0, -9810.0],
            };
            if dot3(gravity, gravity).sqrt() > MAX_GRAVITY_MM_S2 {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    format!("gravity magnitude must be <= {MAX_GRAVITY_MM_S2} mm/s^2"),
                ));
            }
            let dt_ms = match find("dt_ms") {
                Some(v) => j_u32(v, "dt_ms")?,
                None => 16,
            };
            if dt_ms == 0 || dt_ms > MAX_SIM_DT_MS {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    format!("dt_ms must be 1..={MAX_SIM_DT_MS}"),
                ));
            }
            let steps = match find("steps") {
                Some(v) => j_u32(v, "steps")?,
                None => 60,
            };
            if steps == 0 || steps > MAX_SIM_STEPS {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    format!("steps must be 1..={MAX_SIM_STEPS}"),
                ));
            }
            let ground_z = match find("ground_z") {
                Some(v) => Some(json_number(v, "ground_z")?),
                None => None,
            };
            let restitution = match find("restitution") {
                Some(v) => json_number(v, "restitution")?,
                None => 0.0,
            };
            if !(0.0..=1.0).contains(&restitution) {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    "restitution must be 0..=1",
                ));
            }
            let friction = match find("friction") {
                Some(v) => json_number(v, "friction")?,
                None => 0.2,
            };
            if !(0.0..=1.0).contains(&friction) {
                return Err(CadError::new("INVALID_ARGUMENT", "friction must be 0..=1"));
            }
            let density = match find("density_kg_m3") {
                Some(v) => json_number(v, "density_kg_m3")?,
                None => DEFAULT_DENSITY_KG_M3,
            };
            if !(density > 0.0) || density > 1.0e6 {
                return Err(CadError::new(
                    "INVALID_ARGUMENT",
                    "density_kg_m3 must be in (0, 1000000]",
                ));
            }
            op_report = Some(simulate_bodies(
                &root,
                &mut doc,
                gravity,
                dt_ms,
                steps,
                ground_z,
                restitution,
                friction,
                density,
            )?);
        }
        other => {
            return Err(CadError::new(
                "INVALID_ARGUMENT",
                format!("unknown CAD op `{other}`"),
            ));
        }
    }
    doc.validate()?;
    let ts = timestamp_ms()?;
    doc.updated_epoch_ms = ts
        .max(doc.updated_epoch_ms.saturating_add(1))
        .max(doc.created_epoch_ms);
    doc.validate()?;
    let (doc, hash, seq) = commit_cad_snapshot(&root, &doc)?;
    Ok((doc, hash, seq, op_report))
}

// ============================================================================
// Measurements, exports, status
// ============================================================================

#[derive(Clone, Debug, PartialEq)]
pub struct CadBodyMeasurement {
    pub body_id: String,
    pub name: String,
    pub color: String,
    pub vertex_count: u32,
    pub triangle_count: u32,
    pub bounds: Bounds3,
    pub volume_mm3: f64,
    pub surface_area_mm2: f64,
    pub centroid: Option<[f64; 3]>,
    pub watertight: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CadDocumentMeasurement {
    pub doc_id: String,
    pub name: String,
    pub body_count: u32,
    pub total_triangles: u64,
    pub total_vertices: u64,
    pub bounds: Option<Bounds3>,
    pub total_volume_mm3: f64,
    pub total_surface_area_mm2: f64,
    pub bodies: Vec<CadBodyMeasurement>,
}

fn bounds_to_json(b: &Bounds3) -> Json {
    Json::Object(vec![
        ("min".into(), Json::Array(b.min.iter().map(|v| Json::Float(*v)).collect())),
        ("max".into(), Json::Array(b.max.iter().map(|v| Json::Float(*v)).collect())),
        ("size".into(), Json::Array(b.size().iter().map(|v| Json::Float(*v)).collect())),
        ("center".into(), Json::Array(b.center().iter().map(|v| Json::Float(*v)).collect())),
    ])
}

impl CadDocumentMeasurement {
    fn to_json(&self) -> Json {
        let bodies = self
            .bodies
            .iter()
            .map(|b| {
                Json::Object(vec![
                    ("body_id".into(), Json::Str(b.body_id.clone())),
                    ("name".into(), Json::Str(b.name.clone())),
                    ("color".into(), Json::Str(b.color.clone())),
                    ("vertex_count".into(), Json::Uint(u64::from(b.vertex_count))),
                    ("triangle_count".into(), Json::Uint(u64::from(b.triangle_count))),
                    ("bounds".into(), bounds_to_json(&b.bounds)),
                    ("volume_mm3".into(), Json::Float(b.volume_mm3)),
                    ("surface_area_mm2".into(), Json::Float(b.surface_area_mm2)),
                    (
                        "centroid".into(),
                        b.centroid
                            .map(|c| Json::Array(c.iter().map(|v| Json::Float(*v)).collect()))
                            .unwrap_or(Json::Null),
                    ),
                    ("watertight".into(), Json::Bool(b.watertight)),
                ])
            })
            .collect();
        Json::Object(vec![
            ("doc_id".into(), Json::Str(self.doc_id.clone())),
            ("name".into(), Json::Str(self.name.clone())),
            ("body_count".into(), Json::Uint(u64::from(self.body_count))),
            ("total_triangles".into(), Json::Uint(self.total_triangles)),
            ("total_vertices".into(), Json::Uint(self.total_vertices)),
            (
                "bounds".into(),
                self.bounds.as_ref().map(bounds_to_json).unwrap_or(Json::Null),
            ),
            ("total_volume_mm3".into(), Json::Float(self.total_volume_mm3)),
            ("total_surface_area_mm2".into(), Json::Float(self.total_surface_area_mm2)),
            ("bodies".into(), Json::Array(bodies)),
        ])
    }

    pub fn to_json_string(&self) -> String {
        self.to_json().stringify()
    }
}

pub fn measure_cad_document(
    workspace_root: &Path,
    doc_id: &str,
) -> Result<CadDocumentMeasurement, CadError> {
    let root = verify_workspace_root(workspace_root)?;
    let (doc, _hash, _seq) = load_cad_snapshot(&root, doc_id)?;
    let mut bodies = Vec::with_capacity(doc.bodies.len());
    let mut total_min = [f64::INFINITY; 3];
    let mut total_max = [f64::NEG_INFINITY; 3];
    let mut total_tris = 0u64;
    let mut total_verts = 0u64;
    let mut total_volume = 0.0;
    let mut total_area = 0.0;
    for body in &doc.bodies {
        let mesh = load_mesh(&root, &body.mesh_hash)?;
        let bounds = mesh
            .bounds()
            .ok_or_else(|| CadError::new("INTEGRITY_ERROR", "mesh has no bounds"))?;
        for i in 0..3 {
            total_min[i] = total_min[i].min(bounds.min[i]);
            total_max[i] = total_max[i].max(bounds.max[i]);
        }
        total_tris += mesh.triangle_count() as u64;
        total_verts += mesh.vertex_count() as u64;
        let volume = mesh.volume();
        let area = mesh.surface_area();
        total_volume += volume;
        total_area += area;
        bodies.push(CadBodyMeasurement {
            body_id: body.body_id.clone(),
            name: body.name.clone(),
            color: body.color.clone(),
            vertex_count: mesh.vertex_count() as u32,
            triangle_count: mesh.triangle_count() as u32,
            bounds,
            volume_mm3: volume,
            surface_area_mm2: area,
            centroid: mesh.centroid(),
            watertight: mesh.is_watertight(1e-5),
        });
    }
    let bounds = if bodies.is_empty() {
        None
    } else {
        Some(Bounds3 { min: total_min, max: total_max })
    };
    Ok(CadDocumentMeasurement {
        doc_id: doc.doc_id.clone(),
        name: doc.name.clone(),
        body_count: doc.bodies.len() as u32,
        total_triangles: total_tris,
        total_vertices: total_verts,
        bounds,
        total_volume_mm3: total_volume,
        total_surface_area_mm2: total_area,
        bodies,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CadExportResult {
    pub output_path: String,
    pub rel_path: String,
    pub content_hash: String,
    pub size_bytes: u64,
    pub format: String,
    pub body_count: u32,
    pub triangle_count: u32,
    pub vertex_count: u32,
}

fn sanitize_stl_name(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    if s.is_empty() { "wright_cad".into() } else { s.chars().take(64).collect() }
}

fn export_obj_text(doc: &CadDocument, selected: &[(String, u32, u32)], merged: &CadMesh) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Wright MDE CAD export\n# doc: {} ({})\n# bodies: {}\n",
        doc.name,
        doc.doc_id,
        selected.len()
    ));
    for (name, vertex_count, triangle_count) in selected {
        out.push_str(&format!("# body: {} ({}V/{}T)\n", name, vertex_count, triangle_count));
    }
    for v in &merged.vertices {
        out.push_str(&format!("v {:.6} {:.6} {:.6}\n", v[0], v[1], v[2]));
    }
    for t in &merged.triangles {
        out.push_str(&format!("f {} {} {}\n", t[0] + 1, t[1] + 1, t[2] + 1));
    }
    out
}

fn export_stl_text(doc: &CadDocument, merged: &CadMesh) -> String {
    let mut out = String::new();
    let name = sanitize_stl_name(&doc.name);
    out.push_str(&format!("solid {name}\n"));
    for t in &merged.triangles {
        let a = Vec3::from_arr(merged.vertices[t[0] as usize]);
        let b = Vec3::from_arr(merged.vertices[t[1] as usize]);
        let c = Vec3::from_arr(merged.vertices[t[2] as usize]);
        let n = b.sub(a).cross(c.sub(a)).normalized().unwrap_or(Vec3::new(0.0, 0.0, 1.0));
        out.push_str(&format!(
            "  facet normal {:.6e} {:.6e} {:.6e}\n    outer loop\n",
            n.x, n.y, n.z
        ));
        for p in [a, b, c] {
            out.push_str(&format!("      vertex {:.6} {:.6} {:.6}\n", p.x, p.y, p.z));
        }
        out.push_str("    endloop\n  endfacet\n");
    }
    out.push_str(&format!("endsolid {name}\n"));
    out
}

fn export_ply_text(doc: &CadDocument, merged: &CadMesh) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "ply\nformat ascii 1.0\ncomment Wright MDE CAD export {}\nelement vertex {}\nproperty float x\nproperty float y\nproperty float z\nelement face {}\nproperty list uchar int vertex_indices\nend_header\n",
        doc.doc_id,
        merged.vertex_count(),
        merged.triangle_count()
    ));
    for v in &merged.vertices {
        out.push_str(&format!("{:.6} {:.6} {:.6}\n", v[0], v[1], v[2]));
    }
    for t in &merged.triangles {
        out.push_str(&format!("3 {} {} {}\n", t[0], t[1], t[2]));
    }
    out
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b2 & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn export_off_text(merged: &CadMesh) -> String {
    let mut out = String::new();
    out.push_str("OFF\n");
    out.push_str(&format!("{} {} 0\n", merged.vertex_count(), merged.triangle_count()));
    for v in &merged.vertices {
        out.push_str(&format!("{:.6} {:.6} {:.6}\n", v[0], v[1], v[2]));
    }
    for t in &merged.triangles {
        out.push_str(&format!("3 {} {} {}\n", t[0], t[1], t[2]));
    }
    out
}

fn export_gltf_text(
    doc: &CadDocument,
    merged: &CadMesh,
    tri_colors: &[[u8; 3]],
) -> Result<String, CadError> {
    if tri_colors.len() != merged.triangles.len() {
        return Err(CadError::new(
            "INTEGRITY_ERROR",
            "glTF vertex color count does not match triangles",
        ));
    }
    let vertex_count = merged.vertex_count();
    let mut positions = Vec::with_capacity(vertex_count * 12);
    let mut min = [f32::INFINITY; 3];
    let mut max = [f32::NEG_INFINITY; 3];
    for v in &merged.vertices {
        let p = [v[0] as f32, v[1] as f32, v[2] as f32];
        if !p.iter().all(|c| c.is_finite()) {
            return Err(CadError::new(
                "LIMIT_EXCEEDED",
                "mesh coordinates exceed glTF float32 range",
            ));
        }
        for i in 0..3 {
            min[i] = min[i].min(p[i]);
            max[i] = max[i].max(p[i]);
        }
        for c in p {
            positions.extend_from_slice(&c.to_le_bytes());
        }
    }
    let mut indices = Vec::with_capacity(merged.triangle_count() * 12);
    for t in &merged.triangles {
        for idx in t {
            indices.extend_from_slice(&idx.to_le_bytes());
        }
    }
    let mut vertex_colors: Vec<[f32; 3]> = vec![[0.353, 0.663, 0.902]; vertex_count];
    let mut assigned: Vec<bool> = vec![false; vertex_count];
    for (ti, t) in merged.triangles.iter().enumerate() {
        let rgb = tri_colors[ti];
        let color = [
            rgb[0] as f32 / 255.0,
            rgb[1] as f32 / 255.0,
            rgb[2] as f32 / 255.0,
        ];
        for &idx in t {
            let vi = usize::try_from(idx).map_err(|_| {
                CadError::new("INTEGRITY_ERROR", "glTF triangle vertex index overflow")
            })?;
            if vi >= vertex_count {
                return Err(CadError::new(
                    "INTEGRITY_ERROR",
                    "glTF triangle vertex index out of range",
                ));
            }
            if !assigned[vi] {
                vertex_colors[vi] = color;
                assigned[vi] = true;
            }
        }
    }
    let mut color_bytes = Vec::with_capacity(vertex_count * 12);
    for color in &vertex_colors {
        for component in color {
            color_bytes.extend_from_slice(&component.to_le_bytes());
        }
    }
    let pos_len = positions.len() as u64;
    let idx_len = indices.len() as u64;
    let color_len = color_bytes.len() as u64;
    let color_offset = pos_len + idx_len;
    let mut buffer = Vec::with_capacity(positions.len() + indices.len() + color_bytes.len());
    buffer.extend_from_slice(&positions);
    buffer.extend_from_slice(&indices);
    buffer.extend_from_slice(&color_bytes);
    let uri = format!(
        "data:application/octet-stream;base64,{}",
        base64_encode(&buffer)
    );
    let float_triplet = |v: [f32; 3]| -> Json {
        Json::Array(v.iter().map(|c| Json::Float(*c as f64)).collect())
    };
    let doc_name = doc.name.clone();
    let gltf = Json::Object(vec![
        (
            "asset".into(),
            Json::Object(vec![
                ("version".into(), Json::Str("2.0".into())),
                ("generator".into(), Json::Str("Wright MDE CAD".into())),
            ]),
        ),
        ("scene".into(), Json::Uint(0)),
        (
            "scenes".into(),
            Json::Array(vec![Json::Object(vec![(
                "nodes".into(),
                Json::Array(vec![Json::Uint(0)]),
            )])]),
        ),
        (
            "nodes".into(),
            Json::Array(vec![Json::Object(vec![
                ("name".into(), Json::Str(doc_name.clone())),
                ("mesh".into(), Json::Uint(0)),
            ])]),
        ),
        (
            "meshes".into(),
            Json::Array(vec![Json::Object(vec![
                ("name".into(), Json::Str(doc_name)),
                (
                    "primitives".into(),
                    Json::Array(vec![Json::Object(vec![
                        (
                            "attributes".into(),
                            Json::Object(vec![
                                ("POSITION".into(), Json::Uint(0)),
                                ("COLOR_0".into(), Json::Uint(2)),
                            ]),
                        ),
                        ("indices".into(), Json::Uint(1)),
                        ("mode".into(), Json::Uint(4)),
                    ])]),
                ),
            ])]),
        ),
        (
            "buffers".into(),
            Json::Array(vec![Json::Object(vec![
                ("byteLength".into(), Json::Uint(buffer.len() as u64)),
                ("uri".into(), Json::Str(uri)),
            ])]),
        ),
        (
            "bufferViews".into(),
            Json::Array(vec![
                Json::Object(vec![
                    ("buffer".into(), Json::Uint(0)),
                    ("byteOffset".into(), Json::Uint(0)),
                    ("byteLength".into(), Json::Uint(pos_len)),
                    ("byteStride".into(), Json::Uint(12)),
                    ("target".into(), Json::Uint(34962)),
                ]),
                Json::Object(vec![
                    ("buffer".into(), Json::Uint(0)),
                    ("byteOffset".into(), Json::Uint(pos_len)),
                    ("byteLength".into(), Json::Uint(idx_len)),
                    ("target".into(), Json::Uint(34963)),
                ]),
                Json::Object(vec![
                    ("buffer".into(), Json::Uint(0)),
                    ("byteOffset".into(), Json::Uint(color_offset)),
                    ("byteLength".into(), Json::Uint(color_len)),
                    ("byteStride".into(), Json::Uint(12)),
                    ("target".into(), Json::Uint(34962)),
                ]),
            ]),
        ),
        (
            "accessors".into(),
            Json::Array(vec![
                Json::Object(vec![
                    ("bufferView".into(), Json::Uint(0)),
                    ("componentType".into(), Json::Uint(5126)),
                    ("count".into(), Json::Uint(merged.vertex_count() as u64)),
                    ("type".into(), Json::Str("VEC3".into())),
                    ("min".into(), float_triplet(min)),
                    ("max".into(), float_triplet(max)),
                ]),
                Json::Object(vec![
                    ("bufferView".into(), Json::Uint(1)),
                    ("componentType".into(), Json::Uint(5125)),
                    ("count".into(), Json::Uint((merged.triangle_count() * 3) as u64)),
                    ("type".into(), Json::Str("SCALAR".into())),
                ]),
                Json::Object(vec![
                    ("bufferView".into(), Json::Uint(2)),
                    ("componentType".into(), Json::Uint(5126)),
                    ("count".into(), Json::Uint(vertex_count as u64)),
                    ("type".into(), Json::Str("VEC3".into())),
                ]),
            ]),
        ),
    ]);
    Ok(gltf.stringify())
}

fn export_stl_binary(merged: &CadMesh) -> Vec<u8> {
    let mut out = Vec::with_capacity(84 + merged.triangle_count() * 50);
    let mut header = [0u8; 80];
    let title = b"Wright MDE binary STL";
    header[..title.len()].copy_from_slice(title);
    out.extend_from_slice(&header);
    out.extend_from_slice(&(merged.triangle_count() as u32).to_le_bytes());
    for t in &merged.triangles {
        let a = Vec3::from_arr(merged.vertices[t[0] as usize]);
        let b = Vec3::from_arr(merged.vertices[t[1] as usize]);
        let c = Vec3::from_arr(merged.vertices[t[2] as usize]);
        let n = b.sub(a).cross(c.sub(a)).normalized().unwrap_or(Vec3::new(0.0, 0.0, 1.0));
        for p in [n, a, b, c] {
            for component in [p.x, p.y, p.z] {
                out.extend_from_slice(&(component as f32).to_le_bytes());
            }
        }
        out.extend_from_slice(&0u16.to_le_bytes());
    }
    out
}

fn parse_hex_color_rgb(color: &str) -> Result<[u8; 3], CadError> {
    let bytes = color.as_bytes();
    if bytes.len() != 7 || bytes[0] != b'#' {
        return Err(CadError::new("INVALID_ARGUMENT", "color must be #rrggbb"));
    }
    let parse = |part: &str| -> Result<u8, CadError> {
        u8::from_str_radix(part, 16)
            .map_err(|_| CadError::new("INVALID_ARGUMENT", "color must be #rrggbb"))
    };
    Ok([
        parse(&color[1..3])?,
        parse(&color[3..5])?,
        parse(&color[5..7])?,
    ])
}

fn export_wcpv_binary(merged: &CadMesh, tri_colors: &[[u8; 3]]) -> Result<Vec<u8>, CadError> {
    if tri_colors.len() != merged.triangles.len() {
        return Err(CadError::new(
            "INTEGRITY_ERROR",
            "WCPV preview color count does not match triangles",
        ));
    }
    let mut out = Vec::with_capacity(16 + merged.vertex_count() * 12 + merged.triangle_count() * 15);
    out.extend_from_slice(b"WCPV0001");
    out.extend_from_slice(&(merged.vertex_count() as u32).to_le_bytes());
    out.extend_from_slice(&(merged.triangle_count() as u32).to_le_bytes());
    for v in &merged.vertices {
        for c in v {
            out.extend_from_slice(&(*c as f32).to_le_bytes());
        }
    }
    for t in &merged.triangles {
        for idx in t {
            out.extend_from_slice(&idx.to_le_bytes());
        }
    }
    for c in tri_colors {
        out.extend_from_slice(c);
    }
    Ok(out)
}

pub fn export_cad_document(
    workspace_root: &Path,
    doc_id: &str,
    body_ids: Option<&[String]>,
    format: &str,
    output_name: Option<&str>,
) -> Result<CadExportResult, CadError> {
    let root = verify_workspace_root(workspace_root)?;
    let (doc, _hash, _seq) = load_cad_snapshot(&root, doc_id)?;
    let binary_stl = format == "stlb";
    let ext = match format {
        "stl" | "stlb" => "stl",
        "obj" => "obj",
        "ply" => "ply",
        "off" => "off",
        "gltf" => "gltf",
        "wcpv" => "wcpv",
        other => {
            return Err(CadError::new(
                "INVALID_ARGUMENT",
                format!("unsupported CAD export format `{other}` (expected stl|stlb|obj|ply|off|gltf|wcpv)"),
            ));
        }
    };
    let need_colors = ext == "wcpv" || ext == "gltf";
    let default_name = format!("{}.{}", doc.doc_id, ext);
    let file_name = match output_name {
        Some(n) => validate_output_filename(n, &[ext], "output_name")?,
        None => default_name,
    };
    let selected_bodies: Vec<&CadBody> = match body_ids {
        Some(ids) if !ids.is_empty() => {
            let mut out = Vec::with_capacity(ids.len());
            for id in ids {
                let body = doc
                    .bodies
                    .iter()
                    .find(|b| &b.body_id == id)
                    .ok_or_else(|| CadError::new("NOT_FOUND", format!("unknown body `{id}`")))?;
                out.push(body);
            }
            out
        }
        _ => doc.bodies.iter().collect(),
    };
    if selected_bodies.is_empty() {
        return Err(CadError::new("INVALID_ARGUMENT", "no CAD bodies selected for export"));
    }
    let mut selected: Vec<(String, u32, u32)> = Vec::with_capacity(selected_bodies.len());
    let mut tri_colors: Vec<[u8; 3]> = Vec::new();
    let mut merged = CadMesh {
        vertices: Vec::new(),
        triangles: Vec::new(),
    };
    for body in &selected_bodies {
        let mesh = load_mesh(&root, &body.mesh_hash)?;
        let body_rgb = if need_colors {
            Some(parse_hex_color_rgb(&body.color)?)
        } else {
            None
        };
        if merged.vertices.len().saturating_add(mesh.vertices.len()) > MAX_CAD_VERTICES
            || merged.triangles.len().saturating_add(mesh.triangles.len()) > MAX_CAD_TRIANGLES
        {
            return Err(CadError::new(
                "LIMIT_EXCEEDED",
                "merged CAD export exceeds mesh bounds",
            ));
        }
        let offset = u32::try_from(merged.vertices.len())
            .map_err(|_| CadError::new("LIMIT_EXCEEDED", "vertex index overflow"))?;
        merged.vertices.extend_from_slice(&mesh.vertices);
        merged.triangles.reserve(mesh.triangles.len());
        for t in &mesh.triangles {
            merged.triangles.push([t[0] + offset, t[1] + offset, t[2] + offset]);
        }
        if let Some(rgb) = body_rgb {
            tri_colors.reserve(mesh.triangles.len());
            for _ in 0..mesh.triangles.len() {
                tri_colors.push(rgb);
            }
        }
        selected.push((
            body.name.clone(),
            u32::try_from(mesh.vertex_count())
                .map_err(|_| CadError::new("LIMIT_EXCEEDED", "vertex count overflow"))?,
            u32::try_from(mesh.triangle_count())
                .map_err(|_| CadError::new("LIMIT_EXCEEDED", "triangle count overflow"))?,
        ));
    }
    if merged.triangles.is_empty() {
        return Err(CadError::new("INVALID_ARGUMENT", "no geometry selected"));
    }
    merged.validate()?;
    let bytes: Vec<u8> = match ext {
        "obj" => export_obj_text(&doc, &selected, &merged).into_bytes(),
        "stl" => {
            if binary_stl {
                export_stl_binary(&merged)
            } else {
                export_stl_text(&doc, &merged).into_bytes()
            }
        }
        "ply" => export_ply_text(&doc, &merged).into_bytes(),
        "off" => export_off_text(&merged).into_bytes(),
        "gltf" => export_gltf_text(&doc, &merged, &tri_colors)?.into_bytes(),
        "wcpv" => export_wcpv_binary(&merged, &tri_colors)?,
        _ => unreachable!(),
    };
    if bytes.len() > MAX_EXPORT_BYTES {
        return Err(CadError::new("LIMIT_EXCEEDED", "CAD export exceeds size bound"));
    }
    let exports_dir = cad_dir(&root, Some("exports"))?;
    let temp = exports_dir.join(format!(
        ".export-{}-{}.{ext}",
        std::process::id(),
        crate::creative_suite::TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temp)
        .map_err(|e| CadError::new("IO_ERROR", format!("create CAD export temp: {e}")))?;
    use std::io::Write;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| CadError::new("IO_ERROR", format!("write CAD export: {e}")))?;
    drop(file);
    let target = exports_dir.join(&file_name);
    if let Ok(existing) = fs::symlink_metadata(&target)
        && (!existing.file_type().is_file() || existing.file_type().is_symlink())
    {
        let _ = fs::remove_file(&temp);
        return Err(CadError::new("INTEGRITY_ERROR", "existing export path is not a regular file"));
    }
    if let Err(e) = fs::rename(&temp, &target) {
        let _ = fs::remove_file(&temp);
        return Err(CadError::new("IO_ERROR", format!("publish CAD export: {e}")));
    }
    let content_hash = blake3_file_hex(&target)?;
    let size_bytes = fs::symlink_metadata(&target)
        .map_err(|e| CadError::new("IO_ERROR", format!("stat CAD export: {e}")))?
        .len();
    Ok(CadExportResult {
        output_path: target.to_string_lossy().into_owned(),
        rel_path: target
            .strip_prefix(&root)
            .unwrap_or(&target)
            .to_string_lossy()
            .into_owned(),
        content_hash,
        size_bytes,
        format: if binary_stl { "stlb".to_string() } else { ext.to_string() },
        body_count: selected.len() as u32,
        triangle_count: merged.triangle_count() as u32,
        vertex_count: merged.vertex_count() as u32,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CadStatus {
    pub ledger_initialized: bool,
    pub doc_count: u64,
    pub assimp_available: bool,
    pub assimp_version: String,
    pub export_formats: Vec<String>,
    pub import_formats: Vec<String>,
    pub primitives: Vec<String>,
    pub ops: Vec<String>,
    pub csg_max_operand_triangles: u32,
    pub max_bodies: u32,
    pub max_triangles: u32,
    pub max_vertices: u32,
    pub max_pattern_count: u32,
    pub max_doc_bytes: u64,
    pub max_dim_mm: u64,
}

pub fn cad_status(workspace_root: &Path) -> Result<CadStatus, CadError> {
    let root = verify_workspace_root(workspace_root)?;
    let ledger_result = read_cad_ledger(&root);
    let (initialized, count) = match ledger_result {
        Ok(l) => (true, l.docs.len() as u64),
        Err(e)
            if e.code == "INTEGRITY_ERROR"
                && (e.message.contains("uninitialized sealed store")
                    || e.message.contains("explicit provisioning required")) =>
        {
            (false, 0)
        }
        Err(e) => return Err(e),
    };
    let (assimp_available, assimp_version) = match run_bounded(
        "assimp",
        &["version".to_string()],
        Duration::from_millis(2_000),
        16 * 1024,
    ) {
        Ok(out) if out.success => {
            let raw = String::from_utf8_lossy(&out.stdout);
            let ver = raw
                .lines()
                .find(|l| l.to_ascii_lowercase().contains("version"))
                .unwrap_or("assimp")
                .trim()
                .chars()
                .take(120)
                .collect::<String>();
            (true, ver)
        }
        _ => (false, String::new()),
    };
    Ok(CadStatus {
        ledger_initialized: initialized,
        doc_count: count,
        assimp_available,
        assimp_version,
        export_formats: vec![
            "stl".into(),
            "stlb".into(),
            "obj".into(),
            "ply".into(),
            "off".into(),
            "gltf".into(),
        ],
        import_formats: vec![
            "obj".into(),
            "stl".into(),
            "ply".into(),
            "off".into(),
            "gltf".into(),
            "glb".into(),
            "fbx".into(),
            "dae".into(),
            "3ds".into(),
            "x".into(),
            "blend".into(),
            "skp".into(),
        ],
        primitives: vec![
            "box".into(),
            "cylinder".into(),
            "cone".into(),
            "sphere".into(),
            "torus".into(),
            "wedge".into(),
            "tube".into(),
            "capsule".into(),
            "extrude".into(),
            "revolve".into(),
        ],
        ops: vec![
            "add_primitive".into(),
            "add_extrude".into(),
            "add_revolve".into(),
            "import_mesh".into(),
            "simulate".into(),
            "transform_body".into(),
            "duplicate_body".into(),
            "mirror_body".into(),
            "pattern_body".into(),
            "boolean".into(),
            "delete_body".into(),
            "rename_body".into(),
            "set_body_color".into(),
            "rename_doc".into(),
            "generate_world".into(),
        ],
        csg_max_operand_triangles: CSG_MAX_OPERAND_TRIANGLES as u32,
        max_bodies: MAX_CAD_BODIES as u32,
        max_triangles: MAX_CAD_TRIANGLES as u32,
        max_vertices: MAX_CAD_VERTICES as u32,
        max_pattern_count: MAX_PATTERN_COUNT,
        max_doc_bytes: MAX_CAD_DOC_BYTES as u64,
        max_dim_mm: MAX_DIM_MM as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maia_ir::sealed::scratch;

    fn approx(a: f64, b: f64, rel: f64) -> bool {
        (a - b).abs() <= b.abs().max(1.0) * rel
    }

    fn decode_base64(input: &str) -> Vec<u8> {
        let mut values = Vec::with_capacity(input.len());
        for b in input.bytes() {
            if b == b'=' {
                break;
            }
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                other => panic!("invalid base64 byte {other}"),
            };
            values.push(v);
        }
        let mut out = Vec::with_capacity(values.len() / 4 * 3);
        for chunk in values.chunks(4) {
            match chunk {
                [a, b] => out.push((*a << 2) | (*b >> 4)),
                [a, b, c] => {
                    out.push((*a << 2) | (*b >> 4));
                    out.push((*b << 4) | (*c >> 2));
                }
                [a, b, c, d] => {
                    out.push((*a << 2) | (*b >> 4));
                    out.push((*b << 4) | (*c >> 2));
                    out.push((*c << 6) | *d);
                }
                _ => panic!("invalid base64 chunk length"),
            }
        }
        out
    }

    #[test]
    fn primitives_and_sketches_measure_within_geometric_tolerance() {
        let b = box_mesh(10.0, 20.0, 30.0).expect("box");
        assert_eq!((b.vertex_count(), b.triangle_count()), (8, 12));
        assert!(approx(b.volume(), 6000.0, 1e-9), "box volume {}", b.volume());
        assert!(approx(b.surface_area(), 2200.0, 1e-9));
        let bounds = b.bounds().unwrap();
        assert_eq!(bounds.size(), [10.0, 20.0, 30.0]);
        assert!(b.is_watertight(1e-6));
        let encoded = b.encode();
        let decoded = CadMesh::decode(&encoded).expect("decode");
        assert_eq!(decoded, b);

        let cyl = cylinder_mesh(10.0, 20.0, 64).expect("cylinder");
        assert!(approx(cyl.volume(), std::f64::consts::PI * 100.0 * 20.0, 0.02));
        assert!(cyl.is_watertight(1e-5), "cylinder watertight");
        let cone = cone_mesh(10.0, 30.0, 64).expect("cone");
        assert!(approx(
            cone.volume(),
            std::f64::consts::PI * 100.0 * 30.0 / 3.0,
            0.02
        ));
        let sphere = sphere_mesh(12.0, 16, 32).expect("sphere");
        assert!(approx(
            sphere.volume(),
            4.0 / 3.0 * std::f64::consts::PI * 12.0_f64.powi(3),
            0.05
        ));
        let torus = torus_mesh(20.0, 5.0, 48, 24).expect("torus");
        assert!(approx(
            torus.volume(),
            2.0 * std::f64::consts::PI.powi(2) * 20.0 * 25.0,
            0.05
        ));

        let l_shape = [
            [0.0, 0.0],
            [40.0, 0.0],
            [40.0, 10.0],
            [10.0, 10.0],
            [10.0, 30.0],
            [0.0, 30.0],
        ];
        let ext = extrude_polygon(&l_shape, 5.0).expect("extrude");
        assert!(approx(ext.volume(), 3000.0, 1e-6), "extrude vol {}", ext.volume());
        let eb = ext.bounds().unwrap();
        assert_eq!(eb.size(), [40.0, 30.0, 5.0]);
        assert!(ext.is_watertight(1e-5), "extrusion watertight");

        let profile = [[0.0, 0.0], [10.0, 0.0], [10.0, 20.0], [0.0, 20.0]];
        let rev = revolve_profile(&profile, 64).expect("revolve");
        assert!(approx(
            rev.volume(),
            std::f64::consts::PI * 100.0 * 20.0,
            0.02
        ));
        let rb = rev.bounds().unwrap();
        assert!(approx(rb.size()[2], 20.0, 1e-9));

        let bowtie = [[0.0, 0.0], [10.0, 10.0], [10.0, 0.0], [0.0, 10.0]];
        assert!(extrude_polygon(&bowtie, 5.0).is_err());
        assert!(box_mesh(0.0, 1.0, 1.0).is_err());
        assert!(cylinder_mesh(1.0, 1.0, 2).is_err());
        assert!(sphere_mesh(1.0, 1, 8).is_err());
        assert!(revolve_profile(&[[1.0, 0.0], [2.0, 1.0]], 16).is_err());
        assert!(CadMesh { vertices: vec![], triangles: vec![] }.validate().is_err());
    }

    #[test]
    fn transforms_and_csg_boolean_operations_hold_expected_volumes() {
        let base = box_mesh(20.0, 20.0, 20.0).expect("base box");
        let tool = box_mesh(10.0, 10.0, 30.0).expect("tool box");
        let diff = csg_operate(&base, &tool, "difference").expect("difference");
        assert!(
            approx(diff.volume(), 6000.0, 0.02),
            "difference volume {}",
            diff.volume()
        );
        assert!(diff.triangle_count() > 0);

        let moved = box_mesh(20.0, 20.0, 20.0)
            .unwrap()
            .transformed(&Mat4::translate(10.0, 0.0, 0.0))
            .expect("translate");
        let union = csg_operate(&base, &moved, "union").expect("union");
        assert!(approx(union.volume(), 12000.0, 0.03), "union volume {}", union.volume());
        let inter = csg_operate(&base, &moved, "intersection").expect("intersection");
        assert!(
            approx(inter.volume(), 4000.0, 0.03),
            "intersection volume {}",
            inter.volume()
        );
        assert!(csg_operate(&base, &moved, "bogus").is_err());

        let mat = Mat4::euler_translate_scale([5.0, 0.0, 0.0], [0.0, 0.0, 90.0], [1.0, 1.0, 1.0])
            .expect("matrix");
        let rotated = box_mesh(10.0, 20.0, 30.0)
            .unwrap()
            .transformed(&mat)
            .expect("rotated");
        assert!(approx(rotated.volume(), 6000.0, 1e-6));
        let rb = rotated.bounds().unwrap();
        assert!(approx(rb.min[0], -5.0, 1e-5));
        assert!(approx(rb.max[0], 15.0, 1e-5));
        assert!(approx(rb.size()[1], 10.0, 1e-5));
        let mirrored = box_mesh(10.0, 20.0, 30.0)
            .unwrap()
            .transformed(&Mat4::scale(-1.0, 1.0, 1.0))
            .expect("mirror");
        assert!(approx(mirrored.volume(), 6000.0, 1e-6));
    }

    #[test]
    fn cad_document_ops_persistence_measure_and_exports() {
        let root = scratch();
        let err = create_cad_document(&root, "Pre").expect_err("unprovisioned fail closed");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err}");
        initialize_cad_store(&root).expect("provision CAD");
        let status = cad_status(&root).expect("status");
        assert!(status.ledger_initialized);
        assert!(status.export_formats.contains(&"stl".to_string()));

        let (doc, hash, seq) = create_cad_document(&root, "Bracket Assembly").expect("create");
        assert_eq!(seq, 1);
        assert_eq!(hash.len(), 64);
        let doc_id = doc.doc_id.clone();

        let (doc, _, _) = apply_cad_op(
            &root,
            &doc_id,
            r##"{"op":"add_primitive","shape":"box","name":"Plate","color":"#5AA9E6","params":{"size_x":20.0,"size_y":20.0,"size_z":10.0}}"##,
        )
        .expect("add plate");
        assert_eq!(doc.bodies.len(), 1);
        assert_eq!(doc.bodies[0].body_id, "body-0001");
        assert_eq!(doc.bodies[0].color, "#5aa9e6");

        let (doc, _, _) = apply_cad_op(
            &root,
            &doc_id,
            r#"{"op":"add_primitive","shape":"cylinder","name":"Bore","params":{"radius":4.0,"height":30.0,"segments":24}}"#,
        )
        .expect("add bore");
        assert_eq!(doc.bodies.len(), 2);
        assert_eq!(doc.bodies[1].body_id, "body-0002");

        let (doc, _, _) = apply_cad_op(
            &root,
            &doc_id,
            r#"{"op":"boolean","boolean":"difference","target_body_id":"body-0001","tool_body_id":"body-0002","name":"Bracket"}"#,
        )
        .expect("boolean difference");
        assert_eq!(doc.bodies.len(), 1);
        assert_eq!(doc.bodies[0].name, "Bracket");
        let measured = measure_cad_document(&root, &doc_id).expect("measure");
        assert_eq!(measured.body_count, 1);
        let expected = 20.0 * 20.0 * 10.0 - std::f64::consts::PI * 4.0 * 4.0 * 10.0;
        assert!(
            approx(measured.total_volume_mm3, expected, 0.04),
            "boolean volume {} expected {expected}",
            measured.total_volume_mm3
        );
        assert!(approx(measured.bounds.as_ref().unwrap().size()[0], 20.0, 1e-6));
        let mjson = measured.to_json_string();
        assert!(mjson.contains("\"doc_id\""), "measurement json: {mjson}");
        assert!(parse_json(&mjson).is_ok());

        let (doc, _, _) = apply_cad_op(
            &root,
            &doc_id,
            r#"{"op":"add_extrude","name":"Foot","points":[[0.0,0.0],[30.0,0.0],[30.0,8.0],[8.0,8.0],[8.0,24.0],[0.0,24.0]],"height":4.0}"#,
        )
        .expect("add extrude");
        assert_eq!(doc.bodies.len(), 2);
        let foot_id = doc.bodies[1].body_id.clone();
        let (doc, _, _) = apply_cad_op(
            &root,
            &doc_id,
            &format!(
                r#"{{"op":"transform_body","body_id":"{foot_id}","translate":[5.0,0.0,10.0],"rotate_deg":[0.0,0.0,0.0],"scale":[1.0,1.0,1.0]}}"#
            ),
        )
        .expect("transform body");
        assert_eq!(doc.bodies.len(), 2);
        let measured2 = measure_cad_document(&root, &doc_id).expect("measure2");
        let foot_m = measured2
            .bodies
            .iter()
            .find(|b| b.body_id == foot_id)
            .expect("foot measurement");
        assert!(approx(foot_m.bounds.min[0], 5.0, 1e-6));
        assert!(approx(foot_m.bounds.center()[2], 12.0, 1e-5));

        let obj_export = export_cad_document(&root, &doc_id, None, "obj", Some("bracket.obj"))
            .expect("export obj");
        assert!(obj_export.size_bytes > 0);
        let obj_bytes = fs::read(&obj_export.output_path).expect("read obj");
        assert_eq!(blake3_file_hex(Path::new(&obj_export.output_path)).unwrap(), obj_export.content_hash);
        let obj_text = std::str::from_utf8(&obj_bytes).unwrap();
        let obj_mesh = parse_obj_mesh(obj_text).expect("parse exported obj");
        assert_eq!(obj_mesh.triangle_count() as u32, obj_export.triangle_count);

        let stl_export = export_cad_document(&root, &doc_id, Some(&[doc.bodies[0].body_id.clone()]), "stl", Some("bracket.stl"))
            .expect("export stl");
        let stl_bytes = fs::read(&stl_export.output_path).expect("read stl");
        let stl_mesh = parse_stl_mesh(&stl_bytes).expect("parse exported stl");
        assert_eq!(stl_mesh.triangle_count() as u32, stl_export.triangle_count);
        assert_eq!(stl_export.body_count, 1);

        let ply_export = export_cad_document(&root, &doc_id, None, "ply", None).expect("export ply");
        let ply_bytes = fs::read(&ply_export.output_path).expect("read ply");
        let ply_mesh = parse_ply_ascii(&ply_bytes).expect("parse exported ply");
        assert_eq!(ply_mesh.triangle_count() as u32, ply_export.triangle_count);

        assert!(export_cad_document(&root, &doc_id, None, "step", None).is_err());
        assert!(export_cad_document(&root, &doc_id, None, "obj", Some("../escape.obj")).is_err());
        assert!(export_cad_document(&root, &doc_id, Some(&["body-9999".to_string()]), "obj", None).is_err());

        let (doc_imported, _, _) = {
            let fixture_dir = root.join("fixtures");
            fs::create_dir_all(&fixture_dir).expect("fixture dir");
            let import_src = fixture_dir.join("imported-bracket.obj");
            fs::copy(&obj_export.output_path, &import_src).expect("copy export for import");
            apply_cad_op(
                &root,
                &doc_id,
                &format!(
                    r#"{{"op":"import_mesh","source_path":"{}","name":"Imported"}}"#,
                    import_src.to_string_lossy()
                ),
            )
            .expect("import OBJ")
        };
        assert_eq!(doc_imported.bodies.len(), 3);
        assert_eq!(doc_imported.bodies[2].name, "Imported");

        let (loaded, loaded_hash, loaded_seq) = load_cad_document(&root, &doc_id).expect("load");
        assert_eq!(loaded, doc_imported);
        assert!(loaded_seq >= 6);
        assert_eq!(loaded_hash.len(), 64);
        let list = list_cad_documents(&root).expect("list");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].body_count, 3);
        let status = cad_status(&root).expect("status2");
        assert_eq!(status.doc_count, 1);

        let snap = root
            .join(CAD_DIR)
            .join("docs")
            .join(&doc_id)
            .join(format!("{loaded_hash}.json"));
        fs::write(&snap, b"{}").expect("tamper snapshot");
        let err = load_cad_document(&root, &doc_id).expect_err("tampered snapshot");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err}");
    }

    #[test]
    fn cad_operations_reject_invalid_inputs_fail_closed() {
        let root = scratch();
        initialize_cad_store(&root).expect("provision");
        let (doc, _, _) = create_cad_document(&root, "Guards").expect("create");
        let id = doc.doc_id;
        let err = apply_cad_op(
            &root,
            &id,
            r#"{"op":"add_primitive","shape":"box","name":"Bad","params":{"size_x":-1.0,"size_y":2.0,"size_z":3.0}}"#,
        )
        .expect_err("negative dim");
        assert_eq!(err.code, "INVALID_ARGUMENT", "{err}");
        let err = apply_cad_op(&root, &id, r#"{"op":"unknown"}"#).expect_err("unknown op");
        assert_eq!(err.code, "INVALID_ARGUMENT");
        let err = apply_cad_op(
            &root,
            &id,
            r#"{"op":"add_primitive","shape":"box","name":"Bad","color":"red","params":{"size_x":1.0,"size_y":2.0,"size_z":3.0}}"#,
        )
        .expect_err("bad color");
        assert_eq!(err.code, "INVALID_ARGUMENT");
        let (doc, _, _) = apply_cad_op(
            &root,
            &id,
            r#"{"op":"add_primitive","shape":"box","name":"One","params":{"size_x":10.0,"size_y":10.0,"size_z":10.0}}"#,
        )
        .expect("good box");
        let body_id = doc.bodies[0].body_id.clone();
        let err = apply_cad_op(
            &root,
            &id,
            &format!(
                r#"{{"op":"boolean","boolean":"union","target_body_id":"{body_id}","tool_body_id":"{body_id}"}}"#
            ),
        )
        .expect_err("self boolean");
        assert_eq!(err.code, "INVALID_ARGUMENT");
        let err = apply_cad_op(
            &root,
            &id,
            r#"{"op":"delete_body","body_id":"body-9999"}"#,
        )
        .expect_err("missing body");
        assert_eq!(err.code, "NOT_FOUND");
        assert!(export_cad_document(&root, &id, None, "obj", None).is_ok());
        let err = export_cad_document(&root, "cad-missing", None, "obj", None)
            .expect_err("missing doc");
        assert_eq!(err.code, "NOT_FOUND");
    }

    #[test]
    fn skp_import_rejects_invalid_files_and_imports_external_sample_when_configured() {
        let root = scratch();
        let bad = root.join("bad.skp");
        fs::write(&bad, b"not a sketchup model").expect("write bogus skp");
        let err = import_mesh_file(&root, &bad, None).expect_err("bogus skp must fail");
        assert_eq!(err.code, "INVALID_ARGUMENT", "{err}");

        // Opt-in real-world check: WRIGHT_SKP_SAMPLE=/path/to/model.skp cargo test ...
        let Ok(sample) = std::env::var("WRIGHT_SKP_SAMPLE") else {
            return;
        };
        let sample = PathBuf::from(sample);
        if !sample.is_file() {
            return;
        }
        let mesh = import_mesh_file(&root, &sample, None).expect("import external skp sample");
        assert!(!mesh.vertices.is_empty(), "skp sample produced no vertices");
        assert!(!mesh.triangles.is_empty(), "skp sample produced no triangles");
    }

    #[test]
    fn directory_and_unit_aware_import_scales_to_mm() {
        let root = scratch();
        let dir = root.join("export_dir");
        fs::create_dir_all(&dir).expect("mkdir export dir");
        let obj = dir.join("part.obj");
        fs::write(
            &obj,
            b"v 0 0 0\nv 10 0 0\nv 0 10 0\nf 1 2 3\n# File units = inches\n",
        )
        .expect("write obj");
        let mesh = import_mesh_file(&root, &dir, None).expect("directory import");
        assert!(
            approx(mesh.bounds().unwrap().size()[0], 254.0, 1e-9),
            "inches must scale to mm: {}",
            mesh.bounds().unwrap().size()[0]
        );
        let mesh_mm = import_mesh_file(&root, &obj, Some("mm")).expect("explicit mm");
        assert!(approx(mesh_mm.bounds().unwrap().size()[0], 10.0, 1e-9));
        assert!(import_mesh_file(&root, &obj, Some("furlongs")).is_err());
        fs::write(dir.join("second.stl"), b"solid x\nendsolid x\n").expect("write stl");
        let err = import_mesh_file(&root, &dir, None).expect_err("ambiguous dir");
        assert_eq!(err.code, "INVALID_ARGUMENT", "{err}");
    }

    #[test]
    fn simulate_gravity_levels_ground_contact_and_invariants() {
        let root = scratch();
        initialize_cad_store(&root).expect("provision");
        let (doc, _, _) = create_cad_document(&root, "Physics").expect("create");
        let id = doc.doc_id.clone();
        apply_cad_op(
            &root,
            &id,
            r#"{"op":"add_primitive","shape":"box","name":"Faller","params":{"size_x":1000.0,"size_y":1000.0,"size_z":1000.0}}"#,
        )
        .expect("box");
        apply_cad_op(
            &root,
            &id,
            r#"{"op":"transform_body","body_id":"body-0001","translate":[0.0,0.0,5500.0]}"#,
        )
        .expect("lift");

        let (_, _, _, report) = apply_cad_op_report(
            &root,
            &id,
            r#"{"op":"simulate","gravity_level":"earth","dt_ms":1,"steps":1000}"#,
        )
        .expect("free fall");
        let report = report.expect("simulate report");
        let (doc2, _, _) = load_cad_snapshot(&root, &id).expect("load");
        let mesh = load_mesh(&root, &doc2.bodies[0].mesh_hash).expect("mesh");
        let drop = 5500.0 - mesh.bounds().unwrap().center()[2];
        // Analytic drop after 1 s: 0.5 * 9810 = 4905 mm; semi-implicit Euler
        // overshoots by 0.5 * a * dt * t = ~4.9 mm.
        assert!((drop - 4905.0).abs() < 20.0, "drop {drop} report {report}");
        let free_fall_drift: f64 = report
            .split("\"max_energy_drift_rel\":")
            .nth(1)
            .unwrap()
            .split(',')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(free_fall_drift < 0.01, "free-fall drift {free_fall_drift}");

        let (_, _, _, report) = apply_cad_op_report(
            &root,
            &id,
            r#"{"op":"simulate","gravity_level":"earth","dt_ms":1,"steps":3000,"ground_z":0.0,"restitution":0.0,"friction":0.5}"#,
        )
        .expect("ground contact");
        let report = report.expect("ground report");
        let (doc3, _, _) = load_cad_snapshot(&root, &id).expect("load");
        let mesh = load_mesh(&root, &doc3.bodies[0].mesh_hash).expect("mesh");
        let bounds = mesh.bounds().unwrap();
        assert!(
            bounds.min[2].abs() < 1.0,
            "resting bottom {} report {report}",
            bounds.min[2]
        );
        let contacts: u64 = report
            .split("\"contacts\":")
            .nth(1)
            .unwrap()
            .split(',')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(contacts > 0, "{report}");
        let gain: f64 = report
            .split("\"max_energy_gain_rel\":")
            .nth(1)
            .unwrap()
            .split(',')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(gain < 0.05, "energy gain {gain} report {report}");
        let final_energy: f64 = report
            .split("\"energy_final\":")
            .nth(1)
            .unwrap()
            .split(',')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let initial_energy: f64 = report
            .split("\"energy_initial\":")
            .nth(1)
            .unwrap()
            .split(',')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            final_energy <= initial_energy,
            "contact must not add energy: {final_energy} > {initial_energy}"
        );
    }

    #[test]
    fn simulate_gravity_levels_scale_and_reject_invalid_parameters() {
        let root = scratch();
        initialize_cad_store(&root).expect("provision");
        let drop_for = |level: &str| -> f64 {
            let (doc, _, _) = create_cad_document(&root, level).expect("create");
            let id = doc.doc_id;
            apply_cad_op(
                &root,
                &id,
                r#"{"op":"add_primitive","shape":"box","name":"B","params":{"size_x":10.0,"size_y":10.0,"size_z":10.0}}"#,
            )
            .expect("box");
            apply_cad_op(
                &root,
                &id,
                r#"{"op":"transform_body","body_id":"body-0001","translate":[0.0,0.0,1000.0]}"#,
            )
            .expect("lift");
            apply_cad_op(
                &root,
                &id,
                &format!(
                    r#"{{"op":"simulate","gravity_level":"{level}","dt_ms":10,"steps":100}}"#
                ),
            )
            .expect("simulate");
            let (doc2, _, _) = load_cad_snapshot(&root, &id).expect("load");
            let mesh = load_mesh(&root, &doc2.bodies[0].mesh_hash).expect("mesh");
            1000.0 - mesh.bounds().unwrap().center()[2]
        };
        let earth = drop_for("earth");
        let moon = drop_for("moon");
        assert!(earth > moon, "earth {earth} moon {moon}");
        assert!(
            (moon / earth - 1620.0 / 9810.0).abs() < 0.01,
            "ratio {}",
            moon / earth
        );

        let (doc, _, _) = create_cad_document(&root, "Zero").expect("create");
        let id = doc.doc_id;
        apply_cad_op(
            &root,
            &id,
            r#"{"op":"add_primitive","shape":"box","name":"B","params":{"size_x":10.0,"size_y":10.0,"size_z":10.0}}"#,
        )
        .expect("box");
        let (_, _, _, report) =
            apply_cad_op_report(&root, &id, r#"{"op":"simulate","gravity_level":"zero","steps":100}"#)
                .expect("zero gravity");
        let report = report.expect("report");
        assert!(report.contains("\"moved_bodies\":0"), "{report}");

        for bad in [
            r#"{"op":"simulate","gravity_level":"pluto"}"#,
            r#"{"op":"simulate","gravity":[0,0,-9810],"gravity_level":"earth"}"#,
            r#"{"op":"simulate","steps":0}"#,
            r#"{"op":"simulate","dt_ms":0}"#,
            r#"{"op":"simulate","restitution":1.5}"#,
            r#"{"op":"simulate","friction":-0.1}"#,
            r#"{"op":"simulate","density_kg_m3":0}"#,
            r#"{"op":"simulate","warp":true}"#,
        ] {
            let err = apply_cad_op(&root, &id, bad).expect_err(bad);
            assert_eq!(err.code, "INVALID_ARGUMENT", "{bad}: {err}");
        }
    }

    #[test]
    fn cad_max_coverage_primitives_ops_and_exports() {
        let wedge = wedge_mesh(10.0, 20.0, 30.0).expect("wedge");
        assert!(approx(wedge.volume(), 3000.0, 1e-9), "wedge vol {}", wedge.volume());
        assert!(wedge.is_watertight(1e-6), "wedge watertight");
        assert_eq!(wedge.bounds().unwrap().size(), [10.0, 20.0, 30.0]);

        let tube = tube_mesh(10.0, 5.0, 12.0, 48).expect("tube");
        let expected_tube = std::f64::consts::PI * (100.0 - 25.0) * 12.0;
        assert!(approx(tube.volume(), expected_tube, 0.02), "tube vol {}", tube.volume());
        assert!(tube.is_watertight(1e-5), "tube watertight");

        let capsule = capsule_mesh(6.0, 20.0, 32).expect("capsule");
        let expected_capsule = std::f64::consts::PI * 36.0 * 20.0
            + 4.0 / 3.0 * std::f64::consts::PI * 6.0_f64.powi(3);
        assert!(
            approx(capsule.volume(), expected_capsule, 0.03),
            "capsule vol {} expected {expected_capsule}",
            capsule.volume()
        );
        assert!(capsule.is_watertight(1e-5), "capsule watertight");
        let cb = capsule.bounds().unwrap().size();
        assert!(approx(cb[2], 32.0, 0.02), "capsule height {}", cb[2]);

        assert!(tube_mesh(10.0, 10.0, 5.0, 16).is_err());
        assert!(wedge_mesh(0.0, 1.0, 1.0).is_err());

        let root = scratch();
        initialize_cad_store(&root).expect("provision CAD");
        let status = cad_status(&root).expect("status");
        assert!(status.primitives.contains(&"wedge".to_string()));
        assert!(status.primitives.contains(&"tube".to_string()));
        assert!(status.primitives.contains(&"capsule".to_string()));
        assert!(status.export_formats.contains(&"off".to_string()));
        assert!(status.export_formats.contains(&"gltf".to_string()));
        assert!(status.export_formats.contains(&"stlb".to_string()));
        assert!(status.ops.contains(&"pattern_body".to_string()));
        assert_eq!(status.max_bodies, MAX_CAD_BODIES as u32);
        assert_eq!(status.max_pattern_count, MAX_PATTERN_COUNT);
        assert_eq!(status.max_triangles, MAX_CAD_TRIANGLES as u32);

        let (doc, _, _) = create_cad_document(&root, "Full Coverage").expect("create");
        let id = doc.doc_id.clone();
        let (doc, _, _) = apply_cad_op(
            &root,
            &id,
            r#"{"op":"add_primitive","shape":"box","name":"Base","params":{"size_x":10.0,"size_y":10.0,"size_z":10.0}}"#,
        )
        .expect("add box");
        let base_id = doc.bodies[0].body_id.clone();

        let (doc, _, _) = apply_cad_op(
            &root,
            &id,
            &format!(r#"{{"op":"duplicate_body","body_id":"{base_id}","translate":[30.0,0.0,0.0]}}"#),
        )
        .expect("duplicate");
        assert_eq!(doc.bodies.len(), 2);
        assert_eq!(doc.bodies[1].body_id, "body-0002");

        let (doc, _, _) = apply_cad_op(
            &root,
            &id,
            &format!(r#"{{"op":"mirror_body","body_id":"{base_id}","axis":"x","copy":true}}"#),
        )
        .expect("mirror copy");
        assert_eq!(doc.bodies.len(), 3);
        assert_eq!(doc.bodies[2].name, "Base Mirror X");

        let (doc, _, _) = apply_cad_op(
            &root,
            &id,
            &format!(r#"{{"op":"mirror_body","body_id":"body-0002","axis":"y","copy":false}}"#),
        )
        .expect("mirror in place");
        assert_eq!(doc.bodies.len(), 3);
        assert_eq!(doc.bodies[1].name, "Base Copy");

        let (doc, _, _) = apply_cad_op(
            &root,
            &id,
            &format!(r#"{{"op":"pattern_body","body_id":"{base_id}","count":3,"translate":[0.0,20.0,0.0]}}"#),
        )
        .expect("pattern");
        assert_eq!(doc.bodies.len(), 5);
        assert_eq!(doc.bodies[3].name, "Base 2");
        assert_eq!(doc.bodies[4].name, "Base 3");

        let third_id = doc.bodies[3].body_id.clone();
        let (doc, _, _) = apply_cad_op(
            &root,
            &id,
            &format!(r#"{{"op":"rename_body","body_id":"{third_id}","name":"Row Part"}}"#),
        )
        .expect("rename body");
        assert_eq!(doc.bodies[3].name, "Row Part");
        let (doc, _, _) = apply_cad_op(
            &root,
            &id,
            &format!(r##"{{"op":"set_body_color","body_id":"{third_id}","color":"#112233"}}"##),
        )
        .expect("recolor body");
        assert_eq!(doc.bodies[3].color, "#112233");
        let (doc, _, _) = apply_cad_op(
            &root,
            &id,
            r#"{"op":"rename_doc","name":"Renamed Coverage"}"#,
        )
        .expect("rename doc");
        assert_eq!(doc.name, "Renamed Coverage");

        let measured = measure_cad_document(&root, &id).expect("measure");
        assert_eq!(measured.body_count, 5);
        assert_eq!(measured.total_triangles, 5 * 12);
        assert!(approx(measured.total_volume_mm3, 5.0 * 1000.0, 1e-6));
        let bounds = measured.bounds.expect("bounds");
        // Base spans [-5,5] on X, shifted copy [25,35], row copies at y=20,40.
        assert!(approx(bounds.min[0], -5.0, 1e-6));
        assert!(approx(bounds.max[0], 35.0, 1e-6));
        assert!(approx(bounds.max[1], 45.0, 1e-6));

        let off = export_cad_document(&root, &id, None, "off", Some("coverage.off"))
            .expect("export off");
        let off_bytes = fs::read(&off.output_path).expect("read off");
        assert!(off_bytes.starts_with(b"OFF\n"));
        let off_text = std::str::from_utf8(&off_bytes).expect("off utf8");
        let counts_line = off_text.lines().nth(1).expect("off counts");
        assert_eq!(counts_line, format!("{} {} 0", off.vertex_count, off.triangle_count));
        assert_eq!(off.vertex_count, measured.total_vertices as u32);
        assert_eq!(off.triangle_count, measured.total_triangles as u32);
        assert_eq!(
            blake3_file_hex(Path::new(&off.output_path)).unwrap(),
            off.content_hash
        );

        let wcpv = export_cad_document(&root, &id, None, "wcpv", Some("coverage.wcpv"))
            .expect("export wcpv");
        let wcpv_bytes = fs::read(&wcpv.output_path).expect("read wcpv");
        assert_eq!(wcpv.format, "wcpv");
        assert!(wcpv_bytes.starts_with(b"WCPV0001"));
        let wcpv_nv = u32::from_le_bytes(wcpv_bytes[8..12].try_into().unwrap()) as usize;
        let wcpv_nt = u32::from_le_bytes(wcpv_bytes[12..16].try_into().unwrap()) as usize;
        assert_eq!(wcpv_nt as u32, wcpv.triangle_count);
        assert_eq!(wcpv_bytes.len(), 16 + wcpv_nv * 12 + wcpv_nt * 12 + wcpv_nt * 3);
        let wcpv_colors = &wcpv_bytes[16 + wcpv_nv * 12 + wcpv_nt * 12..];
        assert!(wcpv_colors.chunks(3).any(|c| c == [0x11, 0x22, 0x33]));
        assert_eq!(
            blake3_file_hex(Path::new(&wcpv.output_path)).unwrap(),
            wcpv.content_hash
        );

        let stlb = export_cad_document(&root, &id, None, "stlb", Some("coverage-binary.stl"))
            .expect("export binary stl");
        let stlb_bytes = fs::read(&stlb.output_path).expect("read binary stl");
        assert_eq!(stlb.format, "stlb");
        assert_eq!(stlb_bytes.len(), 84 + stlb.triangle_count as usize * 50);
        let stlb_mesh = parse_stl_mesh(&stlb_bytes).expect("parse binary stl");
        assert_eq!(stlb_mesh.triangle_count() as u32, stlb.triangle_count);
        assert_eq!(blake3_file_hex(Path::new(&stlb.output_path)).unwrap(), stlb.content_hash);
        let ascii_stl = export_cad_document(&root, &id, None, "stl", Some("coverage-ascii.stl"))
            .expect("export ascii stl");
        assert!(stlb.size_bytes < ascii_stl.size_bytes);

        let gltf = export_cad_document(&root, &id, None, "gltf", Some("coverage.gltf"))
            .expect("export gltf");
        let gltf_text = fs::read_to_string(&gltf.output_path).expect("read gltf");
        let parsed = parse_json(&gltf_text).expect("valid gltf json");
        let fields = json_obj(&parsed, "gltf").expect("gltf object");
        assert!(field(fields, "asset", "gltf").is_ok());
        assert!(gltf_text.contains("\"version\":\"2.0\""));
        assert!(gltf_text.contains("data:application/octet-stream;base64,"));
        assert!(gltf_text.contains("\"COLOR_0\":2"));
        assert_eq!(gltf.triangle_count, measured.total_triangles as u32);
        let Json::Array(buffers) = field(fields, "buffers", "gltf").expect("buffers") else {
            panic!("gltf buffers must be array");
        };
        assert_eq!(buffers.len(), 1);
        let buffer_fields = json_obj(&buffers[0], "gltf.buffers[0]").expect("buffer object");
        let buffer_len = j_u64(
            field(buffer_fields, "byteLength", "gltf.buffers[0]").expect("byteLength"),
            "gltf.buffers[0].byteLength",
        )
        .expect("byteLength u64");
        let uri = j_str(
            field(buffer_fields, "uri", "gltf.buffers[0]").expect("uri"),
            "gltf.buffers[0].uri",
        )
        .expect("uri string");
        let payload = uri
            .strip_prefix("data:application/octet-stream;base64,")
            .expect("gltf buffer uri prefix");
        let decoded = decode_base64(payload);
        assert_eq!(decoded.len() as u64, buffer_len);

        let Json::Array(buffer_views) =
            field(fields, "bufferViews", "gltf").expect("bufferViews")
        else {
            panic!("gltf bufferViews must be array");
        };
        assert_eq!(buffer_views.len(), 3);
        let color_view = json_obj(&buffer_views[2], "gltf.bufferViews[2]")
            .expect("color bufferView object");
        let color_offset = j_u64(
            field(color_view, "byteOffset", "gltf.bufferViews[2]").expect("byteOffset"),
            "gltf.bufferViews[2].byteOffset",
        )
        .expect("color byteOffset");
        let color_len = j_u64(
            field(color_view, "byteLength", "gltf.bufferViews[2]").expect("byteLength"),
            "gltf.bufferViews[2].byteLength",
        )
        .expect("color byteLength");
        assert_eq!(color_len, gltf.vertex_count as u64 * 12);
        assert_eq!(color_offset + color_len, buffer_len);

        let Json::Array(accessors) =
            field(fields, "accessors", "gltf").expect("accessors")
        else {
            panic!("gltf accessors must be array");
        };
        assert_eq!(accessors.len(), 3);
        let color_accessor = json_obj(&accessors[2], "gltf.accessors[2]")
            .expect("color accessor object");
        assert_eq!(
            j_u64(
                field(color_accessor, "bufferView", "gltf.accessors[2]").expect("bufferView"),
                "gltf.accessors[2].bufferView",
            )
            .expect("color bufferView index"),
            2
        );
        assert_eq!(
            j_u64(
                field(color_accessor, "componentType", "gltf.accessors[2]")
                    .expect("componentType"),
                "gltf.accessors[2].componentType",
            )
            .expect("color componentType"),
            5126
        );
        assert_eq!(
            j_u64(
                field(color_accessor, "count", "gltf.accessors[2]").expect("count"),
                "gltf.accessors[2].count",
            )
            .expect("color count"),
            gltf.vertex_count as u64
        );
        assert_eq!(
            j_str(
                field(color_accessor, "type", "gltf.accessors[2]").expect("type"),
                "gltf.accessors[2].type",
            )
            .expect("color type"),
            "VEC3"
        );

        let expected_rgb = [17.0_f32 / 255.0, 34.0_f32 / 255.0, 51.0_f32 / 255.0];
        let expected_bytes: Vec<u8> = expected_rgb
            .iter()
            .flat_map(|component| component.to_le_bytes())
            .collect();
        let color_section =
            &decoded[color_offset as usize..(color_offset + color_len) as usize];
        let recolored_vertices = color_section
            .chunks_exact(12)
            .filter(|chunk| *chunk == expected_bytes.as_slice())
            .count();
        assert_eq!(recolored_vertices, 8, "expected 8 #112233 vertices in COLOR_0");

        let err = apply_cad_op(
            &root,
            &id,
            &format!(r#"{{"op":"mirror_body","body_id":"{base_id}","axis":"q","copy":true}}"#),
        )
        .expect_err("bad axis");
        assert_eq!(err.code, "INVALID_ARGUMENT");
        let err = apply_cad_op(
            &root,
            &id,
            &format!(r#"{{"op":"mirror_body","body_id":"{base_id}","axis":"x","copy":false,"name":"Nope"}}"#),
        )
        .expect_err("name with copy false");
        assert_eq!(err.code, "INVALID_ARGUMENT");
        let err = apply_cad_op(
            &root,
            &id,
            &format!(r#"{{"op":"pattern_body","body_id":"{base_id}","count":2,"translate":[0.0,0.0,0.0]}}"#),
        )
        .expect_err("zero pattern step");
        assert_eq!(err.code, "INVALID_ARGUMENT");
        let err = apply_cad_op(
            &root,
            &id,
            &format!(r#"{{"op":"pattern_body","body_id":"{base_id}","count":1,"translate":[1.0,0.0,0.0]}}"#),
        )
        .expect_err("count too small");
        assert_eq!(err.code, "INVALID_ARGUMENT");
        let err = apply_cad_op(
            &root,
            &id,
            &format!(r#"{{"op":"pattern_body","body_id":"{base_id}","count":129,"translate":[1.0,0.0,0.0]}}"#),
        )
        .expect_err("count too large");
        assert_eq!(err.code, "INVALID_ARGUMENT");
    }

    #[test]
    fn manta_world_plan_and_generate_world_validation() {
        let root = scratch();
        initialize_cad_store(&root).expect("provision CAD");
        let (mut doc, _, _) = create_cad_document(&root, "Manta Plan").expect("create");
        let plan = r##"{"generator":"manta-worldgen-v1","bodies":[
            {"name":"Manta Ground","shape":"box","params":{"size_x":1000.0,"size_y":1000.0,"size_z":50.0},"color":"#3f6b4a","translate":[0.0,0.0,-25.0]},
            {"name":"Manta Tower","shape":"box","params":{"size_x":100.0,"size_y":100.0,"size_z":300.0},"color":"#aabbcc","translate":[0.0,0.0,150.0]},
            {"name":"Manta Roof","shape":"wedge","params":{"size_x":140.0,"size_y":140.0,"size_z":80.0},"color":"#aabbcc","translate":[0.0,0.0,300.0]},
            {"name":"Manta Tree","shape":"sphere","params":{"radius":30.0,"lat_segments":6,"lon_segments":8},"color":"#2f7a3f","translate":[200.0,0.0,100.0]}
        ]}"##;
        let added = apply_world_plan_json(&root, &mut doc, plan).expect("apply plan");
        assert_eq!(added, 4);
        assert_eq!(doc.bodies.len(), 4);
        assert_eq!(doc.bodies[0].name, "Manta Ground");
        assert_eq!(doc.bodies[1].color, "#aabbcc");
        let (_saved, hash, _) = crate::cad_core::save_cad_document(&root, &doc).expect("save plan");
        assert_eq!(hash.len(), 64);
        let measured = measure_cad_document(&root, &doc.doc_id).expect("measure plan");
        assert_eq!(measured.body_count, 4);
        assert!(measured.bounds.is_some());

        assert!(apply_world_plan_json(&root, &mut doc, r#"{"bodies":[]}"#).is_err());
        assert!(apply_world_plan_json(&root, &mut doc, r#"{"bodies":[{"name":"X","shape":"box","params":{"size_x":1.0,"size_y":1.0,"size_z":1.0},"bogus":1}]}"#).is_err());
        assert!(apply_world_plan_json(&root, &mut doc, r#"{"bodies":[{"name":"X","shape":"nope","params":{}}]}"#).is_err());

        let err = apply_cad_op(&root, &doc.doc_id, r#"{"op":"generate_world","rooms":2}"#)
            .expect_err("rooms too small");
        assert_eq!(err.code, "INVALID_ARGUMENT");
        let err = apply_cad_op(&root, &doc.doc_id, r#"{"op":"generate_world","seed":1000001}"#)
            .expect_err("seed too large");
        assert_eq!(err.code, "INVALID_ARGUMENT");

        if std::env::var("WRIGHT_MANTA_BRIDGE").is_err() {
            let bridge_dir = root.join("integrations").join("manta");
            fs::create_dir_all(&bridge_dir).expect("mkdir bridge dir");
            let bridge = bridge_dir.join("wright_world.py");
            fs::write(&bridge, b"#!/usr/bin/env python3\n").expect("write bridge");
            assert_eq!(manta_world_bridge_path(&root), bridge);
        }
        let err = apply_cad_op(&root, &doc.doc_id, r#"{"op":"generate_world","size_m":10.0}"#)
            .expect_err("size too small");
        assert_eq!(err.code, "INVALID_ARGUMENT");
        let err = apply_cad_op(&root, &doc.doc_id, r#"{"op":"generate_world","bogus":1}"#)
            .expect_err("unknown field");
        assert_eq!(err.code, "INVALID_ARGUMENT");
    }
}
