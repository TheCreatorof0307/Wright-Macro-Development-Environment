//! M29 Daily-Driver Frontier: Read-Only File-Based Customization Discovery & Cryptographic Inventory.
//!
//! Discovers workspace governance rules, Agent Skills (`SKILL.md` YAML frontmatter),
//! reusable workflow prompts, and declarative `.wright/{premise.conf,ci.json}` configs
//! under strict workspace confinement using pinned directory descriptors (`openat` with
//! `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`), nonblocking regular-file opens rejecting
//! intermediate symlinks and hardlinks (`nlink > 1`), `<= 64 KiB` bounded reads,
//! bounded directory enumeration, deterministic sorted output capped at 256 entries, and
//! zero secret-file reads (`is_hard_excluded_file_name` / `is_hard_excluded_rel`).

use crate::vcs::blake3_hex;
use crate::workspace_scan::{
    is_hard_excluded_file_name, is_hard_excluded_rel, is_unbounded_workspace_root,
};
use std::ffi::CString;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

const MAX_CUSTOMIZATION_BYTES: u64 = 65_536;
const MAX_CUSTOMIZATION_ENTRIES: usize = 256;
const MAX_DIR_SCAN_ENTRIES: usize = 1_024;
const MAX_FRONTMATTER_LINES: usize = 64;
const MAX_FIELD_LEN: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomizationError {
    pub code: String,
    pub message: String,
}

impl CustomizationError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for CustomizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for CustomizationError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CustomizationKind {
    Rule,
    Skill,
    Workflow,
    PremiseConfig,
    CiConfig,
}

impl CustomizationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "Rule",
            Self::Skill => "Skill",
            Self::Workflow => "Workflow",
            Self::PremiseConfig => "PremiseConfig",
            Self::CiConfig => "CiConfig",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let normalized: String = s
            .chars()
            .filter(|c| !matches!(c, '_' | '-' | ' ' | '\t'))
            .collect::<String>()
            .to_ascii_lowercase();
        match normalized.as_str() {
            "rule" | "rules" => Some(Self::Rule),
            "skill" | "skills" => Some(Self::Skill),
            "workflow" | "workflows" | "prompt" | "prompts" => Some(Self::Workflow),
            "premiseconfig" | "premise" => Some(Self::PremiseConfig),
            "ciconfig" | "ci" => Some(Self::CiConfig),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomizationEntry {
    pub kind: CustomizationKind,
    pub name: String,
    pub description: String,
    pub rel_path: String,
    pub byte_len: u64,
    pub blake3_hex: String,
    pub frontmatter_valid: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomizationInventory {
    pub workspace_root: String,
    pub total_count: usize,
    /// Advisory: true when directory enumeration or the 256-entry cap dropped
    /// candidates. Not covered by `inventory_blake3`, which frames entries only.
    pub truncated: bool,
    pub inventory_blake3: String,
    pub entries: Vec<CustomizationEntry>,
}

fn c_segment(seg: &str) -> Option<CString> {
    if seg.is_empty() || seg == "." || seg == ".." || seg.contains('/') || seg.contains('\0') {
        return None;
    }
    CString::new(seg).ok()
}

/// Applies the institutional secret denylist to the portion of `rel` below the
/// deliberate customization roots (`.agents`, `.wright`), which must themselves
/// remain traversable for discovery. The leaf file name is always re-checked.
fn is_secret_rel_path(rel: &str) -> bool {
    let path = Path::new(rel);
    let rest: PathBuf = match path.components().next() {
        Some(Component::Normal(first)) if first == ".agents" || first == ".wright" => {
            path.components().skip(1).collect()
        }
        _ => path.to_path_buf(),
    };
    if rest.as_os_str().is_empty() {
        return false;
    }
    is_hard_excluded_rel(&rest, false)
        || path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_hard_excluded_file_name)
}

fn open_dir_root(canon_root: &Path) -> Result<OwnedFd, CustomizationError> {
    let expected_meta = fs::symlink_metadata(canon_root).map_err(|e| {
        CustomizationError::new("INVALID_WORKSPACE", format!("workspace stat failed: {e}"))
    })?;
    if expected_meta.file_type().is_symlink() || !expected_meta.file_type().is_dir() {
        return Err(CustomizationError::new(
            "INVALID_WORKSPACE",
            "workspace root must be a non-symlink directory",
        ));
    }
    let cpath = CString::new(canon_root.as_os_str().as_bytes()).map_err(|_| {
        CustomizationError::new("INVALID_WORKSPACE", "workspace path contains NUL byte")
    })?;
    // SAFETY: `cpath` is a valid NUL-terminated path; fd is checked >= 0 before wrapping in OwnedFd.
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(CustomizationError::new(
            "INVALID_WORKSPACE",
            format!(
                "cannot pin workspace dirfd: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    // SAFETY: `fd` is a valid freshly opened file descriptor owned exclusively here.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    // Verify pinned fd matches canonicalized workspace (dev, ino) AND re-verify its `/proc/self/fd` target is bounded.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0 {
        return Err(CustomizationError::new(
            "INVALID_WORKSPACE",
            "fstat on workspace dirfd failed",
        ));
    }
    if st.st_dev != expected_meta.dev() || st.st_ino != expected_meta.ino() {
        return Err(CustomizationError::new(
            "POLICY_BLOCKED",
            "workspace root identity changed during open (TOCTOU rejected)",
        ));
    }
    let proc_link = format!("/proc/self/fd/{}", owned.as_raw_fd());
    let fd_path = fs::read_link(&proc_link).map_err(|e| {
        CustomizationError::new(
            "INVALID_WORKSPACE",
            format!("cannot verify pinned workspace fd path: {e}"),
        )
    })?;
    if fd_path.as_path() != canon_root || is_unbounded_workspace_root(&fd_path) {
        return Err(CustomizationError::new(
            "POLICY_BLOCKED",
            "pinned workspace fd path diverged or resolved to unbounded root",
        ));
    }
    Ok(owned)
}

fn open_subdir_pinned(parent_fd: &OwnedFd, segment: &str) -> Option<OwnedFd> {
    let cname = c_segment(segment)?;
    // SAFETY: `parent_fd` is an open directory fd and `cname` is a single NUL-terminated path segment.
    let fd = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` is a freshly opened valid descriptor owned exclusively here.
    Some(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open_rel_dir_pinned(root_fd: &OwnedFd, segments: &[&str]) -> Option<OwnedFd> {
    let mut cur = open_subdir_pinned(root_fd, segments.first()?)?;
    for &seg in segments.get(1..).unwrap_or_default() {
        cur = open_subdir_pinned(&cur, seg)?;
    }
    Some(cur)
}

fn open_regular_at_pinned(dir_fd: &OwnedFd, name: &str) -> Option<(File, u64)> {
    if is_hard_excluded_file_name(name) {
        return None;
    }
    let cname = c_segment(name)?;
    // SAFETY: `dir_fd` is a pinned directory fd; O_NOFOLLOW | O_NONBLOCK prevents symlink traversal and FIFO stalls.
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` is a valid freshly opened descriptor; wrapping in `File` guarantees close on drop.
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.nlink() != 1 || meta.len() > MAX_CUSTOMIZATION_BYTES {
        return None;
    }
    Some((file, meta.len()))
}

fn list_dir_names_bounded(dir_fd: &OwnedFd) -> (Vec<String>, bool) {
    // Duplicate fd so fdopendir takes ownership of the dup without closing `dir_fd`.
    // SAFETY: `dir_fd` is an open directory descriptor; F_DUPFD_CLOEXEC duplicates it safely.
    let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return (Vec::new(), false);
    }
    // SAFETY: `dup_fd` is a valid open directory fd transferred exclusively to `fdopendir`.
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        // SAFETY: `fdopendir` failed so we still own `dup_fd`.
        unsafe { libc::close(dup_fd) };
        return (Vec::new(), false);
    }
    let mut names = Vec::new();
    let mut raw_seen: usize = 0;
    let mut truncated = false;
    loop {
        // SAFETY: `dirp` is a valid non-null DIR* opened above.
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            break;
        }
        // SAFETY: `d_name` is a NUL-terminated C string inside the returned dirent.
        let cstr = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        if cstr.to_bytes() == b"." || cstr.to_bytes() == b".." {
            continue;
        }
        if raw_seen >= MAX_DIR_SCAN_ENTRIES {
            truncated = true;
            break;
        }
        raw_seen += 1;
        let Ok(name) = cstr.to_str() else {
            continue;
        };
        names.push(name.to_string());
    }
    // SAFETY: `dirp` is non-null and closed exactly once here (also closes `dup_fd`).
    unsafe { libc::closedir(dirp) };
    names.sort();
    (names, truncated)
}

fn read_bounded(mut file: File) -> Result<Vec<u8>, CustomizationError> {
    let mut buf = Vec::new();
    file.by_ref()
        .take(MAX_CUSTOMIZATION_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| CustomizationError::new("IO_ERROR", format!("read failed: {e}")))?;
    if buf.len() as u64 > MAX_CUSTOMIZATION_BYTES {
        return Err(CustomizationError::new(
            "LIMIT_EXCEEDED",
            "customization file exceeds 64 KiB cap",
        ));
    }
    Ok(buf)
}

fn strip_yaml_quotes(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        match t.find(" #") {
            Some(idx) => t[..idx].trim_end().to_string(),
            None => t.to_string(),
        }
    }
}

/// Sanitizes untrusted frontmatter values: strips control characters and caps length.
fn bounded_field(raw: &str) -> String {
    raw.chars()
        .take(MAX_FIELD_LEN)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Minimal, allocation-bounded YAML-subset scan for `SKILL.md` frontmatter.
///
/// Only `name` and `description` are ever extracted; every other key (including
/// credential-shaped ones such as `token` or `api_key`) is discarded unread.
fn parse_skill_frontmatter(text: &str) -> (String, String, bool) {
    let mut lines = text.lines();
    let Some(first) = lines.next() else {
        return (String::new(), String::new(), false);
    };
    if first.trim() != "---" {
        return (String::new(), String::new(), false);
    }
    let mut name = String::new();
    let mut description = String::new();
    let mut closed = false;
    for line in lines.take(MAX_FRONTMATTER_LINES) {
        let trimmed = line.trim();
        if trimmed == "---" {
            closed = true;
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = bounded_field(&strip_yaml_quotes(v));
            if key == "name" && name.is_empty() {
                name = val;
            } else if key == "description" && description.is_empty() {
                description = val;
            }
        }
    }
    let valid = closed && !name.is_empty() && !description.is_empty();
    (name, description, valid)
}

fn inspect_at_pinned(
    dir_fd: &OwnedFd,
    file_name: &str,
    rel_path: String,
    kind: CustomizationKind,
    default_name: String,
) -> Option<CustomizationEntry> {
    if is_secret_rel_path(&rel_path) {
        return None;
    }
    let (file, _len) = open_regular_at_pinned(dir_fd, file_name)?;
    let bytes = read_bounded(file).ok()?;
    let digest = blake3_hex(&bytes);
    let (name, description, frontmatter_valid) = match kind {
        CustomizationKind::Skill => match std::str::from_utf8(&bytes) {
            Ok(txt) => {
                let (n, d, valid) = parse_skill_frontmatter(txt);
                (if n.is_empty() { default_name } else { n }, d, valid)
            }
            Err(_) => (default_name, String::new(), false),
        },
        CustomizationKind::Rule => (default_name, "Workspace governance rule".into(), true),
        CustomizationKind::Workflow => (default_name, "Workspace workflow prompt".into(), true),
        CustomizationKind::PremiseConfig => {
            (default_name, "Declarative premise config".into(), true)
        }
        CustomizationKind::CiConfig => (default_name, "Declarative CI config".into(), true),
    };
    Some(CustomizationEntry {
        kind,
        name,
        description,
        rel_path,
        byte_len: bytes.len() as u64,
        blake3_hex: digest,
        frontmatter_valid,
    })
}

fn collect_md_dir_pinned(
    root_fd: &OwnedFd,
    segments: &[&str],
    kind: CustomizationKind,
    out: &mut Vec<CustomizationEntry>,
) -> bool {
    let Some(dir_fd) = open_rel_dir_pinned(root_fd, segments) else {
        return false;
    };
    let (names, truncated) = list_dir_names_bounded(&dir_fd);
    let rel_dir = segments.join("/");
    for fname in names {
        if !fname.ends_with(".md") || is_hard_excluded_file_name(&fname) {
            continue;
        }
        let stem = fname.trim_end_matches(".md").to_string();
        let rel = format!("{rel_dir}/{fname}");
        if let Some(entry) = inspect_at_pinned(&dir_fd, &fname, rel, kind, stem) {
            out.push(entry);
        }
    }
    truncated
}

fn collect_skills_dir_pinned(
    root_fd: &OwnedFd,
    segments: &[&str],
    out: &mut Vec<CustomizationEntry>,
) -> bool {
    let Some(base_fd) = open_rel_dir_pinned(root_fd, segments) else {
        return false;
    };
    let (subdirs, truncated) = list_dir_names_bounded(&base_fd);
    let rel_base = segments.join("/");
    for dir_name in subdirs {
        let Some(sub_fd) = open_subdir_pinned(&base_fd, &dir_name) else {
            continue;
        };
        let rel = format!("{rel_base}/{dir_name}/SKILL.md");
        if let Some(entry) =
            inspect_at_pinned(&sub_fd, "SKILL.md", rel, CustomizationKind::Skill, dir_name)
        {
            out.push(entry);
        }
    }
    truncated
}

fn compute_inventory_blake3(entries: &[CustomizationEntry]) -> String {
    let mut framed = Vec::new();
    framed.extend_from_slice(b"wright-customizations-inventory-v1\0");
    framed.extend_from_slice(&(entries.len() as u64).to_be_bytes());
    for e in entries {
        for field in [
            e.kind.as_str(),
            e.rel_path.as_str(),
            e.name.as_str(),
            e.description.as_str(),
            e.blake3_hex.as_str(),
        ] {
            framed.extend_from_slice(&(field.len() as u64).to_be_bytes());
            framed.extend_from_slice(field.as_bytes());
        }
        framed.extend_from_slice(&e.byte_len.to_be_bytes());
        framed.push(u8::from(e.frontmatter_valid));
    }
    blake3_hex(&framed)
}

pub fn discover_workspace_customizations(
    ws_root: &Path,
) -> Result<CustomizationInventory, CustomizationError> {
    let canon_root = fs::canonicalize(ws_root).map_err(|e| {
        CustomizationError::new(
            "INVALID_WORKSPACE",
            format!("workspace canonicalize failed: {e}"),
        )
    })?;
    if !canon_root.is_dir() {
        return Err(CustomizationError::new(
            "INVALID_WORKSPACE",
            "workspace root is not a directory",
        ));
    }
    if is_unbounded_workspace_root(&canon_root) {
        return Err(CustomizationError::new(
            "POLICY_BLOCKED",
            "unbounded workspace root refused for customization discovery",
        ));
    }

    let root_fd = open_dir_root(&canon_root)?;
    let mut entries = Vec::new();
    let mut truncated = false;

    // 1. Governance rule files (root, .agents, and .agents/rules/*.md)
    for fname in ["AGENTS.md", "GEMINI.md", "RULES.md"] {
        if let Some(entry) = inspect_at_pinned(
            &root_fd,
            fname,
            fname.to_string(),
            CustomizationKind::Rule,
            fname.to_string(),
        ) {
            entries.push(entry);
        }
    }
    if let Some(agents_fd) = open_subdir_pinned(&root_fd, ".agents") {
        if let Some(entry) = inspect_at_pinned(
            &agents_fd,
            "AGENTS.md",
            ".agents/AGENTS.md".into(),
            CustomizationKind::Rule,
            ".agents/AGENTS.md".into(),
        ) {
            entries.push(entry);
        }
    }
    truncated |= collect_md_dir_pinned(
        &root_fd,
        &[".agents", "rules"],
        CustomizationKind::Rule,
        &mut entries,
    );

    // 2. Skills (.agents/skills/*/SKILL.md and .wright/skills/*/SKILL.md)
    truncated |= collect_skills_dir_pinned(&root_fd, &[".agents", "skills"], &mut entries);
    truncated |= collect_skills_dir_pinned(&root_fd, &[".wright", "skills"], &mut entries);

    // 3. Workflows (.agents/workflows/*.md and .wright/workflows/*.md)
    truncated |= collect_md_dir_pinned(
        &root_fd,
        &[".agents", "workflows"],
        CustomizationKind::Workflow,
        &mut entries,
    );
    truncated |= collect_md_dir_pinned(
        &root_fd,
        &[".wright", "workflows"],
        CustomizationKind::Workflow,
        &mut entries,
    );

    // 4. Declarative Premise and CI configs (metadata + BLAKE3 digest only)
    if let Some(wright_fd) = open_subdir_pinned(&root_fd, ".wright") {
        for (fname, rel, kind) in [
            (
                "premise.conf",
                ".wright/premise.conf",
                CustomizationKind::PremiseConfig,
            ),
            ("ci.json", ".wright/ci.json", CustomizationKind::CiConfig),
        ] {
            if let Some(entry) =
                inspect_at_pinned(&wright_fd, fname, rel.into(), kind, fname.into())
            {
                entries.push(entry);
            }
        }
    }

    // Deterministic order, de-duplication, and the 256-entry inventory cap.
    entries.sort_by(|a, b| {
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a.kind.as_str().cmp(b.kind.as_str()))
    });
    entries.dedup_by(|a, b| a.kind == b.kind && a.rel_path == b.rel_path);
    if entries.len() > MAX_CUSTOMIZATION_ENTRIES {
        truncated = true;
        entries.truncate(MAX_CUSTOMIZATION_ENTRIES);
    }

    let inventory_blake3 = compute_inventory_blake3(&entries);
    Ok(CustomizationInventory {
        workspace_root: canon_root.to_string_lossy().into_owned(),
        total_count: entries.len(),
        truncated,
        inventory_blake3,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static WS_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempWs(PathBuf);

    impl TempWs {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let seq = WS_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "wright_m29_cust_{tag}_{}_{nanos}_{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create temp ws");
            Self(dir)
        }

        fn entry(&self, rel: &str) -> PathBuf {
            self.0.join(rel)
        }

        fn write(&self, rel: &str, bytes: &[u8]) {
            let path = self.entry(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(path, bytes).expect("write file");
        }

        fn write_str(&self, rel: &str, text: &str) {
            self.write(rel, text.as_bytes());
        }
    }

    impl Drop for TempWs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn find<'a>(inv: &'a CustomizationInventory, rel: &str) -> Option<&'a CustomizationEntry> {
        inv.entries.iter().find(|e| e.rel_path == rel)
    }

    #[test]
    fn discovers_rules_skills_workflows_and_configs_deterministically() {
        let ws = TempWs::new("det");
        ws.write_str("AGENTS.md", "# Agents\n");
        ws.write_str("RULES.md", "# Rules\n");
        ws.write_str(".agents/AGENTS.md", "# Local agents\n");
        ws.write_str(".agents/rules/style.md", "# Style\n");
        ws.write_str(
            ".agents/skills/rust-audit/SKILL.md",
            "---\nname: rust-audit\ndescription: \"Audit Rust safety\"\n---\n# Body\n",
        );
        ws.write_str(
            ".wright/skills/release/SKILL.md",
            "---\nname: release\ndescription: Cut releases\n---\n",
        );
        ws.write_str(".agents/workflows/review.md", "# Review\n");
        ws.write_str(".wright/workflows/ship.md", "# Ship\n");
        ws.write_str(".wright/premise.conf", "check=true\n");
        ws.write_str(".wright/ci.json", "{\"stages\":[]}\n");

        let inv1 = discover_workspace_customizations(&ws.0).expect("discover 1");
        let inv2 = discover_workspace_customizations(&ws.0).expect("discover 2");
        assert_eq!(inv1, inv2);
        assert_eq!(inv1.total_count, 10);
        assert_eq!(inv1.entries.len(), 10);
        assert!(!inv1.truncated);
        assert_eq!(
            inv1.workspace_root,
            fs::canonicalize(&ws.0)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        );
        assert_eq!(inv1.inventory_blake3, inv2.inventory_blake3);
        assert_eq!(
            inv1.inventory_blake3,
            compute_inventory_blake3(&inv1.entries)
        );

        let rels: Vec<&str> = inv1.entries.iter().map(|e| e.rel_path.as_str()).collect();
        let mut sorted = rels.clone();
        sorted.sort_unstable();
        assert_eq!(rels, sorted);

        assert_eq!(
            find(&inv1, "AGENTS.md").unwrap().kind,
            CustomizationKind::Rule
        );
        assert_eq!(
            find(&inv1, ".agents/skills/rust-audit/SKILL.md")
                .unwrap()
                .kind,
            CustomizationKind::Skill
        );
        assert_eq!(
            find(&inv1, ".wright/workflows/ship.md").unwrap().kind,
            CustomizationKind::Workflow
        );
        assert_eq!(
            find(&inv1, ".wright/premise.conf").unwrap().kind,
            CustomizationKind::PremiseConfig
        );
        assert_eq!(
            find(&inv1, ".wright/ci.json").unwrap().kind,
            CustomizationKind::CiConfig
        );

        // Content mutation must change the sealed inventory digest.
        ws.write_str(".agents/rules/style.md", "# Style v2\n");
        let inv3 = discover_workspace_customizations(&ws.0).expect("discover 3");
        assert_ne!(inv1.inventory_blake3, inv3.inventory_blake3);
    }

    #[test]
    fn skill_frontmatter_parsing_is_bounded_and_never_leaks_secret_fields() {
        let ws = TempWs::new("fm");
        ws.write_str(
            ".agents/skills/quoted/SKILL.md",
            "---\nname: quoted\ndescription: \"Quoted: value # not a comment\"\ntoken: sk-live-supersecret\n---\n# Body\n",
        );
        ws.write_str(
            ".agents/skills/unclosed/SKILL.md",
            "---\nname: unclosed\ndescription: never closed\n",
        );
        ws.write_str(".agents/skills/bare/SKILL.md", "# No frontmatter here\n");
        ws.write_str(
            ".agents/skills/no-desc/SKILL.md",
            "---\nname: only-name\n---\n# Heading summary\n",
        );

        let inv = discover_workspace_customizations(&ws.0).expect("discover");

        let quoted = find(&inv, ".agents/skills/quoted/SKILL.md").expect("quoted skill");
        assert_eq!(quoted.name, "quoted");
        assert_eq!(quoted.description, "Quoted: value # not a comment");
        assert!(quoted.frontmatter_valid);

        let unclosed = find(&inv, ".agents/skills/unclosed/SKILL.md").expect("unclosed skill");
        assert_eq!(unclosed.name, "unclosed");
        assert!(!unclosed.frontmatter_valid);

        let bare = find(&inv, ".agents/skills/bare/SKILL.md").expect("bare skill");
        assert_eq!(bare.name, "bare");
        assert!(!bare.frontmatter_valid);

        let no_desc = find(&inv, ".agents/skills/no-desc/SKILL.md").expect("no-desc skill");
        assert_eq!(no_desc.name, "only-name");
        assert!(!no_desc.frontmatter_valid);

        // Secret-shaped frontmatter keys are discarded, never surfaced in the inventory.
        for entry in &inv.entries {
            assert!(!entry.name.contains("supersecret"));
            assert!(!entry.description.contains("supersecret"));
        }
    }

    #[test]
    fn skips_symlinks_hardlinks_oversized_files_and_secrets() {
        let ws = TempWs::new("sec");
        let outside = TempWs::new("outside");
        outside.write_str("escape.md", "# escaped\n");
        symlink(outside.entry("escape.md"), ws.entry("AGENTS.md")).expect("symlink");

        // Hardlink escape inside the workspace must also be skipped (nlink > 1).
        let _ = fs::hard_link(outside.entry("escape.md"), ws.entry("RULES.md"));

        ws.write_str(".agents/rules/.env", "TOKEN=do-not-read\n");
        ws.write_str(".agents/rules/id_rsa", "PRIVATE KEY\n");
        ws.write_str(
            ".agents/skills/.ssh/SKILL.md",
            "---\nname: ssh\ndescription: hidden\n---\n",
        );
        ws.write(
            ".agents/rules/huge.md",
            &vec![b'A'; (MAX_CUSTOMIZATION_BYTES + 10) as usize],
        );
        ws.write_str(".agents/rules/clean.md", "# Clean rule\n");

        let inv = discover_workspace_customizations(&ws.0).expect("discover");
        assert_eq!(inv.total_count, 1);
        assert_eq!(inv.entries[0].rel_path, ".agents/rules/clean.md");
        assert!(find(&inv, ".agents/rules/huge.md").is_none());
        assert!(find(&inv, ".agents/skills/.ssh/SKILL.md").is_none());
    }

    #[test]
    fn rejects_unbounded_and_non_directory_roots() {
        let err = discover_workspace_customizations(Path::new("/")).unwrap_err();
        assert_eq!(err.code, "POLICY_BLOCKED");
        assert!(err.to_string().contains("POLICY_BLOCKED"));

        let ws = TempWs::new("roots");
        let missing = ws.0.join("missing");
        let err = discover_workspace_customizations(&missing).unwrap_err();
        assert_eq!(err.code, "INVALID_WORKSPACE");

        ws.write_str("plain.txt", "not a directory");
        let err = discover_workspace_customizations(&ws.entry("plain.txt")).unwrap_err();
        assert_eq!(err.code, "INVALID_WORKSPACE");
    }

    #[test]
    fn empty_workspace_has_stable_inventory_digest() {
        let ws = TempWs::new("empty");
        let inv = discover_workspace_customizations(&ws.0).expect("discover");
        assert_eq!(inv.total_count, 0);
        assert!(inv.entries.is_empty());
        assert!(!inv.truncated);
        assert_eq!(inv.inventory_blake3, compute_inventory_blake3(&[]));
        assert_ne!(inv.inventory_blake3, crate::vcs::blake3_hex(b""));
    }

    #[test]
    fn inventory_is_capped_at_256_entries_after_sorting() {
        let ws = TempWs::new("cap");
        for i in 0..300 {
            ws.write_str(&format!(".agents/rules/rule-{i:03}.md"), "# r\n");
        }
        let inv = discover_workspace_customizations(&ws.0).expect("discover");
        assert_eq!(inv.total_count, MAX_CUSTOMIZATION_ENTRIES);
        assert_eq!(inv.entries.len(), MAX_CUSTOMIZATION_ENTRIES);
        assert!(inv.truncated);
        assert_eq!(
            inv.entries.first().unwrap().rel_path,
            ".agents/rules/rule-000.md"
        );
        assert_eq!(
            inv.entries.last().unwrap().rel_path,
            ".agents/rules/rule-255.md"
        );
    }

    #[test]
    fn customization_kind_round_trips_through_parse() {
        for kind in [
            CustomizationKind::Rule,
            CustomizationKind::Skill,
            CustomizationKind::Workflow,
            CustomizationKind::PremiseConfig,
            CustomizationKind::CiConfig,
        ] {
            assert_eq!(CustomizationKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(
            CustomizationKind::parse("premise-config"),
            Some(CustomizationKind::PremiseConfig)
        );
        assert_eq!(CustomizationKind::parse("nonsense"), None);
    }
}
