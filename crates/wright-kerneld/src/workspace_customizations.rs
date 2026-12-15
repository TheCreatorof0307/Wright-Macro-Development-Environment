//! M29 Daily-Driver Frontier: Read-Only File-Based Customization Discovery & Cryptographic Inventory.
//!
//! Discovers workspace governance rules, Agent Skills (`SKILL.md` YAML frontmatter),
//! reusable workflow prompts, and declarative `.wright/{premise.conf,ci.json}` configs
//! under strict workspace confinement using pinned directory descriptors (`openat` with
//! `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`), nonblocking regular-file opens rejecting
//! intermediate symlinks and hardlinks (`nlink > 1`), `<= 64 KiB` bounded reads,
//! bounded directory enumeration with explicit truncation reporting, and zero secret-file reads.

use crate::vcs::blake3_hex;
use crate::workspace_scan::{is_hard_excluded_file_name, is_unbounded_workspace_root};
use std::ffi::CString;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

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
        match s {
            "Rule" => Some(Self::Rule),
            "Skill" => Some(Self::Skill),
            "Workflow" => Some(Self::Workflow),
            "PremiseConfig" => Some(Self::PremiseConfig),
            "CiConfig" => Some(Self::CiConfig),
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
            format!("cannot pin workspace dirfd: {}", std::io::Error::last_os_error()),
        ));
    }
    // SAFETY: `fd` is a valid freshly opened file descriptor owned exclusively here.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    // Verify pinned fd matches canonicalized workspace (dev, ino) AND re-verify its `/proc/self/fd` target is bounded.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0 {
        return Err(CustomizationError::new("INVALID_WORKSPACE", "fstat on workspace dirfd failed"));
    }
    if st.st_dev != expected_meta.dev() || st.st_ino != expected_meta.ino() {
        return Err(CustomizationError::new(
            "POLICY_BLOCKED",
            "workspace root identity changed during open (TOCTOU rejected)",
        ));
    }
    let proc_link = format!("/proc/self/fd/{}", owned.as_raw_fd());
    let fd_path = fs::read_link(&proc_link).map_err(|e| {
        CustomizationError::new("INVALID_WORKSPACE", format!("cannot verify pinned workspace fd path: {e}"))
    })?;
    if fd_path != canon_root || is_unbounded_workspace_root(&fd_path) {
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
    let mut cur: Option<OwnedFd> = None;
    for &seg in segments {
        let base = cur.as_ref().unwrap_or(root_fd);
        cur = Some(open_subdir_pinned(base, seg)?);
    }
    cur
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
        t.to_string()
    }
}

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
            let key = k.trim();
            let val = strip_yaml_quotes(v);
            let bounded: String = val.chars().take(MAX_FIELD_LEN).collect();
            if key == "name" && name.is_empty() {
                name = bounded;
            } else if key == "description" && description.is_empty() {
                description = bounded;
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
        CustomizationKind::PremiseConfig => (default_name, "Declarative premise config".into(), true),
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
    truncated: &mut bool,
) {
    let Some(dir_fd) = open_rel_dir_pinned(root_fd, segments) else {
        return;
    };
    let (names, dir_trunc) = list_dir_names_bounded(&dir_fd);
    if dir_trunc {
        *truncated = true;
    }
    let rel_dir = segments.join("/");
    for fname in names {
        if out.len() >= MAX_CUSTOMIZATION_ENTRIES {
            *truncated = true;
            break;
        }
        if !fname.ends_with(".md") || is_hard_excluded_file_name(&fname) {
            continue;
        }
        let stem = fname.trim_end_matches(".md").to_string();
        let rel = format!("{rel_dir}/{fname}");
        if let Some(entry) = inspect_at_pinned(&dir_fd, &fname, rel, kind, stem) {
            out.push(entry);
        }
    }
}

fn collect_skills_dir_pinned(
    root_fd: &OwnedFd,
    segments: &[&str],
    out: &mut Vec<CustomizationEntry>,
    truncated: &mut bool,
) {
    let Some(base_fd) = open_rel_dir_pinned(root_fd, segments) else {
        return;
    };
    let (subdirs, dir_trunc) = list_dir_names_bounded(&base_fd);
    if dir_trunc {
        *truncated = true;
    }
    let rel_base = segments.join("/");
    for dir_name in subdirs {
        if out.len() >= MAX_CUSTOMIZATION_ENTRIES {
            *truncated = true;
            break;
        }
        let Some(sub_fd) = open_subdir_pinned(&base_fd, &dir_name) else {
            continue;
        };
        let rel = format!("{rel_base}/{dir_name}/SKILL.md");
        if let Some(entry) = inspect_at_pinned(
            &sub_fd,
            "SKILL.md",
            rel,
            CustomizationKind::Skill,
            dir_name,
        ) {
            out.push(entry);
        }
    }
}

fn compute_inventory_blake3(
    ws_root: &str,
    truncated: bool,
    entries: &[CustomizationEntry],
) -> String {
    let mut framed = Vec::new();
    framed.extend_from_slice(b"wright-customizations-inventory-v1\0");
    framed.extend_from_slice(&(ws_root.len() as u64).to_be_bytes());
    framed.extend_from_slice(ws_root.as_bytes());
    framed.push(u8::from(truncated));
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
        CustomizationError::new("INVALID_WORKSPACE", format!("workspace canonicalize failed: {e}"))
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

    // 1. Canonical top-level and .agents governance rule files (pinned dirfd opens)
    for fname in ["AGENTS.md", "GEMINI.md", "RULES.md"] {
        if entries.len() >= MAX_CUSTOMIZATION_ENTRIES {
            truncated = true;
            break;
        }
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
        if entries.len() < MAX_CUSTOMIZATION_ENTRIES {
            if let Some(entry) = inspect_at_pinned(
                &agents_fd,
                "AGENTS.md",
                ".agents/AGENTS.md".into(),
                CustomizationKind::Rule,
                ".agents/AGENTS.md".into(),
            ) {
                entries.push(entry);
            }
        } else {
            truncated = true;
        }
    }
    collect_md_dir_pinned(
        &root_fd,
        &[".agents", "rules"],
        CustomizationKind::Rule,
        &mut entries,
        &mut truncated,
    );

    // 2. Skills (.agents/skills/*/SKILL.md and .wright/skills/*/SKILL.md)
    collect_skills_dir_pinned(&root_fd, &[".agents", "skills"], &mut entries, &mut truncated);
    collect_skills_dir_pinned(&root_fd, &[".wright", "skills"], &mut entries, &mut truncated);

    // 3. Workflows (.agents/workflows/*.md and .wright/workflows/*.md)
    collect_md_dir_pinned(
        &root_fd,
        &[".agents", "workflows"],
        CustomizationKind::Workflow,
        &mut entries,
        &mut truncated,
    );
    collect_md_dir_pinned(
        &root_fd,
        &[".wright", "workflows"],
        CustomizationKind::Workflow,
        &mut entries,
        &mut truncated,
    );

    // 4. Declarative Premise and CI configs
    if let Some(wright_fd) = open_subdir_pinned(&root_fd, ".wright") {
        for (fname, rel, kind) in [
            ("premise.conf", ".wright/premise.conf", CustomizationKind::PremiseConfig),
            ("ci.json", ".wright/ci.json", CustomizationKind::CiConfig),
        ] {
            if entries.len() >= MAX_CUSTOMIZATION_ENTRIES {
                truncated = true;
                break;
            }
            if let Some(entry) =
                inspect_at_pinned(&wright_fd, fname, rel.into(), kind, fname.into())
            {
                entries.push(entry);
            }
        }
    }

    entries.sort_by(|a, b| (a.kind, a.rel_path.as_str()).cmp(&(b.kind, b.rel_path.as_str())));

    let ws_str = canon_root.to_string_lossy().into_owned();
    let inventory_blake3 = compute_inventory_blake3(&ws_str, truncated, &entries);
    let total_count = entries.len();
    Ok(CustomizationInventory {
        workspace_root: ws_str,
        total_count,
        truncated,
        inventory_blake3,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempWs(PathBuf);
    impl TempWs {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "wright_m29_cust_{tag}_{}_{}",
                std::process::id(),
                nanos
            ));
            fs::create_dir_all(&dir).expect("create temp ws");
            Self(dir)
        }
    }
    impl Drop for TempWs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn discovers_rules_skills_workflows_and_configs_deterministically() {
        let ws = TempWs::new("det");
        fs::write(ws.0.join("AGENTS.md"), "# Agents\n").unwrap();
        fs::create_dir_all(ws.0.join(".agents/skills/rust-audit")).unwrap();
        fs::write(
            ws.0.join(".agents/skills/rust-audit/SKILL.md"),
            "---\nname: rust-audit\ndescription: \"Audit Rust safety\"\n---\n# Body\n",
        )
        .unwrap();
        fs::create_dir_all(ws.0.join(".wright/workflows")).unwrap();
        fs::write(ws.0.join(".wright/workflows/ship.md"), "# Ship\n").unwrap();
        fs::write(ws.0.join(".wright/premise.conf"), "check=true\n").unwrap();
        fs::write(ws.0.join(".wright/ci.json"), "{\"stages\":[]}\n").unwrap();

        let inv1 = discover_workspace_customizations(&ws.0).expect("discover 1");
        let inv2 = discover_workspace_customizations(&ws.0).expect("discover 2");
        assert_eq!(inv1.total_count, 5);
        assert!(!inv1.truncated);
        assert_eq!(inv1.inventory_blake3, inv2.inventory_blake3);
        let skill = inv1
            .entries
            .iter()
            .find(|e| e.kind == CustomizationKind::Skill)
            .expect("skill entry");
        assert_eq!(skill.name, "rust-audit");
        assert_eq!(skill.description, "Audit Rust safety");
        assert!(skill.frontmatter_valid);
    }

    #[test]
    fn skips_symlinks_hardlinks_oversized_files_and_secrets_and_blocks_unbounded_roots() {
        let ws = TempWs::new("sec");
        let outside = TempWs::new("outside");
        fs::write(outside.0.join("escape.md"), "secret").unwrap();
        symlink(outside.0.join("escape.md"), ws.0.join("AGENTS.md")).unwrap();

        // Hardlink escape inside workspace must also be skipped (nlink > 1).
        let linked_src = outside.0.join("hardlinked.md");
        fs::write(&linked_src, "hardlink secret").unwrap();
        let _ = fs::hard_link(&linked_src, ws.0.join("RULES.md"));

        fs::create_dir_all(ws.0.join(".agents/rules")).unwrap();
        fs::write(ws.0.join(".agents/rules/.env"), "TOKEN=do-not-read").unwrap();
        fs::write(
            ws.0.join(".agents/rules/huge.md"),
            vec![b'A'; (MAX_CUSTOMIZATION_BYTES + 10) as usize],
        )
        .unwrap();
        fs::write(ws.0.join(".agents/rules/clean.md"), "# Clean rule\n").unwrap();

        let inv = discover_workspace_customizations(&ws.0).expect("discover");
        assert_eq!(inv.total_count, 1);
        assert_eq!(inv.entries[0].rel_path, ".agents/rules/clean.md");

        let root_err = discover_workspace_customizations(Path::new("/")).unwrap_err();
        assert_eq!(root_err.code, "POLICY_BLOCKED");
    }
}
