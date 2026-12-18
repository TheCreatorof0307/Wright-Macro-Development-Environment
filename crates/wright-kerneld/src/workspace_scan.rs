//! Single shared secret-safe workspace scanner, ignore engine & canonical confinement (v2.1.0).
//!
//! Shared by `SemanticGraph`, `WrightVCS::collect_workspace_files`, and `InotifyWatcher` so
//! snapshots, AST indexing, and file watches obey the exact same ignore, secrecy, cycle-guard,
//! bounding, and cancellation invariants.

use crate::match_simple_glob;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

pub const DEFAULT_SCAN_MAX_FILES: usize = 25_000;
pub const DEFAULT_SCAN_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_SCAN_MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

pub const HARD_EXCLUDED_DIRS: &[&str] = &[
    ".wright",
    ".git",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".cargo",
    ".rustup",
    ".cache",
    ".local",
    ".config",
    ".gemini",
    ".agents",
    ".mozilla",
    ".npm",
    "target",
    "build",
    "CMakeFiles",
    "_archive",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "backups",
];

pub const HARD_EXCLUDED_EXACT_FILES: &[&str] = &[
    ".env",
    ".secrets",
    "auth.json",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".netrc",
    "id_rsa",
    "id_ed25519",
];

pub const HARD_EXCLUDED_SECRET_EXTS: &[&str] = &[".pem", ".key", ".p12", ".pfx"];

/// Blocks unbounded or sensitive system/home roots: `/`, virtual filesystems
/// (`/dev`, `/proc`, `/sys`, `/run` and descendants), top-level system roots
/// (`/etc`, `/usr`, `/boot`, `/var`, `/root`, `/home`, `/tmp`, `/opt`, `/srv`,
/// `/mnt`, `/media`), `$HOME` itself, and sensitive dotfiles subtrees under
/// `$HOME` (`.ssh`, `.gnupg`, `.aws`, `.kube`, `.config`, `.docker`).
pub fn is_unbounded_workspace_root(canon: &Path) -> bool {
    if canon == Path::new("/") {
        return true;
    }
    if canon == Path::new("/dev")
        || canon.starts_with("/dev/")
        || canon == Path::new("/proc")
        || canon.starts_with("/proc/")
        || canon == Path::new("/sys")
        || canon.starts_with("/sys/")
        || canon == Path::new("/run")
        || canon.starts_with("/run/")
    {
        return true;
    }
    for top in [
        "/etc", "/usr", "/boot", "/var", "/root", "/home", "/tmp",
        "/opt", "/srv", "/mnt", "/media", "/bin", "/sbin", "/lib", "/lib64",
    ] {
        if canon == Path::new(top) {
            return true;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            let home_p = PathBuf::from(home);
            let canon_home = fs::canonicalize(&home_p).unwrap_or(home_p);
            if canon == canon_home {
                return true;
            }
            for sub in [".ssh", ".gnupg", ".aws", ".kube", ".config", ".docker"] {
                let candidate = canon_home.join(sub);
                let canon_sub = fs::canonicalize(&candidate).unwrap_or(candidate);
                if canon == canon_sub || canon.starts_with(&canon_sub) {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod unbounded_root_tests {
    use super::is_unbounded_workspace_root;
    use std::path::Path;

    #[test]
    fn blocks_unbounded_and_sensitive_roots() {
        for p in [
            "/", "/dev", "/dev/shm", "/proc", "/sys/fs", "/run/user/1000",
            "/etc", "/usr", "/boot", "/var", "/root", "/home", "/tmp",
            "/opt", "/srv", "/mnt", "/media",
        ] {
            assert!(is_unbounded_workspace_root(Path::new(p)), "expected unbounded: {p}");
        }
    }

    #[test]
    fn allows_bounded_child_workspaces() {
        for p in [
            "/home/someone/projects/app",
            "/tmp/opencode/workspace-1",
            "/mnt/kira1/build/project",
            "/var/tmp/workspace-a",
        ] {
            assert!(!is_unbounded_workspace_root(Path::new(p)), "expected bounded: {p}");
        }
    }

    #[test]
    fn blocks_home_and_sensitive_home_subtrees() {
        let Ok(home) = std::env::var("HOME") else { return };
        if home.trim().is_empty() {
            return;
        }
        assert!(is_unbounded_workspace_root(Path::new(&home)));
        assert!(is_unbounded_workspace_root(&Path::new(&home).join(".ssh")));
        assert!(is_unbounded_workspace_root(&Path::new(&home).join(".ssh/keys")));
        assert!(is_unbounded_workspace_root(&Path::new(&home).join(".aws/credentials-store")));
        assert!(!is_unbounded_workspace_root(&Path::new(&home).join("projects/example")));
    }
}

pub fn is_hard_excluded_dir_name(name: &str) -> bool {
    HARD_EXCLUDED_DIRS.contains(&name)
}

pub fn is_hard_excluded_file_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if HARD_EXCLUDED_EXACT_FILES.iter().any(|&f| lower == f) {
        return true;
    }
    if lower.starts_with(".env.") || lower.starts_with(".secrets.") {
        return true;
    }
    HARD_EXCLUDED_SECRET_EXTS
        .iter()
        .any(|ext| lower.ends_with(ext))
}

pub fn is_hard_excluded_rel(rel: &Path, is_dir: bool) -> bool {
    let comps: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if comps.is_empty() {
        return false;
    }
    // Check directory components (all except final segment when !is_dir)
    let dir_check_len = if is_dir {
        comps.len()
    } else {
        comps.len().saturating_sub(1)
    };
    for comp in &comps[..dir_check_len] {
        if is_hard_excluded_dir_name(comp) {
            return true;
        }
    }
    if !is_dir {
        if let Some(fname) = comps.last() {
            if is_hard_excluded_file_name(fname) {
                return true;
            }
        }
    }
    false
}

/// Strictly confines `raw_path` under `canon_root` (rejects `..`, escapes, symlink
/// components, special files, and secret/protected paths except internal `.wright`
/// CI spec/deploy paths).
pub fn resolve_confined_existing_or_target(
    canon_root: &Path,
    raw_path: &str,
) -> Result<(String, PathBuf), String> {
    resolve_confined_path_inner(canon_root, raw_path, false)
}

/// CI/CD artifact/spec resolver: identical confinement, symlink and secret
/// protections, but permits ignored build-output directories (for example
/// `dist/`, `build/`, `target/` or `node_modules/`) as artifact targets.
pub fn resolve_confined_ci_path(
    canon_root: &Path,
    raw_path: &str,
) -> Result<(String, PathBuf), String> {
    resolve_confined_path_inner(canon_root, raw_path, true)
}

fn resolve_confined_path_inner(
    canon_root: &Path,
    raw_path: &str,
    allow_ignored_dirs: bool,
) -> Result<(String, PathBuf), String> {
    if raw_path.is_empty() || raw_path.as_bytes().contains(&0) {
        return Err("POLICY_BLOCKED: empty or NUL path".into());
    }
    let canon_root = fs::canonicalize(canon_root)
        .map_err(|e| format!("POLICY_BLOCKED: invalid workspace root: {e}"))?;
    let candidate = Path::new(raw_path);
    let rel = if candidate.is_absolute() {
        // Canonicalize deepest existing ancestor first so symlinks inside root resolve accurately
        let canon_target = canonicalize_with_nonexistent_tail(candidate)?;
        canon_target
            .strip_prefix(&canon_root)
            .map_err(|_| {
                format!(
                    "POLICY_BLOCKED: path '{}' escapes workspace root '{}'",
                    raw_path,
                    canon_root.display()
                )
            })?
            .to_path_buf()
    } else {
        candidate.to_path_buf()
    };

    let mut clean_rel = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(p) => clean_rel.push(p),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("POLICY_BLOCKED: path traversal rejected: {raw_path}"));
            }
        }
    }
    let first_is_wright_internal = clean_rel
        .components()
        .next()
        .is_some_and(|c| matches!(c, Component::Normal(s) if s == ".wright"));
    let policy_rel = if first_is_wright_internal {
        clean_rel.strip_prefix(".wright").unwrap_or(&clean_rel)
    } else {
        &clean_rel
    };
    let rejected = if allow_ignored_dirs {
        policy_rel.components().any(|comp| match comp {
            Component::Normal(seg) => {
                crate::vcs::is_protected_workspace_component(&seg.to_string_lossy())
            }
            _ => false,
        })
    } else {
        crate::vcs::is_protected_workspace_path(policy_rel, false)
            || crate::vcs::is_protected_workspace_path(policy_rel, true)
    };
    if rejected {
        return Err(format!(
            "POLICY_BLOCKED: secret or protected path rejected: {raw_path}"
        ));
    }
    let full = if clean_rel.as_os_str().is_empty() {
        canon_root.clone()
    } else {
        canon_root.join(&clean_rel)
    };
    let total = clean_rel.components().count();
    let mut cursor = canon_root.clone();
    for (idx, comp) in clean_rel.components().enumerate() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        cursor.push(seg);
        let last = idx + 1 == total;
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "POLICY_BLOCKED: symlink path component rejected: {raw_path}"
                    ));
                }
                if !last && !meta.is_dir() {
                    return Err(format!(
                        "POLICY_BLOCKED: non-directory ancestor rejected: {raw_path}"
                    ));
                }
                if last && !meta.is_dir() && !meta.is_file() {
                    return Err(format!(
                        "POLICY_BLOCKED: unsupported special file rejected: {raw_path}"
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(format!(
                    "POLICY_BLOCKED: cannot inspect path component for '{raw_path}': {e}"
                ));
            }
        }
    }
    let canon_full = canonicalize_with_nonexistent_tail(&full)?;
    if !canon_full.starts_with(&canon_root) {
        return Err(format!(
            "POLICY_BLOCKED: canonical target escapes workspace root: {raw_path}"
        ));
    }
    if !clean_rel.as_os_str().is_empty() && canon_full != canon_root.join(&clean_rel) {
        return Err(format!(
            "POLICY_BLOCKED: symlink or alias target rejected: {raw_path}"
        ));
    }
    let rel_str = clean_rel.to_string_lossy().replace('\\', "/");
    Ok((rel_str, canon_full))
}

fn canonicalize_with_nonexistent_tail(target: &Path) -> Result<PathBuf, String> {
    if target.exists() {
        return fs::canonicalize(target).map_err(|e| format!("POLICY_BLOCKED: {e}"));
    }
    let mut missing = Vec::new();
    let mut anc = target;
    while !anc.exists() {
        let Some(name) = anc.file_name() else {
            return Err("POLICY_BLOCKED: invalid target ancestor".into());
        };
        missing.push(name.to_os_string());
        anc = anc
            .parent()
            .ok_or_else(|| "POLICY_BLOCKED: missing target parent".to_string())?;
    }
    let mut out = fs::canonicalize(anc).map_err(|e| format!("POLICY_BLOCKED: {e}"))?;
    for seg in missing.into_iter().rev() {
        out.push(seg);
    }
    Ok(out)
}

#[derive(Clone, Debug)]
struct IgnoreRule {
    negated: bool,
    dir_only: bool,
    has_slash: bool,
    pattern: String,
}

#[derive(Clone, Debug)]
pub struct IgnoreMatcher {
    pub root: PathBuf,
    rules: Vec<IgnoreRule>,
}

impl IgnoreMatcher {
    pub fn load(canon_root: &Path) -> Self {
        let mut rules = Vec::new();
        let sources = [
            canon_root.join(".git/info/exclude"),
            canon_root.join(".gitignore"),
            canon_root.join(".wrightignore"),
        ];
        for src in sources {
            if let Ok(text) = fs::read_to_string(src) {
                for raw in text.lines() {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    let (negated, mut pat) = if let Some(rest) = trimmed.strip_prefix('!') {
                        (true, rest.trim())
                    } else {
                        (false, trimmed)
                    };
                    if let Some(unescaped) = pat.strip_prefix('\\') {
                        pat = unescaped;
                    }
                    let dir_only = pat.ends_with('/');
                    if dir_only {
                        pat = pat.trim_end_matches('/');
                    }
                    pat = pat.trim_start_matches("./").trim_start_matches('/');
                    if pat.is_empty() {
                        continue;
                    }
                    let has_slash = pat.contains('/');
                    rules.push(IgnoreRule {
                        negated,
                        dir_only,
                        has_slash,
                        pattern: pat.to_string(),
                    });
                }
            }
        }
        Self {
            root: canon_root.to_path_buf(),
            rules,
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn is_ignored_rel(&self, rel: &Path, is_dir: bool) -> bool {
        // 1. Non-overridable secret & build-artifact denylist ALWAYS wins (cannot be un-ignored via `!`).
        if is_hard_excluded_rel(rel, is_dir) {
            return true;
        }
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.is_empty() {
            return false;
        }
        let file_name = rel.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let mut ignored = false;
        for rule in &self.rules {
            if rule_matches(rule, &rel_str, file_name, rel, is_dir) {
                ignored = !rule.negated;
            }
        }
        ignored
    }

    pub fn is_ignored_abs(&self, abs_path: &Path, is_dir: bool) -> bool {
        let Ok(rel) = abs_path.strip_prefix(&self.root) else {
            return false;
        };
        self.is_ignored_rel(rel, is_dir)
    }

    /// Git negation requires descending through an ignored parent so a later `!` rule can
    /// re-include a child. Secret/artifact denylisted directories are always pruned.
    pub fn should_descend_dir(&self, rel: &Path) -> bool {
        if is_hard_excluded_rel(rel, true) {
            return false;
        }
        !self.is_ignored_rel(rel, true) || self.rules.iter().any(|rule| rule.negated)
    }
}

fn rule_matches(
    rule: &IgnoreRule,
    rel_str: &str,
    file_name: &str,
    rel: &Path,
    is_dir: bool,
) -> bool {
    let pat = rule.pattern.as_str();
    if rule.dir_only {
        if !rule.has_slash {
            // Directory pattern matches any directory component (including ancestors of a file).
            let mut comps = rel.components().peekable();
            while let Some(comp) = comps.next() {
                let s = comp.as_os_str().to_string_lossy();
                let is_last = comps.peek().is_none();
                if (!is_last || is_dir) && match_simple_glob(pat, s.as_ref()) {
                    return true;
                }
            }
            return false;
        }
        if is_dir && (rel_str == pat || match_simple_glob(pat, rel_str)) {
            return true;
        }
        return rel_str.starts_with(&format!("{pat}/"));
    }
    if rule.has_slash {
        match_simple_glob(pat, rel_str)
    } else {
        match_simple_glob(pat, file_name)
            || rel
                .components()
                .any(|c| match_simple_glob(pat, &c.as_os_str().to_string_lossy()))
    }
}

#[derive(Clone, Debug)]
pub struct ScannedFile {
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub mode: u32,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct ScanLimits {
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_SCAN_MAX_FILES,
            max_file_bytes: DEFAULT_SCAN_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_SCAN_MAX_TOTAL_BYTES,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ScanOutcome {
    pub files: Vec<ScannedFile>,
    pub skipped_cycles: usize,
    pub skipped_unreadable: usize,
    pub skipped_oversized: usize,
    pub truncated: bool,
}

pub fn scan_workspace(
    root: &Path,
    limits: &ScanLimits,
    cancel_flag: Option<&AtomicBool>,
) -> Result<ScanOutcome, String> {
    let canon = fs::canonicalize(root).map_err(|e| e.to_string())?;
    if !canon.is_dir() {
        return Err(format!("{} is not a directory", canon.display()));
    }
    if is_unbounded_workspace_root(&canon) {
        return Err(format!(
            "WorkspaceNotSelected: '{}' is too broad to crawl; open a project subdirectory",
            canon.display()
        ));
    }
    let root_meta = fs::metadata(&canon).map_err(|e| e.to_string())?;
    let matcher = IgnoreMatcher::load(&canon);
    let mut visited_dirs: BTreeSet<(u64, u64)> = BTreeSet::new();
    visited_dirs.insert((root_meta.dev(), root_meta.ino()));

    let mut out = ScanOutcome::default();
    let mut total_bytes: u64 = 0;

    walk_dir_recursive(
        &canon,
        &canon,
        &matcher,
        limits,
        cancel_flag,
        &mut visited_dirs,
        &mut total_bytes,
        &mut out,
    )?;

    out.files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn walk_dir_recursive(
    canon_root: &Path,
    dir: &Path,
    matcher: &IgnoreMatcher,
    limits: &ScanLimits,
    cancel_flag: Option<&AtomicBool>,
    visited_dirs: &mut BTreeSet<(u64, u64)>,
    total_bytes: &mut u64,
    out: &mut ScanOutcome,
) -> Result<(), String> {
    if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err("CANCELLED: workspace scan cancelled".into());
    }
    if out.files.len() >= limits.max_files {
        out.truncated = true;
        return Ok(());
    }

    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
            ) =>
        {
            out.skipped_unreadable += 1;
            return Ok(());
        }
        Err(e) => return Err(e.to_string()),
    };

    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();

    for path in entries {
        if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err("CANCELLED: workspace scan cancelled".into());
        }
        if out.files.len() >= limits.max_files {
            out.truncated = true;
            break;
        }
        let Ok(sym_meta) = fs::symlink_metadata(&path) else {
            out.skipped_unreadable += 1;
            continue;
        };
        if sym_meta.file_type().is_symlink() {
            // Reject symlinks escaping canonical root or pointing to directory cycles
            if let Ok(canon_target) = fs::canonicalize(&path) {
                if !canon_target.starts_with(canon_root) {
                    out.skipped_cycles += 1;
                    continue;
                }
            }
            out.skipped_cycles += 1;
            continue;
        }
        let Ok(rel) = path.strip_prefix(canon_root) else {
            continue;
        };
        let is_dir = sym_meta.is_dir();
        if (is_dir && !matcher.should_descend_dir(rel))
            || (!is_dir && matcher.is_ignored_rel(rel, false))
        {
            continue;
        }
        if is_dir {
            let key = (sym_meta.dev(), sym_meta.ino());
            if !visited_dirs.insert(key) {
                out.skipped_cycles += 1;
                continue;
            }
            walk_dir_recursive(
                canon_root,
                &path,
                matcher,
                limits,
                cancel_flag,
                visited_dirs,
                total_bytes,
                out,
            )?;
        } else if sym_meta.is_file() {
            let sz = sym_meta.size();
            if sz > limits.max_file_bytes {
                out.skipped_oversized += 1;
                continue;
            }
            if *total_bytes + sz > limits.max_total_bytes {
                out.truncated = true;
                break;
            }
            *total_bytes += sz;
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            out.files.push(ScannedFile {
                rel_path: rel_str,
                abs_path: path,
                mode: sym_meta.permissions().mode() & 0o7777,
                size: sz,
            });
        }
    }
    Ok(())
}
