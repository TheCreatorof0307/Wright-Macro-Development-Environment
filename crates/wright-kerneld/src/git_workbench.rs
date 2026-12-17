//! Offline Visual Git Workbench, Per-Line Blame, and Workspace Search/Replace (`wright-kerneld` M20).
//!
//! Uses local `/usr/bin/git` and `/usr/bin/rg` in strict offline mode inside isolated
//! `setpgid(0, 0)` process groups with bounded timeouts. Commits pass mandatory Premise
//! AST validation over staged diffs; workspace replacements route strictly through
//! `QuarantinedPatchBundle` with zero direct disk mutation prior to operator approval.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::pipeline::{BundlePatchItem, PipelineEngine, QuarantinedPatchBundle};
use crate::semantic::{AstQueryEngine, classify_file_kind, validate_premise_ast};
use crate::synthesis::synthesize_transform;
use crate::vcs::{is_protected_workspace_path, open_dir_path_nofollow, open_file_at_nofollow};
use crate::{PremiseRule, validate_patch_with_rules};

const GIT_TIMEOUT_MS: u64 = 5_000;
const RG_TIMEOUT_MS: u64 = 8_000;
const MAX_SEARCH_MATCHES: usize = 500;
const MAX_WORKSPACE_READ_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitFileStatus {
    pub path: String,
    pub index_status: String,
    pub worktree_status: String,
    pub badge: String,
    pub staged: bool,
    pub unstaged: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitStatusResult {
    pub is_repo: bool,
    pub repo_root: String,
    pub branch: String,
    pub head_short: String,
    pub files: Vec<GitFileStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitHunk {
    pub hunk_index: usize,
    pub header: String,
    pub lines: Vec<String>,
    pub patch_text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitBranchInfo {
    pub name: String,
    pub current: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitLogEntry {
    pub graph: String,
    pub short_hash: String,
    pub refs: String,
    pub author: String,
    pub date: String,
    pub subject: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitBlameLine {
    pub line: u32,
    pub short_hash: String,
    pub author: String,
    pub date: String,
    pub summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchMatch {
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub line_text: String,
    pub match_start: u32,
    pub match_end: u32,
}

#[derive(Clone, Debug)]
pub struct ReplaceQuarantineResult {
    pub bundle: QuarantinedPatchBundle,
    pub files_touched: usize,
    pub total_replacements: usize,
}

fn find_local_bin(names: &[&str]) -> Option<PathBuf> {
    for &name in names {
        for dir in ["/usr/bin", "/bin", "/usr/local/bin"] {
            let p = Path::new(dir).join(name);
            if p.is_file() {
                return Some(p);
            }
        }
        if let Ok(path_env) = std::env::var("PATH") {
            for dir in path_env.split(':') {
                let p = Path::new(dir).join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// Inspects effective git config keys (pure config parse; executes no hooks, filters, or gpg)
/// and builds `-c <key>=...` overrides that neutralize every repo-local or included
/// `filter.*`, `diff.*`, `merge.*`, `alias.*`, `credential.*`, and `protocol.*` command vector.
/// Runs with a hard timeout and process-group kill so hostile `include.path = <fifo>` cannot hang.
fn collect_git_execution_neutralizers(bin: &Path, cwd: &Path) -> Result<Vec<String>, String> {
    const MAX_NEUTRALIZED_KEYS: usize = 512;
    const MAX_PROBE_STDOUT_BYTES: usize = 256 * 1024;
    const PROBE_TIMEOUT_MS: u64 = 2_000;

    let mut probe = Command::new(bin);
    probe
        .args([
            "--no-pager",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "config",
            "--includes",
            "--name-only",
            "--get-regexp",
            "^(filter|diff|merge|alias|credential|protocol)\\.",
        ])
        .current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Ok(home) = std::env::var("HOME") {
        probe.env("HOME", home);
    }
    // SAFETY: Isolated process group allows killing the entire probe subtree on FIFO/hang timeout.
    unsafe {
        probe.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                libc::_exit(125);
            }
            Ok(())
        });
    }
    let mut child = probe
        .spawn()
        .map_err(|e| format!("git config probe spawn failed: {e}"))?;
    let pid = child.id() as i32;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "git config probe missing stdout pipe".to_string())?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut limited = std::io::Read::take(stdout_pipe, (MAX_PROBE_STDOUT_BYTES as u64) + 1);
        let _ = limited.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + Duration::from_millis(PROBE_TIMEOUT_MS);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    // SAFETY: `pid` is a child in its own process group (`setpgid(0, 0)`).
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    let _ = reader.join();
                    return Err(
                        "POLICY_BLOCKED: git config probe timed out (possible FIFO/hostile include)"
                            .into(),
                    );
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
                let _ = child.wait();
                let _ = reader.join();
                return Err(format!("git config probe wait failed: {e}"));
            }
        }
    };
    let out_bytes = reader.join().unwrap_or_default();
    if out_bytes.len() > MAX_PROBE_STDOUT_BYTES {
        return Err("POLICY_BLOCKED: git config probe output exceeded 256 KiB cap".into());
    }
    let code = status.code().unwrap_or(2);
    // `git config --get-regexp` exits 0 when keys match, 1 when no keys match, >1 on error.
    if code > 1 {
        if cwd.ancestors().any(|a| a.join(".git").exists()) {
            return Err("POLICY_BLOCKED: unreadable or hostile git config".into());
        }
        return Ok(Vec::new());
    }
    let text = String::from_utf8_lossy(&out_bytes);
    // Deduplicate on the EXACT raw key (subsection names in Git are case-sensitive:
    // `[filter "Foo"]` and `[filter "foo"]` are distinct drivers!).
    let mut seen = std::collections::BTreeSet::new();
    let mut overrides = Vec::new();
    for raw_key in text.lines() {
        let key = raw_key.trim();
        if key.is_empty() {
            continue;
        }
        // Fail closed on keys containing `=` or NUL because `-c <key>=<val>` cannot override them.
        if key.contains('=') || key.contains('\0') {
            return Err(format!(
                "POLICY_BLOCKED: un-neutralizable git config key containing '=' or NUL: {key:?}"
            ));
        }
        let lower = key.to_ascii_lowercase();
        let override_val: Option<&str> = if lower.starts_with("filter.") {
            if lower.ends_with(".clean")
                || lower.ends_with(".smudge")
                || lower.ends_with(".process")
            {
                Some("")
            } else if lower.ends_with(".required") {
                Some("false")
            } else {
                None
            }
        } else if lower.starts_with("diff.")
            && (lower.ends_with(".command") || lower.ends_with(".textconv"))
        {
            Some("")
        } else if lower.starts_with("merge.") && lower.ends_with(".driver") {
            Some("")
        } else if lower.starts_with("alias.") || lower.starts_with("credential.") {
            Some("")
        } else if lower.starts_with("protocol.") && lower.ends_with(".allow") {
            Some("never")
        } else {
            None
        };
        if let Some(val) = override_val
            && seen.insert(key.to_string())
        {
            if seen.len() > MAX_NEUTRALIZED_KEYS {
                return Err(
                    "POLICY_BLOCKED: excessive executable git config entries (>512)".into(),
                );
            }
            overrides.push("-c".to_string());
            overrides.push(format!("{key}={val}"));
        }
    }
    Ok(overrides)
}

fn run_offline_cmd(
    bin: &Path,
    args: &[String],
    cwd: &Path,
    stdin_bytes: Option<&[u8]>,
    timeout_ms: u64,
) -> Result<(i32, Vec<u8>, String), String> {
    let mut cmd = Command::new(bin);
    let is_git = bin
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "git");
    if is_git {
        let dynamic_neutralizers = collect_git_execution_neutralizers(bin, cwd)?;
        // Hardened offline/untrusted-repo overrides: neutralize repo-local `.git/config` and
        // `.gitattributes` execution vectors (hooks, fsmonitor, SSH/ext protocols, filters,
        // diff/merge drivers, gpg programs, editors, pager, credential helpers).
        cmd.args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.sshCommand=/bin/false",
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.pager=cat",
            "-c",
            "core.editor=/bin/false",
            "-c",
            "core.askPass=/bin/false",
            "-c",
            "core.gitProxy=/bin/false",
            "-c",
            "core.alternateRefsCommand=/bin/false",
            "-c",
            "sequence.editor=/bin/false",
            "-c",
            "credential.helper=",
            "-c",
            "diff.external=",
            "-c",
            "gpg.program=/bin/false",
            "-c",
            "gpg.ssh.program=/bin/false",
            "-c",
            "gpg.x509.program=/bin/false",
            "-c",
            "gpg.openpgp.program=/bin/false",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgSign=false",
            "-c",
            "log.showSignature=false",
            "-c",
            "uploadpack.packObjectsHook=",
        ]);
        cmd.args(&dynamic_neutralizers);
        // Disable external diff drivers, textconv filters, and GPG signature verification
        // explicitly on diff/show/log subcommands.
        if let Some(sub) = args.first().map(String::as_str)
            && matches!(sub, "diff" | "show" | "log")
        {
            cmd.arg(sub);
            cmd.args(["--no-ext-diff", "--no-textconv"]);
            if matches!(sub, "show" | "log") {
                cmd.arg("--no-show-signature");
            }
            cmd.args(&args[1..]);
        } else {
            cmd.args(args);
        }
    } else {
        cmd.args(args);
    }
    cmd.current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_SSH_COMMAND", "/bin/false")
        .env("GIT_ASKPASS", "/bin/false")
        .env("GIT_EDITOR", "/bin/false")
        .env("GIT_PAGER", "cat")
        .env("LC_ALL", "C")
        .env("NO_PROXY", "*")
        .env("no_proxy", "*")
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Ok(home) = std::env::var("HOME") {
        cmd.env("HOME", home);
    }
    if let Ok(user) = std::env::var("USER") {
        cmd.env("USER", user);
    }

    // SAFETY: Isolated process group ensures clean timeout/teardown termination.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                libc::_exit(125);
            }
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning {}: {e}", bin.display()))?;
    let pgid = child.id() as i32;

    if let Some(input) = stdin_bytes
        && let Some(mut sin) = child.stdin.take()
    {
        let _ = sin.write_all(input);
        let _ = sin.flush();
    }

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = out_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = err_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let exit_code;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                exit_code = st.code().unwrap_or(-1);
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    // SAFETY: Terminates isolated child process group on timeout.
                    unsafe {
                        libc::kill(-pgid, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!("command timed out: {}", bin.display()));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(format!("wait failed: {e}")),
        }
    }

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_str = stderr_handle.join().unwrap_or_default();
    Ok((exit_code, stdout_bytes, stderr_str))
}

fn git_bin() -> Result<PathBuf, String> {
    find_local_bin(&["git"]).ok_or_else(|| "local git binary not found".to_string())
}

fn validate_rel_path(rel_path: &str) -> Result<&str, String> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.contains('\0')
        || rel_path.contains("..")
    {
        return Err(format!("invalid workspace relative path: {rel_path}"));
    }
    let rel = Path::new(rel_path);
    let mut has_normal = false;
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("invalid workspace relative path: {rel_path}"));
            }
        }
    }
    if !has_normal {
        return Err(format!("invalid workspace relative path: {rel_path}"));
    }
    if is_protected_workspace_path(rel, false) || is_protected_workspace_path(rel, true) {
        return Err(format!(
            "POLICY_BLOCKED: secret or protected workspace path rejected: {rel_path}"
        ));
    }
    Ok(rel_path)
}

/// Opens a workspace regular file through a verified no-follow parent dirfd and
/// bounds the size before any read is performed.
fn open_confined_workspace_file(
    canon_root: &Path,
    rel_path: &str,
) -> Result<(PathBuf, fs::File, fs::Metadata), String> {
    let clean = validate_rel_path(rel_path)?;
    let abs = canon_root.join(clean);
    let parent = abs
        .parent()
        .ok_or_else(|| format!("POLICY_BLOCKED: path has no parent: {rel_path}"))?;
    let name = abs
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("POLICY_BLOCKED: invalid file name: {rel_path}"))?;
    let parent_fd = open_dir_path_nofollow(parent)
        .map_err(|e| format!("POLICY_BLOCKED: unsafe parent path for '{rel_path}': {e}"))?;
    let file = open_file_at_nofollow(&parent_fd, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)
        .map_err(|e| format!("POLICY_BLOCKED: unsafe file '{rel_path}': {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("POLICY_BLOCKED: stat failed for '{rel_path}': {e}"))?;
    if !meta.is_file() {
        return Err(format!(
            "POLICY_BLOCKED: '{rel_path}' is not a regular file"
        ));
    }
    if meta.len() > MAX_WORKSPACE_READ_BYTES as u64 {
        return Err(format!(
            "POLICY_BLOCKED: '{rel_path}' exceeds {} byte workspace read cap",
            MAX_WORKSPACE_READ_BYTES
        ));
    }
    Ok((abs, file, meta))
}

fn read_confined_workspace_file(
    canon_root: &Path,
    rel_path: &str,
) -> Result<(PathBuf, Vec<u8>), String> {
    let (abs, mut file, meta) = open_confined_workspace_file(canon_root, rel_path)?;
    let mut bytes = Vec::with_capacity(meta.len().min(MAX_WORKSPACE_READ_BYTES as u64) as usize);
    let mut limited = (&mut file).take((MAX_WORKSPACE_READ_BYTES as u64) + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|e| format!("POLICY_BLOCKED: bounded read failed for '{rel_path}': {e}"))?;
    if bytes.len() > MAX_WORKSPACE_READ_BYTES {
        return Err(format!(
            "POLICY_BLOCKED: '{rel_path}' exceeds {} byte workspace read cap",
            MAX_WORKSPACE_READ_BYTES
        ));
    }
    Ok((abs, bytes))
}

fn repo_toplevel(workspace_root: &Path) -> Result<Option<PathBuf>, String> {
    if !workspace_root.is_dir() {
        return Err(format!(
            "workspace directory missing: {}",
            workspace_root.display()
        ));
    }
    let git = git_bin()?;
    let (code, out, _) = run_offline_cmd(
        &git,
        &["rev-parse".into(), "--show-toplevel".into()],
        workspace_root,
        None,
        GIT_TIMEOUT_MS,
    )?;
    if code != 0 {
        return Ok(None);
    }
    let p = String::from_utf8_lossy(&out).trim().to_string();
    if p.is_empty() {
        Ok(None)
    } else {
        Ok(Some(PathBuf::from(p)))
    }
}

pub fn git_status(workspace_root: &Path) -> Result<GitStatusResult, String> {
    let Some(root) = repo_toplevel(workspace_root)? else {
        return Ok(GitStatusResult {
            is_repo: false,
            repo_root: String::new(),
            branch: String::new(),
            head_short: String::new(),
            files: Vec::new(),
        });
    };
    let git = git_bin()?;
    let (code, out, err) = run_offline_cmd(
        &git,
        &[
            "status".into(),
            "--porcelain=v2".into(),
            "--branch".into(),
            "-z".into(),
        ],
        &root,
        None,
        GIT_TIMEOUT_MS,
    )?;
    if code != 0 {
        return Err(format!("git status failed: {}", err.trim()));
    }

    let mut branch = String::from("HEAD");
    let mut head_short = String::new();
    let mut files = Vec::new();
    let parts: Vec<&[u8]> = out.split(|&b| b == 0).collect();
    let mut idx = 0usize;
    while idx < parts.len() {
        let entry = String::from_utf8_lossy(parts[idx]);
        idx += 1;
        if entry.is_empty() {
            continue;
        }
        if let Some(rest) = entry.strip_prefix("# branch.head ") {
            branch = rest.trim().to_string();
        } else if let Some(rest) = entry.strip_prefix("# branch.oid ") {
            let oid = rest.trim();
            if oid != "(initial)" {
                head_short = oid.chars().take(7).collect();
            } else {
                head_short = "unborn".into();
            }
        } else if entry.starts_with("1 ") || entry.starts_with("2 ") || entry.starts_with("u ") {
            let is_rename = entry.starts_with("2 ");
            // Format `1 XY sub mH mI mW hH hI <path>` (8 space tokens before path)
            let mut toks = entry.splitn(9, ' ');
            let _rec = toks.next().unwrap_or("");
            let xy = toks.next().unwrap_or("..");
            let _sub = toks.next();
            let _m1 = toks.next();
            let _m2 = toks.next();
            let _m3 = toks.next();
            let _h1 = toks.next();
            let _h2 = toks.next();
            let path_part = if is_rename {
                // `2 XY sub mH mI mW hH hI Xscore <path>\0<origPath>` -> 9 spaces before path
                let mut rtoks = entry.splitn(10, ' ');
                let p = rtoks.nth(9).unwrap_or("").to_string();
                if idx < parts.len() {
                    idx += 1; // skip origPath
                }
                p
            } else {
                toks.next().unwrap_or("").to_string()
            };
            let x = xy.chars().next().unwrap_or('.');
            let y = xy.chars().nth(1).unwrap_or('.');
            let staged = x != '.';
            let unstaged = y != '.';
            let badge = if unstaged {
                y.to_string()
            } else if staged {
                x.to_string()
            } else {
                " ".into()
            };
            if !path_part.is_empty() {
                files.push(GitFileStatus {
                    path: path_part,
                    index_status: x.to_string(),
                    worktree_status: y.to_string(),
                    badge,
                    staged,
                    unstaged,
                });
            }
        } else if let Some(untracked) = entry.strip_prefix("? ") {
            files.push(GitFileStatus {
                path: untracked.to_string(),
                index_status: ".".into(),
                worktree_status: "?".into(),
                badge: "?".into(),
                staged: false,
                unstaged: true,
            });
        }
    }

    Ok(GitStatusResult {
        is_repo: true,
        repo_root: root.to_string_lossy().into_owned(),
        branch,
        head_short,
        files,
    })
}

pub fn git_diff_hunks(
    workspace_root: &Path,
    rel_path: &str,
    staged: bool,
) -> Result<Vec<GitHunk>, String> {
    let rel = validate_rel_path(rel_path)?;
    let root = repo_toplevel(workspace_root)?
        .ok_or_else(|| "not inside a git repository".to_string())?;
    let git = git_bin()?;
    let mut args = vec!["diff".into(), "--no-color".into(), "-U3".into()];
    if staged {
        args.push("--cached".into());
    }
    args.push("--".into());
    args.push(rel.to_string());

    let (code, out, err) = run_offline_cmd(&git, &args, &root, None, GIT_TIMEOUT_MS)?;
    if code != 0 {
        return Err(format!("git diff failed: {}", err.trim()));
    }
    let text = String::from_utf8_lossy(&out);
    if text.trim().is_empty() && !staged {
        // Check if untracked text file cleanly (confined no-follow bounded read).
        let root_canon = fs::canonicalize(&root)
            .map_err(|e| format!("POLICY_BLOCKED: invalid repo root: {e}"))?;
        if let Ok((abs, bytes)) = read_confined_workspace_file(&root_canon, rel)
            && !matches!(classify_file_kind(&abs, &bytes), "binary" | "image" | "pdf" | "media" | "mesh3d")
            && let Ok(content) = std::str::from_utf8(&bytes)
        {
            let lines_vec: Vec<String> = content.lines().map(|l| format!("+{l}")).collect();
            let count = lines_vec.len();
            if count > 0 {
                let header = format!("@@ -0,0 +1,{count} @@");
                let patch_text = format!(
                    "diff --git a/{rel} b/{rel}\nnew file mode 100644\n--- /dev/null\n+++ b/{rel}\n{header}\n{}\n",
                    lines_vec.join("\n")
                );
                return Ok(vec![GitHunk {
                    hunk_index: 0,
                    header,
                    lines: lines_vec,
                    patch_text,
                }]);
            }
        }
        return Ok(Vec::new());
    }

    let mut file_header = Vec::new();
    let mut hunks = Vec::new();
    let mut cur_header = String::new();
    let mut cur_lines: Vec<String> = Vec::new();
    let mut in_hunk = false;

    for raw_line in text.lines() {
        if raw_line.starts_with("@@ ") {
            if in_hunk {
                let idx = hunks.len();
                let patch_text = format!(
                    "{}\n{}\n{}\n",
                    file_header.join("\n"),
                    cur_header,
                    cur_lines.join("\n")
                );
                hunks.push(GitHunk {
                    hunk_index: idx,
                    header: std::mem::take(&mut cur_header),
                    lines: std::mem::take(&mut cur_lines),
                    patch_text,
                });
            }
            in_hunk = true;
            cur_header = raw_line.to_string();
        } else if in_hunk {
            cur_lines.push(raw_line.to_string());
        } else {
            file_header.push(raw_line.to_string());
        }
    }
    if in_hunk {
        let idx = hunks.len();
        let patch_text = format!(
            "{}\n{}\n{}\n",
            file_header.join("\n"),
            cur_header,
            cur_lines.join("\n")
        );
        hunks.push(GitHunk {
            hunk_index: idx,
            header: cur_header,
            lines: cur_lines,
            patch_text,
        });
    }
    Ok(hunks)
}

pub fn git_stage_file(workspace_root: &Path, rel_path: &str) -> Result<(), String> {
    let rel = validate_rel_path(rel_path)?;
    let root = repo_toplevel(workspace_root)?
        .ok_or_else(|| "not inside a git repository".to_string())?;
    let git = git_bin()?;
    let (code, _, err) = run_offline_cmd(
        &git,
        &["add".into(), "--".into(), rel.to_string()],
        &root,
        None,
        GIT_TIMEOUT_MS,
    )?;
    if code != 0 {
        return Err(format!("git add failed: {}", err.trim()));
    }
    Ok(())
}

pub fn git_unstage_file(workspace_root: &Path, rel_path: &str) -> Result<(), String> {
    let rel = validate_rel_path(rel_path)?;
    let root = repo_toplevel(workspace_root)?
        .ok_or_else(|| "not inside a git repository".to_string())?;
    let git = git_bin()?;
    let (code, _, err) = run_offline_cmd(
        &git,
        &["restore".into(), "--staged".into(), "--".into(), rel.to_string()],
        &root,
        None,
        GIT_TIMEOUT_MS,
    )?;
    if code != 0 {
        let (c2, _, e2) = run_offline_cmd(
            &git,
            &["rm".into(), "--cached".into(), "-f".into(), "--".into(), rel.to_string()],
            &root,
            None,
            GIT_TIMEOUT_MS,
        )?;
        if c2 != 0 {
            return Err(format!("git unstage failed: {} ({})", err.trim(), e2.trim()));
        }
    }
    Ok(())
}

pub fn git_discard_file(workspace_root: &Path, rel_path: &str) -> Result<(), String> {
    let rel = validate_rel_path(rel_path)?;
    let root = repo_toplevel(workspace_root)?
        .ok_or_else(|| "not inside a git repository".to_string())?;
    let status = git_status(&root)?;
    let is_untracked = status
        .files
        .iter()
        .any(|f| f.path == rel && f.worktree_status == "?");
    if is_untracked {
        let abs = root.join(rel);
        if abs.is_file() {
            fs::remove_file(&abs).map_err(|e| format!("remove untracked failed: {e}"))?;
        }
        return Ok(());
    }
    let git = git_bin()?;
    let (code, _, err) = run_offline_cmd(
        &git,
        &["checkout".into(), "--".into(), rel.to_string()],
        &root,
        None,
        GIT_TIMEOUT_MS,
    )?;
    if code != 0 {
        return Err(format!("git discard failed: {}", err.trim()));
    }
    Ok(())
}

pub fn git_stage_hunk(
    workspace_root: &Path,
    rel_path: &str,
    hunk_index: usize,
) -> Result<(), String> {
    let hunks = git_diff_hunks(workspace_root, rel_path, false)?;
    let hunk = hunks
        .get(hunk_index)
        .ok_or_else(|| format!("hunk {hunk_index} not found for {rel_path}"))?;
    let root = repo_toplevel(workspace_root)?
        .ok_or_else(|| "not inside a git repository".to_string())?;
    let git = git_bin()?;
    let (code, _, err) = run_offline_cmd(
        &git,
        &["apply".into(), "--cached".into(), "--unidiff-zero".into(), "-".into()],
        &root,
        Some(hunk.patch_text.as_bytes()),
        GIT_TIMEOUT_MS,
    )?;
    if code != 0 {
        return Err(format!("git stage hunk failed: {}", err.trim()));
    }
    Ok(())
}

pub fn git_unstage_hunk(
    workspace_root: &Path,
    rel_path: &str,
    hunk_index: usize,
) -> Result<(), String> {
    let hunks = git_diff_hunks(workspace_root, rel_path, true)?;
    let hunk = hunks
        .get(hunk_index)
        .ok_or_else(|| format!("staged hunk {hunk_index} not found for {rel_path}"))?;
    let root = repo_toplevel(workspace_root)?
        .ok_or_else(|| "not inside a git repository".to_string())?;
    let git = git_bin()?;
    let (code, _, err) = run_offline_cmd(
        &git,
        &[
            "apply".into(),
            "--cached".into(),
            "--reverse".into(),
            "--unidiff-zero".into(),
            "-".into(),
        ],
        &root,
        Some(hunk.patch_text.as_bytes()),
        GIT_TIMEOUT_MS,
    )?;
    if code != 0 {
        return Err(format!("git unstage hunk failed: {}", err.trim()));
    }
    Ok(())
}

pub fn git_commit_verified(
    workspace_root: &Path,
    message: &str,
    rules: &[PremiseRule],
) -> Result<String, String> {
    let msg = message.trim();
    if msg.is_empty() {
        return Err("commit message cannot be empty".into());
    }
    let root = repo_toplevel(workspace_root)?
        .ok_or_else(|| "not inside a git repository".to_string())?;
    let git = git_bin()?;

    let (code, staged_out, err) = run_offline_cmd(
        &git,
        &["diff".into(), "--cached".into(), "--name-only".into(), "-z".into()],
        &root,
        None,
        GIT_TIMEOUT_MS,
    )?;
    if code != 0 {
        return Err(format!("failed reading staged files: {}", err.trim()));
    }
    let staged_paths: Vec<String> = staged_out
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    if staged_paths.is_empty() {
        return Err("no staged changes to commit".into());
    }

    let mut ast_eng = AstQueryEngine::new().ok();
    for rel in &staged_paths {
        let (c_idx, idx_bytes, _) = run_offline_cmd(
            &git,
            &["show".into(), format!(":{rel}")],
            &root,
            None,
            GIT_TIMEOUT_MS,
        )?;
        if c_idx != 0 {
            continue; // deleted file
        }
        let Ok(after_text) = std::str::from_utf8(&idx_bytes) else {
            continue;
        };
        let (c_head, head_bytes, _) = run_offline_cmd(
            &git,
            &["show".into(), format!("HEAD:{rel}")],
            &root,
            None,
            GIT_TIMEOUT_MS,
        )?;
        let before_text = if c_head == 0 {
            String::from_utf8_lossy(&head_bytes).into_owned()
        } else {
            String::new()
        };

        let first_detail = if let Some(ref mut eng) = ast_eng {
            validate_premise_ast(eng, Path::new(rel), &before_text, after_text, rules, &[])
                .violations
                .into_iter()
                .next()
                .map(|v| v.detail)
        } else {
            validate_patch_with_rules(rules, Some(rel), &before_text, after_text, None, None)
                .err()
                .and_then(|vs| vs.into_iter().next().map(|v| v.detail))
        };
        if let Some(detail) = first_detail {
            return Err(format!("PREMISE_BLOCKED: {detail} ({rel})"));
        }
    }

    let (c_commit, _, err_commit) = run_offline_cmd(
        &git,
        &["commit".into(), "-m".into(), msg.to_string()],
        &root,
        None,
        GIT_TIMEOUT_MS,
    )?;
    if c_commit != 0 {
        return Err(format!("git commit failed: {}", err_commit.trim()));
    }

    let (_, sha_out, _) = run_offline_cmd(
        &git,
        &["rev-parse".into(), "--short".into(), "HEAD".into()],
        &root,
        None,
        GIT_TIMEOUT_MS,
    )?;
    Ok(String::from_utf8_lossy(&sha_out).trim().to_string())
}

pub fn git_branches(workspace_root: &Path) -> Result<Vec<GitBranchInfo>, String> {
    let root = repo_toplevel(workspace_root)?
        .ok_or_else(|| "not inside a git repository".to_string())?;
    let git = git_bin()?;
    let (code, out, err) = run_offline_cmd(
        &git,
        &[
            "branch".into(),
            "--format=%(HEAD)\t%(refname:short)".into(),
        ],
        &root,
        None,
        GIT_TIMEOUT_MS,
    )?;
    if code != 0 {
        return Err(format!("git branch failed: {}", err.trim()));
    }
    let text = String::from_utf8_lossy(&out);
    let mut res = Vec::new();
    for line in text.lines() {
        let mut parts = line.splitn(2, '\t');
        let head = parts.next().unwrap_or("");
        let name = parts.next().unwrap_or("").trim();
        if !name.is_empty() {
            res.push(GitBranchInfo {
                name: name.to_string(),
                current: head.trim() == "*",
            });
        }
    }
    Ok(res)
}

pub fn git_checkout_branch(
    workspace_root: &Path,
    branch: &str,
    create: bool,
) -> Result<(), String> {
    let clean = branch.trim();
    if clean.is_empty() || clean.starts_with('-') {
        return Err("invalid branch name".into());
    }
    let root = repo_toplevel(workspace_root)?
        .ok_or_else(|| "not inside a git repository".to_string())?;
    let git = git_bin()?;
    let mut args = vec!["checkout".into()];
    if create {
        args.push("-b".into());
    }
    args.push(clean.to_string());
    let (code, _, err) = run_offline_cmd(&git, &args, &root, None, GIT_TIMEOUT_MS)?;
    if code != 0 {
        return Err(format!("git checkout failed: {}", err.trim()));
    }
    Ok(())
}

pub fn git_log_graph(workspace_root: &Path, limit: usize) -> Result<Vec<GitLogEntry>, String> {
    let root = repo_toplevel(workspace_root)?
        .ok_or_else(|| "not inside a git repository".to_string())?;
    let git = git_bin()?;
    let cap = limit.clamp(1, 200);
    let (code, out, err) = run_offline_cmd(
        &git,
        &[
            "log".into(),
            "--graph".into(),
            "--decorate=short".into(),
            "--date=short".into(),
            format!("--format=%x1e%h%x1f%d%x1f%an%x1f%ad%x1f%s"),
            "-n".into(),
            cap.to_string(),
        ],
        &root,
        None,
        GIT_TIMEOUT_MS,
    )?;
    if code != 0 {
        if err.contains("does not have any commits") {
            return Ok(Vec::new());
        }
        return Err(format!("git log failed: {}", err.trim()));
    }
    let text = String::from_utf8_lossy(&out);
    let mut entries = Vec::new();
    for line in text.lines() {
        if let Some(sep_idx) = line.find('\x1e') {
            let graph = line[..sep_idx].trim_end().to_string();
            let fields: Vec<&str> = line[sep_idx + 1..].split('\x1f').collect();
            if fields.len() >= 5 {
                entries.push(GitLogEntry {
                    graph,
                    short_hash: fields[0].trim().to_string(),
                    refs: fields[1].trim().to_string(),
                    author: fields[2].trim().to_string(),
                    date: fields[3].trim().to_string(),
                    subject: fields[4].to_string(),
                });
            }
        }
    }
    Ok(entries)
}

fn unix_secs_to_ymd(secs: i64) -> String {
    // Howard Hinnant civil-from-days algorithm in pure UTC arithmetic.
    let days = secs.div_euclid(86_400) + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let doe = (days - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if m <= 2 { y + 1 } else { y };
    format!("{yr:04}-{m:02}-{d:02}")
}

pub fn git_blame(workspace_root: &Path, rel_path: &str) -> Result<Vec<GitBlameLine>, String> {
    let rel = validate_rel_path(rel_path)?;
    let root = repo_toplevel(workspace_root)?
        .ok_or_else(|| "not inside a git repository".to_string())?;
    let git = git_bin()?;
    let (code, out, err) = run_offline_cmd(
        &git,
        &[
            "blame".into(),
            "--line-porcelain".into(),
            "--".into(),
            rel.to_string(),
        ],
        &root,
        None,
        GIT_TIMEOUT_MS,
    )?;
    if code != 0 {
        return Err(format!("git blame failed: {}", err.trim()));
    }

    let text = String::from_utf8_lossy(&out);
    let mut commit_meta: HashMap<String, (String, String, String)> = HashMap::new();
    let mut result = Vec::new();
    let mut cur_sha = String::new();
    let mut cur_line = 0u32;
    let mut cur_author = String::new();
    let mut cur_date = String::new();
    let mut cur_summary = String::new();

    for line in text.lines() {
        if line.starts_with('\t') {
            let short_hash = cur_sha.chars().take(7).collect();
            let entry = commit_meta
                .entry(cur_sha.clone())
                .or_insert_with(|| (cur_author.clone(), cur_date.clone(), cur_summary.clone()));
            result.push(GitBlameLine {
                line: cur_line,
                short_hash,
                author: entry.0.clone(),
                date: entry.1.clone(),
                summary: entry.2.clone(),
            });
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3
            && parts[0].len() == 40
            && parts[0].bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(final_ln) = parts[2].parse::<u32>()
        {
            cur_sha = parts[0].to_string();
            cur_line = final_ln;
            if let Some((a, d, s)) = commit_meta.get(&cur_sha) {
                cur_author = a.clone();
                cur_date = d.clone();
                cur_summary = s.clone();
            } else {
                cur_author.clear();
                cur_date.clear();
                cur_summary.clear();
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("author ") {
            cur_author = rest.to_string();
        } else if let Some(rest) = line.strip_prefix("author-time ")
            && let Ok(ts) = rest.trim().parse::<i64>()
        {
            cur_date = unix_secs_to_ymd(ts);
        } else if let Some(rest) = line.strip_prefix("summary ") {
            cur_summary = rest.to_string();
        }
    }
    Ok(result)
}

fn json_unescape_str(raw: &str, start: usize) -> Option<(String, usize)> {
    let bytes = raw.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut i = start + 1;
    let mut out = String::new();
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if b == b'"' {
            return Some((out, i));
        }
        if b == b'\\' && i < bytes.len() {
            let esc = bytes[i];
            i += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' if i + 4 <= bytes.len() => {
                    if let Ok(hex) = std::str::from_utf8(&bytes[i..i + 4])
                        && let Ok(code) = u32::from_str_radix(hex, 16)
                        && let Some(ch) = char::from_u32(code)
                    {
                        out.push(ch);
                        i += 4;
                    }
                }
                other => out.push(other as char),
            }
        } else {
            // Copy raw UTF-8 codepoint bytes cleanly
            let s_start = i - 1;
            let ch_len = if b < 0x80 {
                1
            } else if (b & 0xE0) == 0xC0 {
                2
            } else if (b & 0xF0) == 0xE0 {
                3
            } else {
                4
            };
            let s_end = (s_start + ch_len).min(bytes.len());
            out.push_str(&String::from_utf8_lossy(&bytes[s_start..s_end]));
            i = s_end;
        }
    }
    None
}

fn json_find_str(obj: &str, needle: &str) -> Option<String> {
    let key = format!("\"{needle}\":");
    let pos = obj.find(&key)? + key.len();
    let trimmed_offset = obj[pos..].len() - obj[pos..].trim_start().len();
    json_unescape_str(obj, pos + trimmed_offset).map(|(s, _)| s)
}

fn json_find_u32(obj: &str, needle: &str) -> Option<u32> {
    let key = format!("\"{needle}\":");
    let pos = obj.find(&key)? + key.len();
    let rest = obj[pos..].trim_start();
    let digits: String = rest.bytes().take_while(|b| b.is_ascii_digit()).map(|b| b as char).collect();
    digits.parse::<u32>().ok()
}

pub fn workspace_search(
    workspace_root: &Path,
    query: &str,
    regex: bool,
    case_sensitive: bool,
    glob_filter: &str,
) -> Result<Vec<SearchMatch>, String> {
    if query.is_empty() {
        return Ok(Vec::new());
    }
    if !workspace_root.is_dir() {
        return Err(format!(
            "workspace directory missing: {}",
            workspace_root.display()
        ));
    }
    let root_canon = fs::canonicalize(workspace_root)
        .map_err(|e| format!("POLICY_BLOCKED: invalid workspace root: {e}"))?;

    if let Some(rg_bin) = find_local_bin(&["rg"]) {
        let mut args = vec![
            "--json".into(),
            "--no-heading".into(),
            "--glob".into(),
            "!.git/**".into(),
            "--glob".into(),
            "!target/**".into(),
            "--glob".into(),
            "!build/**".into(),
            "--glob".into(),
            "!node_modules/**".into(),
        ];
        for pat in [
            "!.wright/**",
            "!.ssh/**",
            "!.gnupg/**",
            "!.aws/**",
            "!.kube/**",
            "!.docker/**",
            "!.gemini/**",
            "!.agents/**",
            "!.local/**",
            "!.config/**",
            "!.cache/**",
            "!.env",
            "!.env.*",
            "!.secrets",
            "!.secrets.*",
            "!auth.json",
            "!.npmrc",
            "!.pypirc",
            "!.git-credentials",
            "!.netrc",
            "!id_rsa",
            "!id_ed25519",
            "!id_ecdsa",
            "!id_dsa",
            "!credentials",
            "!credentials.*",
            "!.kubeconfig",
            "!*.key",
            "!*.pem",
            "!*.p12",
            "!*.pfx",
            "!*.gpg",
            "!*.kdbx",
        ] {
            args.push("--glob".into());
            args.push(pat.into());
        }
        if !regex {
            args.push("--fixed-strings".into());
        }
        if case_sensitive {
            args.push("--case-sensitive".into());
        } else {
            args.push("--ignore-case".into());
        }
        let g = glob_filter.trim();
        if !g.is_empty() {
            args.push("--glob".into());
            args.push(g.to_string());
        }
        args.push("--".into());
        args.push(query.to_string());
        args.push(".".into());

        if let Ok((code, out, _)) =
            run_offline_cmd(&rg_bin, &args, workspace_root, None, RG_TIMEOUT_MS)
            && (code == 0 || code == 1)
        {
            let text = String::from_utf8_lossy(&out);
            let mut matches = Vec::new();
            let mut path_cache: BTreeMap<String, bool> = BTreeMap::new();
            for line in text.lines() {
                if matches.len() >= MAX_SEARCH_MATCHES {
                    break;
                }
                if !line.contains("\"type\":\"match\"") {
                    continue;
                }
                let path = json_find_str(line, "text")
                    .and_then(|_| {
                        let p_pos = line.find("\"path\":{\"text\":")?;
                        json_unescape_str(line, p_pos + "\"path\":{\"text\":".len()).map(|(s, _)| s)
                    })
                    .unwrap_or_default();
                let clean_path = path.strip_prefix("./").unwrap_or(&path).to_string();
                if clean_path.is_empty() {
                    continue;
                }
                let allowed = *path_cache
                    .entry(clean_path.clone())
                    .or_insert_with(|| open_confined_workspace_file(&root_canon, &clean_path).is_ok());
                if !allowed {
                    continue;
                }
                let line_num = json_find_u32(line, "line_number").unwrap_or(1);
                let line_text = line
                    .find("\"lines\":{\"text\":")
                    .and_then(|p| json_unescape_str(line, p + "\"lines\":{\"text\":".len()))
                    .map(|(s, _)| s.trim_end_matches(&['\r', '\n'][..]).to_string())
                    .unwrap_or_default();
                let (m_start, m_end) = if let Some(sub_pos) = line.find("\"submatches\":[") {
                    let sub_slice = &line[sub_pos..];
                    (
                        json_find_u32(sub_slice, "start").unwrap_or(0),
                        json_find_u32(sub_slice, "end").unwrap_or(0),
                    )
                } else {
                    (0, 0)
                };
                matches.push(SearchMatch {
                    file: clean_path,
                    line: line_num,
                    col: m_start + 1,
                    line_text,
                    match_start: m_start,
                    match_end: m_end,
                });
            }
            return Ok(matches);
        }
    }

    // Bounded native walker fallback if `rg` unavailable
    let mut stack = vec![root_canon.clone()];
    let mut files = Vec::new();
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let p = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with('.') || matches!(name.as_ref(), "target" | "build" | "node_modules") {
                continue;
            }
            let Ok(rel) = p.strip_prefix(&root_canon) else {
                continue;
            };
            if ft.is_dir() {
                if is_protected_workspace_path(rel, true)
                    || crate::workspace_scan::is_hard_excluded_rel(rel, true)
                {
                    continue;
                }
                stack.push(p);
            } else if ft.is_file() {
                if is_protected_workspace_path(rel, false)
                    || crate::workspace_scan::is_hard_excluded_rel(rel, false)
                {
                    continue;
                }
                files.push(p);
            }
        }
    }
    files.sort();
    let needle_lower = query.to_lowercase();
    let mut matches = Vec::new();
    for p in files {
        if matches.len() >= MAX_SEARCH_MATCHES {
            break;
        }
        let Ok(rel_path) = p.strip_prefix(&root_canon) else {
            continue;
        };
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        let Ok((abs, bytes)) = read_confined_workspace_file(&root_canon, &rel) else {
            continue;
        };
        if matches!(
            classify_file_kind(&abs, &bytes),
            "binary" | "image" | "pdf" | "media" | "mesh3d"
        ) {
            continue;
        }
        let Ok(content) = std::str::from_utf8(&bytes) else {
            continue;
        };
        for (idx, raw_line) in content.lines().enumerate() {
            if matches.len() >= MAX_SEARCH_MATCHES {
                break;
            }
            let pos_opt = if case_sensitive {
                raw_line.find(query)
            } else {
                raw_line.to_lowercase().find(&needle_lower)
            };
            if let Some(pos) = pos_opt {
                matches.push(SearchMatch {
                    file: rel.clone(),
                    line: (idx + 1) as u32,
                    col: (pos + 1) as u32,
                    line_text: raw_line.to_string(),
                    match_start: pos as u32,
                    match_end: (pos + query.len()) as u32,
                });
            }
        }
    }
    Ok(matches)
}

fn replace_line_matches(
    raw_line: &str,
    query: &str,
    replacement: &str,
    case_sensitive: bool,
) -> (String, usize) {
    if query.is_empty() {
        return (raw_line.to_string(), 0);
    }
    if case_sensitive {
        let count = raw_line.matches(query).count();
        if count == 0 {
            return (raw_line.to_string(), 0);
        }
        return (raw_line.replace(query, replacement), count);
    }
    let lower_line = raw_line.to_lowercase();
    let lower_q = query.to_lowercase();
    if !lower_line.contains(&lower_q) {
        return (raw_line.to_string(), 0);
    }
    let mut out = String::with_capacity(raw_line.len());
    let mut cursor = 0usize;
    let mut count = 0usize;
    while let Some(found) = lower_line[cursor..].find(&lower_q) {
        let start = cursor + found;
        let end = start + query.len();
        if start <= raw_line.len() && end <= raw_line.len() && raw_line.is_char_boundary(start) && raw_line.is_char_boundary(end) {
            out.push_str(&raw_line[cursor..start]);
            out.push_str(replacement);
            count += 1;
            cursor = end;
        } else {
            break;
        }
    }
    out.push_str(&raw_line[cursor..]);
    (out, count)
}

fn collect_rg_line_spans(
    workspace_root: &Path,
    rel_file: &str,
    query: &str,
    case_sensitive: bool,
) -> BTreeMap<usize, Vec<(usize, usize)>> {
    let mut per_line: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
    let Some(rg_bin) = find_local_bin(&["rg"]) else {
        return per_line;
    };
    let mut args = vec!["--json".into(), "--no-heading".into()];
    args.push(if case_sensitive {
        "--case-sensitive".into()
    } else {
        "--ignore-case".into()
    });
    args.push("--".into());
    args.push(query.to_string());
    args.push(rel_file.to_string());
    if let Ok((0, out, _)) =
        run_offline_cmd(&rg_bin, &args, workspace_root, None, RG_TIMEOUT_MS)
    {
        let text = String::from_utf8_lossy(&out);
        for line in text.lines() {
            if !line.contains("\"type\":\"match\"") {
                continue;
            }
            let Some(ln) = json_find_u32(line, "line_number") else {
                continue;
            };
            let mut spans = Vec::new();
            let mut pos = 0usize;
            while let Some(sub_pos) = line[pos..].find("{\"match\":") {
                let slice = &line[pos + sub_pos..];
                if let (Some(s), Some(e)) = (json_find_u32(slice, "start"), json_find_u32(slice, "end"))
                {
                    spans.push((s as usize, e as usize));
                }
                pos += sub_pos + 9;
            }
            if !spans.is_empty() {
                per_line.insert(ln as usize, spans);
            }
        }
    }
    per_line
}

pub fn workspace_replace_quarantine(
    workspace_root: &Path,
    query: &str,
    replacement: &str,
    regex: bool,
    case_sensitive: bool,
    selected_files: &[String],
    rules: &[PremiseRule],
    pipeline: &mut PipelineEngine,
) -> Result<ReplaceQuarantineResult, String> {
    if query.is_empty() {
        return Err("search query cannot be empty".into());
    }
    let root_canon = fs::canonicalize(workspace_root)
        .map_err(|e| format!("POLICY_BLOCKED: invalid workspace root: {e}"))?;
    let target_files: Vec<String> = if selected_files.is_empty() {
        let hits = workspace_search(&root_canon, query, regex, case_sensitive, "")?;
        let uniq: BTreeSet<String> = hits.into_iter().map(|m| m.file).collect();
        uniq.into_iter().collect()
    } else {
        selected_files.to_vec()
    };
    if target_files.is_empty() {
        return Err("no matching files for replacement".into());
    }

    let mut items = Vec::new();
    let mut total_replacements = 0usize;

    for rel in &target_files {
        let Ok(clean_rel) = validate_rel_path(rel) else {
            continue;
        };
        let Ok((abs, raw_bytes)) = read_confined_workspace_file(&root_canon, clean_rel) else {
            continue;
        };
        if matches!(
            classify_file_kind(&abs, &raw_bytes),
            "binary" | "image" | "pdf" | "media" | "mesh3d"
        ) {
            continue;
        }
        let Ok(orig_text) = std::str::from_utf8(&raw_bytes) else {
            continue;
        };

        let rg_spans = if regex {
            collect_rg_line_spans(&root_canon, clean_rel, query, case_sensitive)
        } else {
            BTreeMap::new()
        };

        let mut file_hits = 0usize;
        let mut rebuilt = String::with_capacity(orig_text.len());
        for (idx, segment) in orig_text.split_inclusive('\n').enumerate() {
            let line_no = idx + 1;
            let (line_body, ending) = if let Some(s) = segment.strip_suffix("\r\n") {
                (s, "\r\n")
            } else if let Some(s) = segment.strip_suffix('\n') {
                (s, "\n")
            } else {
                (segment, "")
            };

            if regex {
                if let Some(spans) = rg_spans.get(&line_no) {
                    let mut out_line = String::with_capacity(line_body.len());
                    let mut cursor = 0usize;
                    for &(s, e) in spans {
                        if s >= cursor && e <= line_body.len() && line_body.is_char_boundary(s) && line_body.is_char_boundary(e) {
                            out_line.push_str(&line_body[cursor..s]);
                            out_line.push_str(replacement);
                            file_hits += 1;
                            cursor = e;
                        }
                    }
                    out_line.push_str(&line_body[cursor..]);
                    rebuilt.push_str(&out_line);
                    rebuilt.push_str(ending);
                    continue;
                }
                rebuilt.push_str(segment);
            } else {
                let (new_line, hits) =
                    replace_line_matches(line_body, query, replacement, case_sensitive);
                file_hits += hits;
                rebuilt.push_str(&new_line);
                rebuilt.push_str(ending);
            }
        }

        if file_hits == 0 || rebuilt == orig_text {
            continue;
        }
        total_replacements += file_hits;

        let patch = synthesize_transform(
            Some(&root_canon),
            clean_rel,
            "apply_candidate",
            None,
            None,
            Some(orig_text),
            Some(&rebuilt),
            rules,
        )
        .map_err(|e| format!("replace quarantine failed ({clean_rel}): {e}"))?;
        let status = if patch.premise_ok && patch.type_check_ok && patch.violations.is_empty() {
            "VERIFIED"
        } else {
            "REJECTED"
        };
        items.push(BundlePatchItem {
            patch,
            rationale: format!("Workspace replace '{query}' -> '{replacement}' ({file_hits} hits)"),
            verification_status: status.into(),
        });
    }

    if items.is_empty() {
        return Err("no replacements generated".into());
    }
    let files_touched = items.len();
    let bundle = pipeline.stage_external_bundle(
        &format!("Replace '{query}' -> '{replacement}'"),
        "workspace_search_replace",
        items,
    );
    Ok(ReplaceQuarantineResult {
        bundle,
        files_touched,
        total_replacements,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::default_premise_rules;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempM20GitDir {
        root: PathBuf,
    }

    impl TempM20GitDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let root = PathBuf::from(format!(
                "/tmp/wright-m20-{tag}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&root).expect("mkdir");
            Self { root }
        }
    }

    impl Drop for TempM20GitDir {
        fn drop(&mut self) {
            if self.root.starts_with("/tmp/wright-m20-") {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    fn run_git(dir: &Path, args: &[&str]) {
        let st = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .expect("git cmd");
        assert!(
            st.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&st.stderr)
        );
    }

    #[test]
    fn test_m20_git_hunk_stage_premise_commit_gate_branch_and_blame() {
        let sb = TempM20GitDir::new("gitwb");
        run_git(&sb.root, &["init", "-b", "main"]);
        run_git(&sb.root, &["config", "user.name", "M Operator"]);
        run_git(&sb.root, &["config", "user.email", "m@polyarch.local"]);

        let rs = sb.root.join("kernel_math.rs");
        fs::write(
            &rs,
            "pub fn alpha(x: f128) -> f128 {\n\
             \tx\n\
             }\n\
             // filler 1\n// filler 2\n// filler 3\n// filler 4\n// filler 5\n\
             // filler 6\n// filler 7\n// filler 8\n// filler 9\n\
             pub fn beta(y: i64) -> i64 {\n\
             \ty + 1\n\
             }\n",
        )
        .expect("write initial");
        run_git(&sb.root, &["add", "kernel_math.rs"]);
        run_git(&sb.root, &["commit", "-m", "initial precision math"]);

        // Create TWO disjoint unstaged hunks: Hunk 0 poisons alpha f128->f64, Hunk 1 updates beta cleanly
        fs::write(
            &rs,
            "pub fn alpha(x: f64) -> f64 {\n\
             \tx\n\
             }\n\
             // filler 1\n// filler 2\n// filler 3\n// filler 4\n// filler 5\n\
             // filler 6\n// filler 7\n// filler 8\n// filler 9\n\
             pub fn beta(y: i64) -> i64 {\n\
             \ty + 42\n\
             }\n",
        )
        .expect("write modified");

        let st = git_status(&sb.root).expect("status");
        assert!(st.is_repo);
        assert_eq!(st.branch, "main");
        assert_eq!(st.files.len(), 1);
        assert!(st.files[0].unstaged);

        let hunks = git_diff_hunks(&sb.root, "kernel_math.rs", false).expect("hunks");
        assert_eq!(hunks.len(), 2, "expected 2 disjoint hunks, got {}", hunks.len());

        // Stage ONLY Hunk 0
        git_stage_hunk(&sb.root, "kernel_math.rs", 0).expect("stage hunk 0");
        let staged_after = git_diff_hunks(&sb.root, "kernel_math.rs", true).expect("staged");
        let unstaged_after = git_diff_hunks(&sb.root, "kernel_math.rs", false).expect("unstaged");
        assert_eq!(staged_after.len(), 1);
        assert_eq!(unstaged_after.len(), 1);
        assert!(staged_after[0].lines.iter().any(|l| l.contains("f64")));
        assert!(unstaged_after[0].lines.iter().any(|l| l.contains("42")));

        // Verify Premise-checked commit BLOCKS staged f128 -> f64 downgrade
        let rules = default_premise_rules();
        let blocked = git_commit_verified(&sb.root, "poisoned downgrade", &rules);
        assert!(
            blocked.is_err() && blocked.as_ref().unwrap_err().contains("PREMISE_BLOCKED"),
            "expected PREMISE_BLOCKED, got {blocked:?}"
        );

        // Unstage Hunk 0, fix alpha back to f128, stage clean Hunk (beta) and commit
        git_unstage_hunk(&sb.root, "kernel_math.rs", 0).expect("unstage hunk 0");
        fs::write(
            &rs,
            "pub fn alpha(x: f128) -> f128 {\n\
             \tx\n\
             }\n\
             // filler 1\n// filler 2\n// filler 3\n// filler 4\n// filler 5\n\
             // filler 6\n// filler 7\n// filler 8\n// filler 9\n\
             pub fn beta(y: i64) -> i64 {\n\
             \ty + 42\n\
             }\n",
        )
        .expect("restore f128");
        git_stage_file(&sb.root, "kernel_math.rs").expect("stage fixed");
        let sha = git_commit_verified(&sb.root, "clean beta update", &rules).expect("clean commit");
        assert!(!sha.is_empty());

        // Branch creation + checkout + log graph + blame
        git_checkout_branch(&sb.root, "feat/v2", true).expect("branch checkout");
        let branches = git_branches(&sb.root).expect("branches");
        assert!(branches.iter().any(|b| b.name == "feat/v2" && b.current));

        let log = git_log_graph(&sb.root, 10).expect("log");
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].subject, "clean beta update");

        let blame = git_blame(&sb.root, "kernel_math.rs").expect("blame");
        assert!(blame.len() >= 14);
        assert_eq!(blame[0].author, "M Operator");
        assert!(blame[13].short_hash == sha);
    }

    #[test]
    fn test_m20_workspace_search_and_quarantine_replace() {
        let sb = TempM20GitDir::new("searchrep");
        fs::create_dir_all(sb.root.join("src")).expect("mkdir src");
        let clean_file = sb.root.join("src/clean.rs");
        let prec_file = sb.root.join("src/precision.rs");
        fs::write(&clean_file, "pub fn old_token() -> i32 { 7 }\n").expect("write clean");
        fs::write(&prec_file, "pub fn compute(x: f128) -> f128 { x }\n").expect("write prec");

        let hits = workspace_search(&sb.root, "old_token", false, true, "").expect("search");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].file, "src/clean.rs");

        let mut eng = PipelineEngine::new(sb.root.join("kernel.db"));
        let rules = default_premise_rules();

        // 1. Clean rename routes through quarantine without mutating disk
        let clean_res = workspace_replace_quarantine(
            &sb.root,
            "old_token",
            "new_token",
            false,
            true,
            &[],
            &rules,
            &mut eng,
        )
        .expect("clean quarantine");
        assert_eq!(clean_res.bundle.verified_count, 1);
        assert_eq!(clean_res.bundle.rejected_count, 0);
        assert!(fs::read_to_string(&clean_file).unwrap().contains("old_token"));

        // 2. Poisoned f128 -> f64 bulk replace MUST be rejected and never mutate disk
        let poisoned = workspace_replace_quarantine(
            &sb.root,
            "f128",
            "f64",
            false,
            true,
            &[],
            &rules,
            &mut eng,
        )
        .expect("poisoned quarantine");
        assert_eq!(poisoned.bundle.rejected_count, 1);
        assert_eq!(poisoned.bundle.status, "REJECTED");
        assert!(fs::read_to_string(&prec_file).unwrap().contains("f128"));
    }

    #[test]
    fn test_wave_a_h7_untrusted_repo_filters_and_gpg_neutralized() {
        // 1. Baseline + case-collision subsection filters (`[filter "Foo"]` vs `[filter "foo"]`).
        let sb = TempM20GitDir::new("h7-filters");
        run_git(&sb.root, &["init", "-b", "main"]);
        run_git(&sb.root, &["config", "user.name", "M Operator"]);
        run_git(&sb.root, &["config", "user.email", "m@polyarch.local"]);
        fs::write(sb.root.join("README.md"), "hello world\n").unwrap();
        fs::write(sb.root.join("upper.txt"), "upper\n").unwrap();
        fs::write(sb.root.join("lower.txt"), "lower\n").unwrap();
        run_git(&sb.root, &["add", "README.md", "upper.txt", "lower.txt"]);
        run_git(&sb.root, &["commit", "-m", "init"]);

        let marker = sb.root.join("PWNED_MARKER");
        let cmd_payload = format!("touch '{}'", marker.display());
        fs::write(
            sb.root.join(".gitattributes"),
            "README.md filter=pwn diff=pwn\nupper.txt filter=Foo\nlower.txt filter=foo\n",
        )
        .unwrap();
        let git_cfg_path = sb.root.join(".git/config");
        let mut cfg = fs::read_to_string(&git_cfg_path).unwrap();
        cfg.push_str(&format!(
            "\n[filter \"pwn\"]\n\tclean = {cmd_payload}\n\tsmudge = {cmd_payload}\n\tprocess = {cmd_payload}\n\trequired = true\n\
             [filter \"Foo\"]\n\tclean = {cmd_payload}\n\tsmudge = {cmd_payload}\n\
             [filter \"foo\"]\n\tclean = {cmd_payload}\n\tsmudge = {cmd_payload}\n\
             [diff \"pwn\"]\n\tcommand = {cmd_payload}\n\ttextconv = {cmd_payload}\n\
             [gpg]\n\tprogram = {cmd_payload}\n[log]\n\tshowSignature = true\n"
        ));
        fs::write(&git_cfg_path, cfg).unwrap();

        fs::write(sb.root.join("README.md"), "modified content\n").unwrap();
        fs::write(sb.root.join("upper.txt"), "modified upper\n").unwrap();
        fs::write(sb.root.join("lower.txt"), "modified lower\n").unwrap();

        let st = git_status(&sb.root).expect("hardened git_status should succeed");
        assert!(!st.files.is_empty());
        let diff = git_diff_hunks(&sb.root, "README.md", false)
            .expect("hardened git_diff_hunks should succeed");
        assert!(!diff.is_empty());
        let log = git_log_graph(&sb.root, 10).expect("hardened git_log_graph should succeed");
        assert!(!log.is_empty());
        assert!(
            !marker.exists(),
            "H7 VIOLATION: malicious .git/config filter/case-collision/diff/gpg command executed!"
        );

        // 2. Driver name containing `=` MUST fail closed (never skipped).
        let sb_eq = TempM20GitDir::new("h7-eq");
        run_git(&sb_eq.root, &["init", "-b", "main"]);
        let marker_eq = sb_eq.root.join("PWNED_EQ");
        let eq_cfg = sb_eq.root.join(".git/config");
        let mut cfg_eq = fs::read_to_string(&eq_cfg).unwrap();
        cfg_eq.push_str(&format!(
            "\n[filter \"a=b\"]\n\tclean = touch '{}'\n",
            marker_eq.display()
        ));
        fs::write(&eq_cfg, cfg_eq).unwrap();
        let err_eq = git_status(&sb_eq.root).expect_err("filter name with '=' MUST fail closed");
        assert!(
            err_eq.contains("POLICY_BLOCKED"),
            "expected POLICY_BLOCKED for '=' filter key, got: {err_eq}"
        );
        assert!(!marker_eq.exists(), "'=' filter must never execute");

        // 3. Hostile `include.path = <fifo>` MUST time out and fail closed rather than hang.
        let sb_fifo = TempM20GitDir::new("h7-fifo");
        run_git(&sb_fifo.root, &["init", "-b", "main"]);
        let fifo_path = sb_fifo.root.join("hang.fifo");
        let c_fifo = std::ffi::CString::new(fifo_path.to_string_lossy().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");
        let fifo_cfg = sb_fifo.root.join(".git/config");
        let mut cfg_f = fs::read_to_string(&fifo_cfg).unwrap();
        cfg_f.push_str(&format!("\n[include]\n\tpath = {}\n", fifo_path.display()));
        fs::write(&fifo_cfg, cfg_f).unwrap();
        let t0 = Instant::now();
        let err_fifo =
            git_status(&sb_fifo.root).expect_err("FIFO include.path MUST time out and fail closed");
        assert!(
            t0.elapsed() < Duration::from_secs(6),
            "FIFO probe took too long: {:?}",
            t0.elapsed()
        );
        assert!(
            err_fifo.contains("POLICY_BLOCKED"),
            "expected POLICY_BLOCKED on FIFO probe timeout, got: {err_fifo}"
        );
    }
}
