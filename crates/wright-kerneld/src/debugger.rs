//! Native Air-Gapped GDB/MI3 Debugger Supervisor (`wright-kerneld` M20).
//!
//! Spawns local `/usr/bin/gdb --interpreter=mi3 --quiet` inside an isolated
//! `setpgid(0, 0)` process group with per-session locks and bounded timeouts so
//! concurrent kernel RPCs (`ping`, `debug_stop`) never stall and zero orphan `gdb`
//! or inferior processes survive teardown.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MI_CMD_TIMEOUT_MS: u64 = 5_000;
const MAX_OUTPUT_LINES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakpointInfo {
    pub id: String,
    pub file: String,
    pub line: u32,
    pub verified: bool,
    pub addr: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackFrame {
    pub level: u32,
    pub func: String,
    pub file: String,
    pub line: u32,
    pub addr: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugVar {
    pub name: String,
    pub type_name: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugRegister {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugLaunchResult {
    pub session_id: String,
    pub state: String,
    pub stop_reason: String,
    pub file: String,
    pub line: u32,
    pub func: String,
    pub breakpoints: Vec<BreakpointInfo>,
    pub output: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugStepResult {
    pub session_id: String,
    pub state: String,
    pub stop_reason: String,
    pub file: String,
    pub line: u32,
    pub func: String,
    pub output: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugInspectResult {
    pub frames: Vec<StackFrame>,
    pub locals: Vec<DebugVar>,
    pub watches: Vec<DebugVar>,
    pub registers: Vec<DebugRegister>,
    pub memory_addr: String,
    pub memory_hex: String,
}

#[derive(Clone, Debug)]
pub enum MiVal {
    Str(String),
    Tuple(Vec<(String, MiVal)>),
    List(Vec<MiVal>),
}

impl MiVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            MiVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_tuple(&self) -> Option<&[(String, MiVal)]> {
        match self {
            MiVal::Tuple(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    fn as_list(&self) -> Option<&[MiVal]> {
        match self {
            MiVal::List(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    fn field(&self, key: &str) -> Option<&MiVal> {
        match self {
            MiVal::Tuple(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn field_str(&self, key: &str) -> Option<&str> {
        self.field(key).and_then(MiVal::as_str)
    }
}

struct MiParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> MiParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_ident(&mut self) -> String {
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned()
    }

    fn parse_cstr(&mut self) -> String {
        if self.peek() != Some(b'"') {
            return String::new();
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                break;
            }
            if b == b'\\' && self.pos < self.bytes.len() {
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'\\' => out.push('\\'),
                    b'"' => out.push('"'),
                    other => out.push(other as char),
                }
            } else {
                out.push(b as char);
            }
        }
        out
    }

    fn parse_kv_pairs(&mut self, stop_char: Option<u8>, depth: usize) -> Vec<(String, MiVal)> {
        if depth >= 64 {
            return Vec::new();
        }
        let mut pairs = Vec::new();
        loop {
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                break;
            }
            if let Some(sc) = stop_char
                && self.peek() == Some(sc)
            {
                self.pos += 1;
                break;
            }
            let before = self.pos;
            let key = self.parse_ident();
            if key.is_empty() {
                break;
            }
            self.skip_ws();
            if self.peek() != Some(b'=') {
                break;
            }
            self.pos += 1;
            let val = self.parse_value(depth + 1);
            pairs.push((key, val));
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.pos == before {
                break;
            }
        }
        pairs
    }

    fn parse_value(&mut self, depth: usize) -> MiVal {
        if depth >= 64 {
            return MiVal::Str(String::new());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => MiVal::Str(self.parse_cstr()),
            Some(b'{') => {
                self.pos += 1;
                MiVal::Tuple(self.parse_kv_pairs(Some(b'}'), depth + 1))
            }
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_ws();
                    if self.pos >= self.bytes.len() {
                        break;
                    }
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        break;
                    }
                    let before = self.pos;
                    // GDB lists can hold raw values or `key=val` entries (e.g. `frame={...}`)
                    let save = self.pos;
                    let maybe_key = self.parse_ident();
                    self.skip_ws();
                    if !maybe_key.is_empty() && self.peek() == Some(b'=') {
                        self.pos += 1;
                        let val = self.parse_value(depth + 1);
                        items.push(MiVal::Tuple(vec![(maybe_key, val)]));
                    } else {
                        self.pos = save;
                        items.push(self.parse_value(depth + 1));
                    }
                    self.skip_ws();
                    if self.peek() == Some(b',') {
                        self.pos += 1;
                    }
                    // Guarantee forward progress on malformed input (e.g. `[}`) so parser never loops.
                    if self.pos == before {
                        break;
                    }
                }
                MiVal::List(items)
            }
            _ => MiVal::Str(String::new()),
        }
    }
}

pub fn parse_mi_kv(rest: &str) -> MiVal {
    let mut p = MiParser::new(rest);
    MiVal::Tuple(p.parse_kv_pairs(None, 0))
}

#[derive(Clone, Debug, Default)]
struct StopSnapshot {
    reason: String,
    file: String,
    line: u32,
    func: String,
}

struct MiSharedState {
    prompt_ready: bool,
    alive: bool,
    running: bool,
    exited: bool,
    stop_seq: u64,
    inferior_pid: Option<u32>,
    last_stop: StopSnapshot,
    results: HashMap<u64, (String, MiVal)>,
    output_ring: VecDeque<String>,
}

struct DebugSession {
    id: String,
    pgid: i32,
    child: Mutex<Option<Child>>,
    stdin: Mutex<Option<ChildStdin>>,
    shared: Arc<(Mutex<MiSharedState>, Condvar)>,
    next_tok: AtomicU64,
    reg_names: Mutex<Vec<String>>,
    reader_thread: Mutex<Option<JoinHandle<()>>>,
}

impl DebugSession {
    fn push_output(st: &mut MiSharedState, line: String) {
        if st.output_ring.len() >= MAX_OUTPUT_LINES {
            st.output_ring.pop_front();
        }
        st.output_ring.push_back(line);
    }

    fn drain_output(&self) -> Vec<String> {
        let (lock, _) = &*self.shared;
        let mut st = lock.lock().expect("mi lock");
        st.output_ring.drain(..).collect()
    }

    fn snapshot_stop(&self) -> (String, StopSnapshot, bool) {
        let (lock, _) = &*self.shared;
        let st = lock.lock().expect("mi lock");
        let state_str = if st.exited || !st.alive {
            "EXITED"
        } else if st.running {
            "RUNNING"
        } else {
            "STOPPED"
        };
        (state_str.to_string(), st.last_stop.clone(), st.alive)
    }

    fn send_cmd(&self, cmd: &str, timeout_ms: u64) -> Result<(String, MiVal), String> {
        // MI protocol is strictly line-delimited; reject CR/LF/NUL to prevent command injection.
        if cmd.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0) {
            return Err("GDB/MI command rejected: control character (CR/LF/NUL) forbidden".into());
        }
        let tok = self.next_tok.fetch_add(1, Ordering::Relaxed);
        let wire = format!("{tok}{cmd}\n");
        {
            let mut guard = self.stdin.lock().expect("stdin lock");
            let Some(ref mut stdin) = *guard else {
                return Err("debugger session closed".into());
            };
            stdin
                .write_all(wire.as_bytes())
                .and_then(|_| stdin.flush())
                .map_err(|e| format!("gdb write failed: {e}"))?;
        }
        let (lock, cv) = &*self.shared;
        let mut st = lock.lock().expect("mi lock");
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            if let Some(res) = st.results.remove(&tok) {
                return Ok(res);
            }
            if !st.alive {
                return Err("gdb process terminated".into());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(format!("gdb MI command timed out: {cmd}"));
            }
            let (guard, timed) = cv
                .wait_timeout(st, deadline.saturating_duration_since(now))
                .expect("condvar wait");
            st = guard;
            if timed.timed_out() && !st.results.contains_key(&tok) && Instant::now() >= deadline {
                return Err(format!("gdb MI command timed out: {cmd}"));
            }
        }
    }

    fn send_done_cmd(&self, cmd: &str, timeout_ms: u64) -> Result<MiVal, String> {
        let (class, payload) = self.send_cmd(cmd, timeout_ms)?;
        if class == "error" {
            return Err(payload
                .field_str("msg")
                .unwrap_or("gdb command failed")
                .to_string());
        }
        Ok(payload)
    }

    fn run_and_wait_stop(&self, cmd: &str, timeout_ms: u64) -> Result<DebugStepResult, String> {
        let prev_seq = {
            let (lock, _) = &*self.shared;
            let st = lock.lock().expect("mi lock");
            if !st.alive || st.exited {
                return Ok(DebugStepResult {
                    session_id: self.id.clone(),
                    state: "EXITED".into(),
                    stop_reason: st.last_stop.reason.clone(),
                    file: st.last_stop.file.clone(),
                    line: st.last_stop.line,
                    func: st.last_stop.func.clone(),
                    output: Vec::new(),
                });
            }
            st.stop_seq
        };

        let (class, payload) = self.send_cmd(cmd, timeout_ms)?;
        if class == "error" {
            let msg = payload
                .field_str("msg")
                .unwrap_or("gdb command failed")
                .to_string();
            return Err(msg);
        }

        let (lock, cv) = &*self.shared;
        let mut st = lock.lock().expect("mi lock");
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        while st.stop_seq == prev_seq && st.alive && !st.exited {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = cv
                .wait_timeout(st, deadline.saturating_duration_since(now))
                .expect("condvar wait");
            st = guard;
        }
        let state_str = if st.exited || !st.alive {
            "EXITED"
        } else if st.stop_seq > prev_seq && !st.running {
            "STOPPED"
        } else {
            "RUNNING"
        };
        let stop = st.last_stop.clone();
        let output: Vec<String> = st.output_ring.drain(..).collect();
        Ok(DebugStepResult {
            session_id: self.id.clone(),
            state: state_str.into(),
            stop_reason: stop.reason,
            file: stop.file,
            line: stop.line,
            func: stop.func,
            output,
        })
    }

    fn shutdown(&self) {
        if let Some(ref mut stdin) = *self.stdin.lock().expect("stdin lock") {
            let _ = stdin.write_all(b"999999-gdb-exit\n");
            let _ = stdin.flush();
        }
        *self.stdin.lock().expect("stdin lock") = None;

        let t0 = Instant::now();
        let mut reaped = false;
        while t0.elapsed() < Duration::from_millis(120) {
            let mut guard = self.child.lock().expect("child lock");
            if let Some(ref mut ch) = *guard {
                if let Ok(Some(_)) = ch.try_wait() {
                    *guard = None;
                    reaped = true;
                    break;
                }
            } else {
                reaped = true;
                break;
            }
            drop(guard);
            thread::sleep(Duration::from_millis(10));
        }

        if !reaped {
            if self.pgid > 1 {
                // SAFETY: `self.pgid` is an isolated debugger process group created via `setpgid(0, 0)`.
                unsafe {
                    libc::kill(-self.pgid, libc::SIGKILL);
                }
            }
            let mut guard = self.child.lock().expect("child lock");
            if let Some(mut ch) = guard.take() {
                let _ = ch.kill();
                let _ = ch.wait();
            }
        }

        if let Some(handle) = self.reader_thread.lock().expect("reader lock").take() {
            let _ = handle.join();
        }
    }
}

pub struct DebuggerManager {
    sessions: Mutex<HashMap<String, Arc<DebugSession>>>,
    next_id: AtomicU64,
}

impl Default for DebuggerManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DebuggerManager {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        }
    }

    fn discover_gdb_binary() -> Result<(PathBuf, &'static str), String> {
        for cand in ["/usr/bin/gdb", "/bin/gdb", "/usr/local/bin/gdb"] {
            let p = Path::new(cand);
            if p.is_file() {
                return Ok((p.to_path_buf(), "mi3"));
            }
        }
        if let Ok(path_env) = std::env::var("PATH") {
            for dir in path_env.split(':') {
                let p = Path::new(dir).join("gdb");
                if p.is_file() {
                    return Ok((p, "mi3"));
                }
            }
            for dir in path_env.split(':') {
                let p = Path::new(dir).join("lldb-mi");
                if p.is_file() {
                    return Ok((p, "mi"));
                }
            }
        }
        Err("no local GDB/LLDB-MI debugger found on host".into())
    }

    pub fn debug_launch(
        &self,
        workspace_root: &Path,
        binary_path: &Path,
        args: &[String],
        initial_breakpoints: &[(String, u32)],
    ) -> Result<DebugLaunchResult, String> {
        if !workspace_root.is_dir() {
            return Err(format!(
                "invalid workspace_root: {}",
                workspace_root.display()
            ));
        }
        let resolved_bin = if binary_path.is_absolute() {
            binary_path.to_path_buf()
        } else {
            workspace_root.join(binary_path)
        };
        if !resolved_bin.is_file() {
            return Err(format!(
                "debug target binary not found: {}",
                resolved_bin.display()
            ));
        }
        let (gdb_bin, mi_mode) = Self::discover_gdb_binary()?;

        let mut cmd = Command::new(&gdb_bin);
        if mi_mode == "mi3" {
            cmd.arg("-nx")
                .args(["-iex", "set debuginfod enabled off"])
                .args(["-iex", "set startup-with-shell off"]);
        }
        cmd.arg(format!("--interpreter={mi_mode}"))
            .arg("--quiet")
            .arg(&resolved_bin)
            .current_dir(workspace_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("LC_ALL", "C")
            .env("TERM", "dumb")
            .env("NO_PROXY", "*");

        // SAFETY: `setpgid(0, 0)` puts gdb and its debuggee inside an isolated process group.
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
            .map_err(|e| format!("failed to spawn {}: {e}", gdb_bin.display()))?;
        let pgid = child.id() as i32;
        let stdin = child.stdin.take();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "failed to capture gdb stdout".to_string())?;

        let id = format!(
            "dbg-{}",
            self.next_id.fetch_add(1, Ordering::Relaxed)
        );
        let shared = Arc::new((
            Mutex::new(MiSharedState {
                prompt_ready: false,
                alive: true,
                running: false,
                exited: false,
                stop_seq: 0,
                inferior_pid: None,
                last_stop: StopSnapshot::default(),
                results: HashMap::new(),
                output_ring: VecDeque::with_capacity(64),
            }),
            Condvar::new(),
        ));

        let shared_bg = Arc::clone(&shared);
        const MAX_MI_LINE_BYTES: usize = 1024 * 1024;
        let reader = thread::spawn(move || {
            let mut br = BufReader::new(stdout);
            let mut raw_buf = Vec::with_capacity(4096);
            loop {
                raw_buf.clear();
                let mut total_read = 0usize;
                let mut eof_or_err = false;
                let mut truncated = false;
                loop {
                    let avail = match br.fill_buf() {
                        Ok([]) => {
                            eof_or_err = true;
                            break;
                        }
                        Ok(b) => b,
                        Err(_) => {
                            eof_or_err = true;
                            break;
                        }
                    };
                    if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
                        let chunk = &avail[..=nl];
                        let remain = MAX_MI_LINE_BYTES.saturating_sub(raw_buf.len());
                        if remain > 0 {
                            raw_buf.extend_from_slice(&chunk[..chunk.len().min(remain)]);
                        } else {
                            truncated = true;
                        }
                        let consumed = chunk.len();
                        total_read += consumed;
                        br.consume(consumed);
                        break;
                    } else {
                        let remain = MAX_MI_LINE_BYTES.saturating_sub(raw_buf.len());
                        if remain > 0 {
                            raw_buf.extend_from_slice(&avail[..avail.len().min(remain)]);
                        } else {
                            truncated = true;
                        }
                        let consumed = avail.len();
                        total_read += consumed;
                        br.consume(consumed);
                    }
                }
                if eof_or_err && total_read == 0 {
                    let (lock, cv) = &*shared_bg;
                    let mut st = lock.lock().expect("mi lock");
                    st.alive = false;
                    st.running = false;
                    cv.notify_all();
                    break;
                }
                if truncated {
                    continue;
                }
                let line = String::from_utf8_lossy(&raw_buf);
                {
                    {
                        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                        if trimmed == "(gdb)" {
                            let (lock, cv) = &*shared_bg;
                            let mut st = lock.lock().expect("mi lock");
                            st.prompt_ready = true;
                            cv.notify_all();
                            continue;
                        }
                        if let Some(rest) = trimmed.strip_prefix("~\"") {
                            let parsed = MiParser::new(&format!("\"{rest}")).parse_cstr();
                            let msg = parsed.trim_end().to_string();
                            if !msg.is_empty() {
                                let (lock, _) = &*shared_bg;
                                let mut st = lock.lock().expect("mi lock");
                                DebugSession::push_output(&mut st, msg);
                            }
                            continue;
                        }
                        if let Some(rest) = trimmed.strip_prefix("&\"") {
                            let parsed = MiParser::new(&format!("\"{rest}")).parse_cstr();
                            let msg = parsed.trim_end().to_string();
                            if !msg.is_empty() {
                                let (lock, _) = &*shared_bg;
                                let mut st = lock.lock().expect("mi lock");
                                DebugSession::push_output(&mut st, msg);
                            }
                            continue;
                        }
                        if let Some(rest) = trimmed.strip_prefix("@\"") {
                            let parsed = MiParser::new(&format!("\"{rest}")).parse_cstr();
                            let msg = parsed.trim_end().to_string();
                            if !msg.is_empty() {
                                let (lock, _) = &*shared_bg;
                                let mut st = lock.lock().expect("mi lock");
                                DebugSession::push_output(&mut st, msg);
                            }
                            continue;
                        }

                        // Result record: [digits]^(done|running|connected|error|exit)[,payload]
                        let digit_end = trimmed
                            .bytes()
                            .take_while(|b| b.is_ascii_digit())
                            .count();
                        if digit_end > 0
                            && trimmed.as_bytes().get(digit_end) == Some(&b'^')
                            && let Ok(tok) = trimmed[..digit_end].parse::<u64>()
                        {
                            let after_caret = &trimmed[digit_end + 1..];
                            let (class, kv_str) = match after_caret.find(',') {
                                Some(comma) => (&after_caret[..comma], &after_caret[comma + 1..]),
                                None => (after_caret, ""),
                            };
                            let val = parse_mi_kv(kv_str);
                            let (lock, cv) = &*shared_bg;
                            let mut st = lock.lock().expect("mi lock");
                            st.results.insert(tok, (class.to_string(), val));
                            cv.notify_all();
                            continue;
                        }

                        // Async exec records (`*stopped,...`, `*running,...`)
                        if let Some(after_star) = trimmed.strip_prefix('*') {
                            let (ev, kv_str) = match after_star.find(',') {
                                Some(comma) => (&after_star[..comma], &after_star[comma + 1..]),
                                None => (after_star, ""),
                            };
                            if ev == "running" {
                                let (lock, cv) = &*shared_bg;
                                let mut st = lock.lock().expect("mi lock");
                                st.running = true;
                                cv.notify_all();
                            } else if ev == "stopped" {
                                let kv = parse_mi_kv(kv_str);
                                let reason = kv.field_str("reason").unwrap_or("stopped").to_string();
                                let exited = reason.starts_with("exited");
                                let mut snap = StopSnapshot {
                                    reason: reason.clone(),
                                    ..StopSnapshot::default()
                                };
                                if let Some(frame) = kv.field("frame") {
                                    snap.func = frame.field_str("func").unwrap_or("").to_string();
                                    snap.file = frame
                                        .field_str("fullname")
                                        .or_else(|| frame.field_str("file"))
                                        .unwrap_or("")
                                        .to_string();
                                    snap.line = frame
                                        .field_str("line")
                                        .and_then(|s| s.parse::<u32>().ok())
                                        .unwrap_or(0);
                                }
                                let (lock, cv) = &*shared_bg;
                                let mut st = lock.lock().expect("mi lock");
                                st.running = false;
                                if exited {
                                    st.exited = true;
                                }
                                st.last_stop = snap;
                                st.stop_seq += 1;
                                cv.notify_all();
                            }
                            continue;
                        }

                        // Async notify (`=thread-group-started,...`, `=thread-group-exited,...`)
                        if let Some(after_eq) = trimmed.strip_prefix('=') {
                            let (ev, kv_str) = match after_eq.find(',') {
                                Some(comma) => (&after_eq[..comma], &after_eq[comma + 1..]),
                                None => (after_eq, ""),
                            };
                            let kv = parse_mi_kv(kv_str);
                            if ev == "thread-group-started"
                                && let Some(pid_s) = kv.field_str("pid")
                                && let Ok(pid_u) = pid_s.parse::<u32>()
                            {
                                let (lock, _) = &*shared_bg;
                                let mut st = lock.lock().expect("mi lock");
                                st.inferior_pid = Some(pid_u);
                            } else if ev == "thread-group-exited" {
                                let (lock, cv) = &*shared_bg;
                                let mut st = lock.lock().expect("mi lock");
                                st.running = false;
                                st.exited = true;
                                st.stop_seq += 1;
                                cv.notify_all();
                            }
                        }
                    }
                }
            }
        });

        let session = Arc::new(DebugSession {
            id: id.clone(),
            pgid,
            child: Mutex::new(Some(child)),
            stdin: Mutex::new(stdin),
            shared: Arc::clone(&shared),
            next_tok: AtomicU64::new(100),
            reg_names: Mutex::new(Vec::new()),
            reader_thread: Mutex::new(Some(reader)),
        });

        // Wait briefly for initial GDB `(gdb)` prompt
        {
            let (lock, cv) = &*session.shared;
            let mut st = lock.lock().expect("mi lock");
            let deadline = Instant::now() + Duration::from_millis(MI_CMD_TIMEOUT_MS);
            while !st.prompt_ready && st.alive {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (g, _) = cv
                    .wait_timeout(st, deadline.saturating_duration_since(now))
                    .expect("condvar");
                st = g;
            }
        }

        // Disable pagination + configure arguments if supplied
        let _ = session.send_cmd("-gdb-set pagination off", 2_000);
        if !args.is_empty() {
            let quoted: Vec<String> = args
                .iter()
                .map(|a| format!("\"{}\"", a.replace('\\', "\\\\").replace('"', "\\\"")))
                .collect();
            let _ = session.send_cmd(&format!("-exec-arguments {}", quoted.join(" ")), 2_000);
        }

        // Register requested breakpoints cleanly prior to `-exec-run`
        let mut breakpoints = Vec::new();
        for (file, line) in initial_breakpoints {
            if let Ok(bp) = Self::insert_breakpoint_on_session(&session, file, *line) {
                breakpoints.push(bp);
            }
        }

        // Launch inferior via `-exec-run`
        let step_res = match session.run_and_wait_stop("-exec-run", MI_CMD_TIMEOUT_MS) {
            Ok(r) => r,
            Err(e) => {
                session.shutdown();
                return Err(e);
            }
        };

        self.sessions
            .lock()
            .expect("sessions lock")
            .insert(id.clone(), Arc::clone(&session));

        Ok(DebugLaunchResult {
            session_id: id,
            state: step_res.state,
            stop_reason: step_res.stop_reason,
            file: step_res.file,
            line: step_res.line,
            func: step_res.func,
            breakpoints,
            output: step_res.output,
        })
    }

    fn get_session(&self, session_id: &str) -> Result<Arc<DebugSession>, String> {
        self.sessions
            .lock()
            .expect("sessions lock")
            .get(session_id)
            .cloned()
            .ok_or_else(|| format!("debug session not found: {session_id}"))
    }

    fn insert_breakpoint_on_session(
        session: &DebugSession,
        file: &str,
        line: u32,
    ) -> Result<BreakpointInfo, String> {
        if file.is_empty() || file.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0) {
            return Err("invalid breakpoint file path (empty or contains CR/LF/NUL)".into());
        }
        let escaped_file = file.replace('\\', "\\\\").replace('"', "\\\"");
        let cmd = format!("-break-insert -f \"\\\"{escaped_file}\\\":{line}\"");
        let (class, payload) = session.send_cmd(&cmd, MI_CMD_TIMEOUT_MS)?;
        if class == "error" {
            return Err(payload
                .field_str("msg")
                .unwrap_or("break-insert failed")
                .to_string());
        }
        let bkpt = payload
            .field("bkpt")
            .ok_or_else(|| "missing bkpt in gdb response".to_string())?;
        let id = bkpt.field_str("number").unwrap_or("0").to_string();
        let addr = bkpt.field_str("addr").unwrap_or("").to_string();
        let bp_file = bkpt
            .field_str("fullname")
            .or_else(|| bkpt.field_str("file"))
            .unwrap_or(file)
            .to_string();
        let bp_line = bkpt
            .field_str("line")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(line);
        let verified = !addr.is_empty() && addr != "<PENDING>";
        Ok(BreakpointInfo {
            id,
            file: bp_file,
            line: bp_line,
            verified,
            addr,
        })
    }

    pub fn debug_set_breakpoint(
        &self,
        session_id: &str,
        file: &str,
        line: u32,
    ) -> Result<BreakpointInfo, String> {
        let session = self.get_session(session_id)?;
        Self::insert_breakpoint_on_session(&session, file, line)
    }

    pub fn debug_remove_breakpoint(&self, session_id: &str, bp_id: &str) -> Result<bool, String> {
        let session = self.get_session(session_id)?;
        let sanitized: String = bp_id
            .chars()
            .filter(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        if sanitized.is_empty() {
            return Err("invalid breakpoint id".into());
        }
        let (class, payload) = session.send_cmd(&format!("-break-delete {sanitized}"), MI_CMD_TIMEOUT_MS)?;
        if class == "error" {
            return Err(payload
                .field_str("msg")
                .unwrap_or("break-delete failed")
                .to_string());
        }
        Ok(true)
    }

    pub fn debug_command(
        &self,
        session_id: &str,
        action: &str,
    ) -> Result<DebugStepResult, String> {
        if action == "stop" {
            self.debug_stop(session_id)?;
            return Ok(DebugStepResult {
                session_id: session_id.to_string(),
                state: "EXITED".into(),
                stop_reason: "stopped-by-operator".into(),
                file: String::new(),
                line: 0,
                func: String::new(),
                output: Vec::new(),
            });
        }
        let session = self.get_session(session_id)?;
        if action == "pause" {
            let _ = session.send_cmd("-exec-interrupt", 2_000);
            let inf_pid = {
                let (lock, _) = &*session.shared;
                lock.lock().expect("mi lock").inferior_pid
            };
            if let Some(pid) = inf_pid
                && pid > 1
            {
                // SAFETY: Interrupts the live inferior pid during explicit pause action.
                unsafe {
                    libc::kill(pid as i32, libc::SIGINT);
                }
            }
            thread::sleep(Duration::from_millis(25));
            let (st_str, snap, _) = session.snapshot_stop();
            return Ok(DebugStepResult {
                session_id: session_id.to_string(),
                state: st_str,
                stop_reason: snap.reason,
                file: snap.file,
                line: snap.line,
                func: snap.func,
                output: session.drain_output(),
            });
        }

        let mi_cmd = match action {
            "continue" => "-exec-continue",
            "next" => "-exec-next",
            "step" => "-exec-step",
            "finish" => "-exec-finish",
            other => return Err(format!("unsupported debugger action: {other}")),
        };
        session.run_and_wait_stop(mi_cmd, MI_CMD_TIMEOUT_MS)
    }

    pub fn debug_inspect(
        &self,
        session_id: &str,
        watch_exprs: &[String],
        mem_addr: &str,
        mem_len: usize,
    ) -> Result<DebugInspectResult, String> {
        let session = self.get_session(session_id)?;
        let (st_str, _, _) = session.snapshot_stop();
        if st_str == "EXITED" {
            return Ok(DebugInspectResult {
                frames: Vec::new(),
                locals: Vec::new(),
                watches: Vec::new(),
                registers: Vec::new(),
                memory_addr: mem_addr.to_string(),
                memory_hex: String::new(),
            });
        }

        // 1. Call stack frames
        let mut frames = Vec::new();
        if let Ok(payload) = session.send_done_cmd("-stack-list-frames 0 24", MI_CMD_TIMEOUT_MS)
            && let Some(list) = payload.field("stack").and_then(MiVal::as_list)
        {
            for item in list {
                let fr = item.field("frame").unwrap_or(item);
                frames.push(StackFrame {
                    level: fr
                        .field_str("level")
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(0),
                    func: fr.field_str("func").unwrap_or("?").to_string(),
                    file: fr
                        .field_str("fullname")
                        .or_else(|| fr.field_str("file"))
                        .unwrap_or("")
                        .to_string(),
                    line: fr
                        .field_str("line")
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(0),
                    addr: fr.field_str("addr").unwrap_or("").to_string(),
                });
            }
        }

        // 2. Locals + arguments
        let mut locals = Vec::new();
        if let Ok(payload) =
            session.send_done_cmd("-stack-list-variables --simple-values", MI_CMD_TIMEOUT_MS)
            && let Some(list) = payload.field("variables").and_then(MiVal::as_list)
        {
            for item in list {
                let Some(tup) = item.as_tuple() else { continue };
                let obj = MiVal::Tuple(tup.to_vec());
                let name = obj.field_str("name").unwrap_or("").to_string();
                if name.is_empty() {
                    continue;
                }
                locals.push(DebugVar {
                    name,
                    type_name: obj.field_str("type").unwrap_or("").to_string(),
                    value: obj.field_str("value").unwrap_or("<complex>").to_string(),
                });
            }
        }

        // 3. Watch expressions
        let mut watches = Vec::new();
        for expr in watch_exprs {
            let trimmed = expr.trim();
            if trimmed.is_empty() {
                continue;
            }
            let escaped = trimmed.replace('\\', "\\\\").replace('"', "\\\"");
            match session.send_done_cmd(
                &format!("-data-evaluate-expression \"{escaped}\""),
                2_000,
            ) {
                Ok(payload) => {
                    watches.push(DebugVar {
                        name: trimmed.to_string(),
                        type_name: String::new(),
                        value: payload.field_str("value").unwrap_or("").to_string(),
                    });
                }
                Err(msg) => {
                    watches.push(DebugVar {
                        name: trimmed.to_string(),
                        type_name: "error".into(),
                        value: msg,
                    });
                }
            }
        }

        // 4. x86_64 GPR Registers
        {
            let mut names = session.reg_names.lock().expect("reg names");
            if names.is_empty()
                && let Ok(payload) =
                    session.send_done_cmd("-data-list-register-names", 2_000)
                && let Some(list) = payload.field("register-names").and_then(MiVal::as_list)
            {
                *names = list
                    .iter()
                    .map(|v| v.as_str().unwrap_or("").to_string())
                    .collect();
            }
        }
        let mut reg_map: BTreeMap<String, String> = BTreeMap::new();
        if let Ok(payload) =
            session.send_done_cmd("-data-list-register-values x", 2_000)
            && let Some(list) = payload.field("register-values").and_then(MiVal::as_list)
        {
            let names = session.reg_names.lock().expect("reg names");
            for item in list {
                let num = item
                    .field_str("number")
                    .and_then(|s| s.parse::<usize>().ok());
                let val = item.field_str("value").unwrap_or("").to_string();
                if let Some(n) = num
                    && let Some(rname) = names.get(n)
                    && !rname.is_empty()
                {
                    reg_map.insert(rname.clone(), val);
                }
            }
        }
        const PREFERRED_REGS: &[&str] = &[
            "rip", "rsp", "rbp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10",
            "r11", "r12", "r13", "r14", "r15", "eflags",
        ];
        let mut registers = Vec::new();
        for &rk in PREFERRED_REGS {
            if let Some(val) = reg_map.remove(rk) {
                registers.push(DebugRegister {
                    name: rk.to_string(),
                    value: val,
                });
            }
        }

        // 5. Bounded hex memory inspection (<= 256 bytes)
        let mut resolved_mem_addr = mem_addr.trim().to_string();
        let mut memory_hex = String::new();
        if !resolved_mem_addr.is_empty() && mem_len > 0 {
            let capped = mem_len.clamp(16, 256);
            let escaped = resolved_mem_addr.replace('\\', "\\\\").replace('"', "\\\"");
            if let Ok(payload) = session.send_done_cmd(
                &format!("-data-read-memory-bytes \"{escaped}\" {capped}"),
                2_000,
            ) && let Some(list) = payload.field("memory").and_then(MiVal::as_list)
                && let Some(first) = list.first()
            {
                let begin = first
                    .field_str("begin")
                    .unwrap_or(&resolved_mem_addr)
                    .to_string();
                let hex_str = first.field_str("contents").unwrap_or("");
                resolved_mem_addr = begin.clone();
                let begin_u64 =
                    u64::from_str_radix(begin.trim_start_matches("0x"), 16).unwrap_or(0);
                memory_hex = format_hex_dump(begin_u64, hex_str);
            }
        }

        Ok(DebugInspectResult {
            frames,
            locals,
            watches,
            registers,
            memory_addr: resolved_mem_addr,
            memory_hex,
        })
    }

    pub fn debug_stop(&self, session_id: &str) -> Result<(), String> {
        let opt = self.sessions.lock().expect("sessions lock").remove(session_id);
        if let Some(session) = opt {
            session.shutdown();
            Ok(())
        } else {
            Err(format!("debug session not found: {session_id}"))
        }
    }

    pub fn shutdown_all(&self) {
        let all: Vec<Arc<DebugSession>> = {
            let mut guard = self.sessions.lock().expect("sessions lock");
            guard.drain().map(|(_, s)| s).collect()
        };
        for sess in all {
            sess.shutdown();
        }
    }
}

fn format_hex_dump(base_addr: u64, hex_contents: &str) -> String {
    let mut bytes = Vec::with_capacity(hex_contents.len() / 2);
    let raw = hex_contents.as_bytes();
    let mut i = 0usize;
    while i + 1 < raw.len() {
        if let Ok(s) = std::str::from_utf8(&raw[i..i + 2])
            && let Ok(b) = u8::from_str_radix(s, 16)
        {
            bytes.push(b);
        }
        i += 2;
    }
    let mut out = String::new();
    for (row_idx, chunk) in bytes.chunks(16).enumerate() {
        let addr = base_addr + (row_idx * 16) as u64;
        out.push_str(&format!("{addr:#018x}  "));
        for (j, b) in chunk.iter().enumerate() {
            out.push_str(&format!("{b:02x} "));
            if j == 7 {
                out.push(' ');
            }
        }
        for j in chunk.len()..16 {
            out.push_str("   ");
            if j == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for &b in chunk {
            if (0x20..=0x7E).contains(&b) {
                out.push(b as char);
            } else {
                out.push('.');
            }
        }
        out.push_str("|\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempM20Dir {
        root: PathBuf,
    }

    impl TempM20Dir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let root = PathBuf::from(format!(
                "/tmp/wright-m20-{tag}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&root).expect("create temp dir");
            Self { root }
        }
    }

    impl Drop for TempM20Dir {
        fn drop(&mut self) {
            if self.root.starts_with("/tmp/wright-m20-") {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    #[test]
    fn test_m20_gdb_mi_breakpoint_step_locals_registers_and_clean_exit() {
        let sb = TempM20Dir::new("dbg");
        let src = sb.root.join("dbg_target.c");
        let bin = sb.root.join("dbg_target");
        fs::write(
            &src,
            "int compute_sum(int a, int b) {\n\
             \tint total = a + b;\n\
             \treturn total * 2;\n\
             }\n\
             int main(void) {\n\
             \tint r = compute_sum(13, 29);\n\
             \treturn r == 84 ? 0 : 1;\n\
             }\n",
        )
        .expect("write c source");

        let compiler = if Path::new("/usr/bin/clang").is_file() {
            "/usr/bin/clang"
        } else {
            "gcc"
        };
        let st = Command::new(compiler)
            .args(["-g", "-O0"])
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("compile test binary");
        assert!(st.success(), "C debug fixture compilation failed");

        let mgr = DebuggerManager::new();
        let src_str = src.to_string_lossy().into_owned();
        let launched = mgr
            .debug_launch(&sb.root, &bin, &[], &[(src_str.clone(), 2)])
            .expect("gdb mi launch");
        assert_eq!(launched.state, "STOPPED");
        assert_eq!(launched.func, "compute_sum");
        assert_eq!(launched.line, 2);
        assert_eq!(launched.breakpoints.len(), 1);
        assert!(launched.breakpoints[0].verified);

        // Step over `int total = a + b;` onto line 3 (`return total * 2;`)
        let stepped = mgr
            .debug_command(&launched.session_id, "next")
            .expect("step next");
        assert_eq!(stepped.state, "STOPPED");
        assert_eq!(stepped.line, 3);

        let inspected = mgr
            .debug_inspect(
                &launched.session_id,
                &["total".into(), "a + b".into()],
                "&total",
                32,
            )
            .expect("debug inspect");
        assert!(!inspected.frames.is_empty());
        assert_eq!(inspected.frames[0].func, "compute_sum");
        assert!(inspected
            .locals
            .iter()
            .any(|v| v.name == "a" && v.value == "13"));
        assert!(inspected
            .locals
            .iter()
            .any(|v| v.name == "b" && v.value == "29"));
        assert!(inspected
            .locals
            .iter()
            .any(|v| v.name == "total" && v.value == "42"));
        assert!(inspected
            .watches
            .iter()
            .any(|w| w.name == "total" && w.value == "42"));
        assert!(inspected.registers.iter().any(|r| r.name == "rip"));
        assert!(inspected.registers.iter().any(|r| r.name == "rsp"));
        assert!(inspected.memory_hex.contains("2a 00 00 00"));

        mgr.debug_stop(&launched.session_id).expect("debug stop");
        mgr.shutdown_all();

        // Verify zero lingering gdb processes from this pid exist in /proc
        let my_pid = std::process::id().to_string();
        let ps_out = Command::new("ps")
            .args(["-o", "pid,ppid,comm", "--no-headers", "-C", "gdb"])
            .output();
        if let Ok(out) = ps_out {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 2 {
                    assert_ne!(
                        cols[1], my_pid,
                        "orphan gdb process left behind: {line}"
                    );
                }
            }
        }
    }
}
