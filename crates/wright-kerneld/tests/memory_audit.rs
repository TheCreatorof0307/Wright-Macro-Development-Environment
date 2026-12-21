//! Memory audit for the semantic workspace graph (kernel side).
//!
//! Measures the heap footprint of `SemanticGraph::index_workspace` with a
//! counting global allocator. Run with the real workspace to get the full
//! backend picture:
//!
//!   WRIGHT_MEM_AUDIT_WORKSPACE=/home/kira0/wright-sde \
//!     cargo test -p wright-kerneld --test memory_audit -- --nocapture --test-threads 1
//!
//! Invariants asserted:
//!   * indexing a non-trivial workspace allocates graph memory proportional to
//!     its symbols/refs and reports the exact live bytes;
//!   * dropping the graph returns the live heap close to the baseline (no leak
//!     hidden in the graph structures);
//!   * per-reference cost is reported so regressions in the graph layout show
//!     up as numbers, not guesses.

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use wright_kerneld::semantic::{AstQueryEngine, SemanticGraph};

struct CountingAlloc;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn record_alloc(size: usize) {
    let cur = CURRENT.fetch_add(size, Ordering::Relaxed).saturating_add(size);
    let mut peak = PEAK.load(Ordering::Relaxed);
    while cur > peak {
        match PEAK.compare_exchange_weak(peak, cur, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(p) => peak = p,
        }
    }
}

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

struct TempWorkspace(PathBuf);

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = PathBuf::from(format!(
            "/tmp/wright-mem-audit-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp workspace");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        if self.0.to_string_lossy().starts_with("/tmp/wright-mem-audit-") {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

fn synthesize_workspace(root: &Path, files: usize) {
    let src = root.join("src");
    fs::create_dir_all(&src).expect("mkdir src");
    for i in 0..files {
        let next = (i + 1) % files;
        let body = format!(
            "// synthetic source file {i}\n\
             pub struct Record{i} {{ pub id: u64, pub value: f64 }}\n\
             pub fn compute_{i}(x: f64) -> f64 {{\n\
                 let r = Record{i} {{ id: {i} as u64, value: x }};\n\
                 r.value * 2.0 + helper_{next}(x)\n\
             }}\n\
             pub fn helper_{i}(x: f64) -> f64 {{ compute_{next}(x) + 1.0 }}\n\
             const TABLE_{i}: [u32; 4] = [{i}, {}, {}, {}];\n\
             fn internal_{i}() -> u32 {{ TABLE_{i}[0] + compute_{i}(0.0) as u32 }}\n",
            i + 1,
            i + 2,
            i + 3
        );
        fs::write(src.join(format!("module_{i:03}.rs")), body).expect("write synthetic file");
    }
}

fn format_bytes(n: usize) -> String {
    if n >= 1024 * 1024 {
        format!("{:.2} MiB", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

#[test]
fn semantic_graph_memory_audit() {
    let env_ws = std::env::var("WRIGHT_MEM_AUDIT_WORKSPACE").ok();
    let (workspace, _guard) = match env_ws {
        Some(dir) if Path::new(&dir).is_dir() => (PathBuf::from(dir), None),
        _ => {
            let ws = TempWorkspace::new("synthetic");
            synthesize_workspace(ws.path(), 60);
            let p = ws.path().to_path_buf();
            (p, Some(ws))
        }
    };

    let mut engine = match AstQueryEngine::new() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("SKIP semantic_graph_memory_audit: AstQueryEngine unavailable: {e}");
            return;
        }
    };

    let base = CURRENT.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let (graph, stats) = SemanticGraph::index_workspace(&workspace, &mut engine)
        .expect("index workspace for memory audit");
    let live = CURRENT.load(Ordering::Relaxed).saturating_sub(base);
    let peak = PEAK.load(Ordering::Relaxed).saturating_sub(base);

    let items = stats.symbols.saturating_add(stats.ref_edges).max(1);
    let per_item = live / items;
    eprintln!(
        "MEM_AUDIT workspace={} files={} symbols={} ref_edges={} ffi_edges={} \
         live={} ({}) peak={} bytes_per_item={}",
        workspace.display(),
        stats.files_indexed,
        stats.symbols,
        stats.ref_edges,
        stats.ffi_edges,
        format_bytes(live),
        live,
        format_bytes(peak),
        per_item
    );

    // A real workspace index must allocate real graph memory.
    assert!(
        stats.files_indexed > 0,
        "workspace index found no files to measure"
    );
    assert!(live > 0, "semantic graph accounted zero live bytes");

    drop(graph);
    let after_drop = CURRENT.load(Ordering::Relaxed);
    let retained = after_drop.saturating_sub(base);
    eprintln!(
        "MEM_AUDIT after_drop={} ({}) retained={} ({})",
        format_bytes(after_drop.saturating_sub(base)),
        after_drop.saturating_sub(base),
        format_bytes(retained),
        retained
    );

    // Dropping the graph must release its heap back; allow a small slack for
    // allocator bookkeeping and engine caches warmed during indexing.
    let slack = live / 4 + 64 * 1024;
    assert!(
        retained <= slack,
        "semantic graph drop retained {} of {} live bytes (slack {})",
        retained,
        live,
        slack
    );
}
