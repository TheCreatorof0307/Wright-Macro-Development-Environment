pub mod mmap_handle;
pub mod wal;

pub use mmap_handle::MmapHandle;
pub use wal::WriteAheadLog;

pub struct Storage {
    pub wal: Option<WriteAheadLog>,
}

impl Storage {
    pub fn new(wal_path: Option<&str>) -> Self {
        let wal = wal_path.map(WriteAheadLog::new);
        Self { wal }
    }
}

impl Default for Storage {
    fn default() -> Self {
        Self::new(None)
    }
}
