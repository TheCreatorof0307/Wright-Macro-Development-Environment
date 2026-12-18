use memmap2::Mmap;
use std::fs::OpenOptions;
use std::path::PathBuf;

pub struct MmapHandle {
    mmap: Option<Mmap>,
    path: PathBuf,
}

impl MmapHandle {
    pub fn new(path: &str, size: usize) -> std::io::Result<Self> {
        let path_buf = PathBuf::from(path);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&path_buf)?;

        file.set_len(size as u64)?;

        let mmap = unsafe { Mmap::map(&file) }.ok();

        Ok(Self {
            mmap,
            path: path_buf,
        })
    }

    pub fn get(&self, offset: usize, len: usize) -> Option<&[u8]> {
        self.mmap.as_ref().and_then(|m| {
            if offset + len <= m.len() {
                Some(&m[offset..offset + len])
            } else {
                None
            }
        })
    }

    pub fn len(&self) -> usize {
        self.mmap.as_ref().map(|m| m.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mmap() {
        let path = "/tmp/test_mmap.dat";
        let handle = MmapHandle::new(path, 4096).unwrap();

        assert_eq!(handle.len(), 4096);

        std::fs::remove_file(path).ok();
    }
}
