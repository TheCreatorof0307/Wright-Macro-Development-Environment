use crate::core::event::IndexedEvent;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;

pub struct WriteAheadLog {
    writer: Option<BufWriter<File>>,
    path: PathBuf,
    sequence: u64,
    flush_interval_ms: u64,
    last_flush: std::time::Instant,
}

impl WriteAheadLog {
    pub fn new(path: &str) -> Self {
        let path_buf = PathBuf::from(path);
        let writer = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path_buf)
            .ok()
            .map(BufWriter::new);

        Self {
            writer,
            path: path_buf,
            sequence: 0,
            flush_interval_ms: 100,
            last_flush: std::time::Instant::now(),
        }
    }

    pub fn append(&mut self, event: IndexedEvent) -> std::io::Result<u64> {
        let entry_id = self.sequence;
        self.sequence += 1;

        if let Some(ref mut writer) = self.writer {
            let json = serde_json::to_string(&event).unwrap_or_default();
            writeln!(writer, "{}", json)?;

            if self.last_flush.elapsed().as_millis() as u64 >= self.flush_interval_ms {
                writer.flush()?;
                self.last_flush = std::time::Instant::now();
            }
        }

        Ok(entry_id)
    }

    pub fn replay<F>(&mut self, mut callback: F) -> std::io::Result<()>
    where
        F: FnMut(IndexedEvent) -> Result<(), Box<dyn std::error::Error>>,
    {
        let file = File::open(&self.path)?;
        let reader = BufReader::new(file);

        for line in reader.lines() {
            if let Ok(line) = line {
                if let Ok(event) = serde_json::from_str::<IndexedEvent>(&line) {
                    callback(event).ok();
                }
            }
        }

        Ok(())
    }

    pub fn checkpoint(&self, checkpoint_path: &str) -> std::io::Result<()> {
        let mut checkpoint_file = File::create(checkpoint_path)?;
        serde_json::to_writer(&mut checkpoint_file, &self.sequence)?;
        Ok(())
    }

    pub fn restore_checkpoint(checkpoint_path: &str) -> std::io::Result<u64> {
        let file = File::open(checkpoint_path)?;
        let sequence: u64 = serde_json::from_reader(file)?;
        Ok(sequence)
    }

    pub fn get_sequence(&self) -> u64 {
        self.sequence
    }

    pub fn set_flush_interval(&mut self, ms: u64) {
        self.flush_interval_ms = ms;
    }

    pub fn flush(&mut self) -> std::io::Result<()> {
        if let Some(ref mut writer) = self.writer {
            writer.flush()?;
        }
        Ok(())
    }
}

impl Drop for WriteAheadLog {
    fn drop(&mut self) {
        self.flush().ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::entity::EntityId;
    use crate::core::event::{EventSource, IndexOperation};

    #[test]
    fn test_wal_append() {
        let path = "/tmp/test_wal.log";
        let mut wal = WriteAheadLog::new(path);

        let event = IndexedEvent::new(
            EntityId::new(),
            IndexOperation::Insert,
            EventSource::SimulationTick,
        );

        let id = wal.append(event).unwrap();
        assert_eq!(id, 0);

        std::fs::remove_file(path).ok();
    }
}
