use std::collections::BTreeMap;
use std::io::{self, ErrorKind};
use std::sync::Arc;

use crate::geometry::SectorSize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct InodeId(pub u64);

pub(crate) const ROOT_INODE: InodeId = InodeId(1);

pub(crate) type SectorMap = BTreeMap<u64, Arc<[u8]>>;

#[derive(Clone, Debug)]
pub(crate) struct FileInode {
    pub live_sectors: SectorMap,
    pub live_size: u64,
    pub mtime_ns: u64,
}

impl FileInode {
    pub fn new(mtime_ns: u64) -> Self {
        Self {
            live_sectors: BTreeMap::new(),
            live_size: 0,
            mtime_ns,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DirInode {
    pub live_entries: BTreeMap<String, InodeId>,
    pub mtime_ns: u64,
}

impl DirInode {
    pub fn new(mtime_ns: u64) -> Self {
        Self {
            live_entries: BTreeMap::new(),
            mtime_ns,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum InodeKind {
    File(FileInode),
    Dir(DirInode),
}

#[derive(Clone, Debug)]
pub(crate) struct Inode {
    pub nlink: u32,
    pub open_refs: u32,
    pub kind: InodeKind,
}

#[derive(Clone, Debug)]
pub(crate) struct InodeTable {
    pub sector_size: SectorSize,
    pub max_sectors: u32,
    pub next_id: u64,
    pub inodes: BTreeMap<InodeId, Inode>,
}

impl InodeTable {
    pub fn new(sector_size: SectorSize, max_sectors: u32, now_ns: u64) -> Self {
        let mut inodes = BTreeMap::new();
        inodes.insert(
            ROOT_INODE,
            Inode {
                nlink: 2,
                open_refs: 0,
                kind: InodeKind::Dir(DirInode::new(now_ns)),
            },
        );
        Self {
            sector_size,
            max_sectors,
            next_id: 2,
            inodes,
        }
    }

    pub fn allocated_sectors(&self) -> u32 {
        self.inodes
            .values()
            .map(|ino| match &ino.kind {
                InodeKind::File(f) => f.live_sectors.len() as u32,
                InodeKind::Dir(_) => 0,
            })
            .sum()
    }

    pub fn alloc_inode(&mut self, kind: InodeKind) -> InodeId {
        let id = InodeId(self.next_id);
        self.next_id += 1;
        self.inodes.insert(
            id,
            Inode {
                nlink: 1,
                open_refs: 0,
                kind,
            },
        );
        id
    }

    pub fn maybe_reap(&mut self, id: InodeId) {
        if id == ROOT_INODE {
            return;
        }
        if let Some(ino) = self.inodes.get(&id) {
            if ino.nlink == 0 && ino.open_refs == 0 {
                self.inodes.remove(&id);
            }
        }
    }

    pub fn resolve(&self, segments: &[String]) -> io::Result<InodeId> {
        let mut cur = ROOT_INODE;
        for seg in segments {
            let ino = self
                .inodes
                .get(&cur)
                .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))?;
            match &ino.kind {
                InodeKind::Dir(d) => {
                    cur = *d
                        .live_entries
                        .get(seg)
                        .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "entry not found"))?;
                }
                InodeKind::File(_) => {
                    return Err(io::Error::new(
                        ErrorKind::NotADirectory,
                        "component is not a directory",
                    ));
                }
            }
        }
        Ok(cur)
    }

    pub fn read_file_at(&self, id: InodeId, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let ino = self
            .inodes
            .get(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))?;
        let InodeKind::File(f) = &ino.kind else {
            return Err(io::Error::new(ErrorKind::IsADirectory, "is a directory"));
        };
        if offset >= f.live_size || buf.is_empty() {
            return Ok(0);
        }
        let avail = (f.live_size - offset).min(buf.len() as u64) as usize;
        let sec_bytes = self.sector_size.bytes();
        let mut done = 0usize;
        while done < avail {
            let pos = offset + done as u64;
            let sec_idx = pos / sec_bytes as u64;
            let sec_off = (pos % sec_bytes as u64) as usize;
            let chunk = (sec_bytes - sec_off).min(avail - done);
            if let Some(sec) = f.live_sectors.get(&sec_idx) {
                buf[done..done + chunk].copy_from_slice(&sec[sec_off..sec_off + chunk]);
            } else {
                buf[done..done + chunk].fill(0);
            }
            done += chunk;
        }
        Ok(avail)
    }

    pub fn write_file_at(
        &mut self,
        id: InodeId,
        offset: u64,
        data: &[u8],
        now_ns: u64,
    ) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "write offset overflow"))?;
        let sec_bytes = self.sector_size.bytes();
        let used = self.allocated_sectors();

        let ino = self
            .inodes
            .get_mut(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))?;
        let InodeKind::File(f) = &mut ino.kind else {
            return Err(io::Error::new(ErrorKind::IsADirectory, "is a directory"));
        };

        let first_sec = offset / sec_bytes as u64;
        let last_sec = (end - 1) / sec_bytes as u64;
        let mut newly_needed = 0u32;
        for s in first_sec..=last_sec {
            if !f.live_sectors.contains_key(&s) {
                newly_needed = newly_needed.saturating_add(1);
            }
        }
        if used.saturating_add(newly_needed) > self.max_sectors {
            return Err(io::Error::new(
                ErrorKind::StorageFull,
                "max_sectors capacity exceeded",
            ));
        }

        let mut done = 0usize;
        while done < data.len() {
            let pos = offset + done as u64;
            let sec_idx = pos / sec_bytes as u64;
            let sec_off = (pos % sec_bytes as u64) as usize;
            let chunk = (sec_bytes - sec_off).min(data.len() - done);
            let entry = f
                .live_sectors
                .entry(sec_idx)
                .or_insert_with(|| Arc::from(vec![0u8; sec_bytes]));
            let mut owned = entry.to_vec();
            owned[sec_off..sec_off + chunk].copy_from_slice(&data[done..done + chunk]);
            *entry = Arc::from(owned);
            done += chunk;
        }
        f.live_size = f.live_size.max(end);
        f.mtime_ns = now_ns;
        Ok(data.len())
    }

    pub fn set_file_len(&mut self, id: InodeId, size: u64, now_ns: u64) -> io::Result<()> {
        let sec_bytes = self.sector_size.bytes() as u64;
        let ino = self
            .inodes
            .get_mut(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))?;
        let InodeKind::File(f) = &mut ino.kind else {
            return Err(io::Error::new(ErrorKind::IsADirectory, "is a directory"));
        };
        if size < f.live_size {
            let keep_secs = size.div_ceil(sec_bytes);
            f.live_sectors.retain(|&idx, _| idx < keep_secs);
            if size % sec_bytes != 0 {
                let tail_idx = size / sec_bytes;
                let tail_off = (size % sec_bytes) as usize;
                if let Some(sec) = f.live_sectors.get_mut(&tail_idx) {
                    let mut owned = sec.to_vec();
                    owned[tail_off..].fill(0);
                    *sec = Arc::from(owned);
                }
            }
        }
        f.live_size = size;
        f.mtime_ns = now_ns;
        Ok(())
    }
}
