use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, ErrorKind};
use std::sync::Arc;

use crate::geometry::{SectorSize, TornSectorMask};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct InodeId(pub u64);

pub(crate) const ROOT_INODE: InodeId = InodeId(1);

pub(crate) type SectorMap = BTreeMap<u64, Arc<[u8]>>;

/// Single un-`fsync`ed block or size mutation queued behind the volatile page cache.
#[derive(Clone, Debug)]
pub(crate) enum DirtyOp {
    SectorWrite {
        sector_idx: u64,
        sec_off: u16,
        bytes: Box<[u8]>,
        write_end: u64,
    },
    MetadataSize {
        new_size: u64,
    },
}

/// Per-inode volatile writeback queue separating live page cache from committed [`BlockDisk`].
#[derive(Clone, Debug, Default)]
pub(crate) struct DirtyWriteQueue {
    pub ops: Vec<DirtyOp>,
}

/// Per-directory count of un-`sync_dir`ed namespace operations (`create`/`rename`/`unlink`).
#[derive(Clone, Debug, Default)]
pub(crate) struct UnflushedDentries {
    pub count: usize,
}

/// Committed on-disk sector and size state for a regular file inode.
#[derive(Clone, Debug)]
pub(crate) struct BlockDisk {
    pub sectors: SectorMap,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct FileInode {
    pub disk: BlockDisk,
    pub live_sectors: SectorMap,
    pub live_size: u64,
    pub dirty_queue: DirtyWriteQueue,
    pub mtime_ns: u64,
}

impl FileInode {
    pub fn new(mtime_ns: u64) -> Self {
        Self {
            disk: BlockDisk {
                sectors: BTreeMap::new(),
                size: 0,
            },
            live_sectors: BTreeMap::new(),
            live_size: 0,
            dirty_queue: DirtyWriteQueue::default(),
            mtime_ns,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DirInode {
    pub committed_entries: BTreeMap<String, InodeId>,
    pub live_entries: BTreeMap<String, InodeId>,
    pub unflushed: UnflushedDentries,
    pub mtime_ns: u64,
}

impl DirInode {
    pub fn new(mtime_ns: u64) -> Self {
        Self {
            committed_entries: BTreeMap::new(),
            live_entries: BTreeMap::new(),
            unflushed: UnflushedDentries::default(),
            mtime_ns,
        }
    }

    pub fn record_dentry_mutation(&mut self, require_dir_sync: bool) {
        if require_dir_sync {
            self.unflushed.count += 1;
        } else {
            self.committed_entries = self.live_entries.clone();
            self.unflushed.count = 0;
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

    pub fn committed_has_ref(&self, target: InodeId) -> bool {
        self.inodes.values().any(|ino| match &ino.kind {
            InodeKind::Dir(d) => d.committed_entries.values().any(|&id| id == target),
            InodeKind::File(_) => false,
        })
    }

    pub fn maybe_reap(&mut self, id: InodeId) {
        if id == ROOT_INODE || self.committed_has_ref(id) {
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

    pub fn newly_needed_sectors(&self, id: InodeId, offset: u64, len: usize) -> io::Result<u32> {
        if len == 0 {
            return Ok(0);
        }
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "write offset overflow"))?;
        let sec_bytes = self.sector_size.bytes() as u64;
        let ino = self
            .inodes
            .get(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))?;
        let InodeKind::File(f) = &ino.kind else {
            return Err(io::Error::new(ErrorKind::IsADirectory, "is a directory"));
        };
        let first_sec = offset / sec_bytes;
        let last_sec = (end - 1) / sec_bytes;
        let mut newly_needed = 0u32;
        for s in first_sec..=last_sec {
            if !f.live_sectors.contains_key(&s) {
                newly_needed = newly_needed.saturating_add(1);
            }
        }
        Ok(newly_needed)
    }

    pub fn dirty_byte_span(&self, id: InodeId) -> io::Result<Option<(u64, u64)>> {
        let ino = self
            .inodes
            .get(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))?;
        let InodeKind::File(f) = &ino.kind else {
            return Err(io::Error::new(ErrorKind::IsADirectory, "is a directory"));
        };
        if f.dirty_queue.ops.is_empty() {
            return Ok(None);
        }
        let sec_bytes = self.sector_size.bytes() as u64;
        let mut lo = u64::MAX;
        let mut hi = 0u64;
        for op in &f.dirty_queue.ops {
            match op {
                DirtyOp::SectorWrite {
                    sector_idx,
                    sec_off,
                    write_end,
                    ..
                } => {
                    let start = sector_idx * sec_bytes + *sec_off as u64;
                    lo = lo.min(start);
                    hi = hi.max(*write_end);
                }
                DirtyOp::MetadataSize { new_size } => {
                    lo = lo.min(f.disk.size.min(*new_size));
                    hi = hi.max(f.disk.size.max(*new_size));
                }
            }
        }
        if lo == u64::MAX {
            Ok(None)
        } else {
            Ok(Some((lo, hi.max(lo + 1))))
        }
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
            let slice = &data[done..done + chunk];
            let entry = f
                .live_sectors
                .entry(sec_idx)
                .or_insert_with(|| Arc::from(vec![0u8; sec_bytes]));
            let mut owned = entry.to_vec();
            owned[sec_off..sec_off + chunk].copy_from_slice(slice);
            *entry = Arc::from(owned);
            f.dirty_queue.ops.push(DirtyOp::SectorWrite {
                sector_idx: sec_idx,
                sec_off: sec_off as u16,
                bytes: Box::from(slice),
                write_end: pos + chunk as u64,
            });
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
        trim_sectors_to_size(&mut f.live_sectors, size, sec_bytes);
        f.live_size = size;
        f.dirty_queue
            .ops
            .push(DirtyOp::MetadataSize { new_size: size });
        f.mtime_ns = now_ns;
        Ok(())
    }

    pub fn sync_data_file(&mut self, id: InodeId) -> io::Result<()> {
        let ino = self
            .inodes
            .get_mut(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))?;
        let InodeKind::File(f) = &mut ino.kind else {
            return Err(io::Error::new(ErrorKind::IsADirectory, "is a directory"));
        };
        f.disk.sectors = f.live_sectors.clone();
        f.dirty_queue.ops.clear();
        if f.live_size != f.disk.size {
            f.dirty_queue.ops.push(DirtyOp::MetadataSize {
                new_size: f.live_size,
            });
        }
        Ok(())
    }

    pub fn sync_all_file(&mut self, id: InodeId) -> io::Result<()> {
        let ino = self
            .inodes
            .get_mut(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))?;
        let InodeKind::File(f) = &mut ino.kind else {
            return Err(io::Error::new(ErrorKind::IsADirectory, "is a directory"));
        };
        f.disk.sectors = f.live_sectors.clone();
        f.disk.size = f.live_size;
        f.dirty_queue.ops.clear();
        Ok(())
    }

    pub fn sync_dir_inode(&mut self, id: InodeId) -> io::Result<()> {
        let prev_refs: Vec<InodeId> = match &self
            .inodes
            .get(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))?
            .kind
        {
            InodeKind::Dir(d) => d.committed_entries.values().copied().collect(),
            InodeKind::File(_) => {
                return Err(io::Error::new(ErrorKind::NotADirectory, "not a directory"));
            }
        };
        if let InodeKind::Dir(d) = &mut self.inodes.get_mut(&id).unwrap().kind {
            d.committed_entries = d.live_entries.clone();
            d.unflushed.count = 0;
        }
        for old_id in prev_refs {
            self.maybe_reap(old_id);
        }
        Ok(())
    }

    /// Computes which inodes survive dentry rollback and counts their pending dirty ops.
    pub fn surviving_dirty_op_count(&self) -> usize {
        let reachable = self.committed_reachable_inodes();
        self.inodes
            .iter()
            .filter(|(id, _)| reachable.contains(id))
            .map(|(_, ino)| match &ino.kind {
                InodeKind::File(f) => f.dirty_queue.ops.len(),
                InodeKind::Dir(_) => 0,
            })
            .sum()
    }

    fn committed_reachable_inodes(&self) -> BTreeSet<InodeId> {
        let mut seen = BTreeSet::new();
        let mut stack = vec![ROOT_INODE];
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            if let Some(ino) = self.inodes.get(&id) {
                if let InodeKind::Dir(d) = &ino.kind {
                    for &child in d.committed_entries.values() {
                        stack.push(child);
                    }
                }
            }
        }
        seen
    }

    /// Materializes a post-power-cut `InodeTable` from `mask`, returning `(table, reverted_dentries, landed_ops)`.
    pub fn materialize_crash(&self, mask: &TornSectorMask) -> (Self, usize, usize) {
        let mut reverted_dentries = 0usize;
        for ino in self.inodes.values() {
            if let InodeKind::Dir(d) = &ino.kind {
                reverted_dentries += d.unflushed.count;
            }
        }

        let reachable = self.committed_reachable_inodes();
        let mut nlinks: BTreeMap<InodeId, u32> = BTreeMap::new();
        nlinks.insert(ROOT_INODE, 2);
        for &id in &reachable {
            if let Some(ino) = self.inodes.get(&id) {
                if let InodeKind::Dir(d) = &ino.kind {
                    for &child in d.committed_entries.values() {
                        *nlinks.entry(child).or_insert(0) += 1;
                    }
                }
            }
        }

        let sec_bytes = self.sector_size.bytes();
        let mut global_idx = 0usize;
        let mut landed_ops = 0usize;
        let mut post_inodes = BTreeMap::new();

        for &id in &reachable {
            let Some(src_ino) = self.inodes.get(&id) else {
                continue;
            };
            let nlink = nlinks.get(&id).copied().unwrap_or(1);
            let kind = match &src_ino.kind {
                InodeKind::Dir(d) => InodeKind::Dir(DirInode {
                    committed_entries: d.committed_entries.clone(),
                    live_entries: d.committed_entries.clone(),
                    unflushed: UnflushedDentries { count: 0 },
                    mtime_ns: d.mtime_ns,
                }),
                InodeKind::File(f) => {
                    let mut sectors = f.disk.sectors.clone();
                    let mut size = f.disk.size;
                    for op in &f.dirty_queue.ops {
                        let idx = global_idx;
                        global_idx += 1;
                        if !mask.is_landed(idx) {
                            continue;
                        }
                        landed_ops += 1;
                        match op {
                            DirtyOp::SectorWrite {
                                sector_idx,
                                sec_off,
                                bytes,
                                write_end,
                            } => {
                                let off = *sec_off as usize;
                                let entry = sectors
                                    .entry(*sector_idx)
                                    .or_insert_with(|| Arc::from(vec![0u8; sec_bytes]));
                                let mut owned = entry.to_vec();
                                owned[off..off + bytes.len()].copy_from_slice(bytes);
                                if let Some((corrupt_idx, xor_mask)) = mask.corrupt_tail() {
                                    if corrupt_idx == idx {
                                        for b in &mut owned[off..off + bytes.len()] {
                                            *b ^= xor_mask;
                                        }
                                    }
                                }
                                *entry = Arc::from(owned);
                                size = size.max(*write_end);
                            }
                            DirtyOp::MetadataSize { new_size } => {
                                size = *new_size;
                            }
                        }
                    }
                    trim_sectors_to_size(&mut sectors, size, sec_bytes as u64);
                    InodeKind::File(FileInode {
                        disk: BlockDisk {
                            sectors: sectors.clone(),
                            size,
                        },
                        live_sectors: sectors,
                        live_size: size,
                        dirty_queue: DirtyWriteQueue::default(),
                        mtime_ns: f.mtime_ns,
                    })
                }
            };
            post_inodes.insert(
                id,
                Inode {
                    nlink,
                    open_refs: 0,
                    kind,
                },
            );
        }

        (
            Self {
                sector_size: self.sector_size,
                max_sectors: self.max_sectors,
                next_id: self.next_id,
                inodes: post_inodes,
            },
            reverted_dentries,
            landed_ops,
        )
    }
}

fn trim_sectors_to_size(sectors: &mut SectorMap, size: u64, sec_bytes: u64) {
    let keep_secs = size.div_ceil(sec_bytes);
    sectors.retain(|&idx, _| idx < keep_secs);
    if size % sec_bytes != 0 {
        let tail_idx = size / sec_bytes;
        let tail_off = (size % sec_bytes) as usize;
        if let Some(sec) = sectors.get_mut(&tail_idx) {
            let mut owned = sec.to_vec();
            owned[tail_off..].fill(0);
            *sec = Arc::from(owned);
        }
    }
}
