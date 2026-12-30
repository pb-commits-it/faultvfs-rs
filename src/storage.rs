use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, ErrorKind};
use std::sync::Arc;

use crate::geometry::{SectorSize, TornPolicy, TornSectorMask};
use crate::FallocateMode;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct InodeId(pub u64);

pub(crate) const ROOT_INODE: InodeId = InodeId(1);

pub(crate) type SectorMap = BTreeMap<u64, Arc<[u8]>>;
pub(crate) type DentryOriginKey = (usize, u32, u8, String);

/// Coalesced set of disjoint, non-adjacent half-open `[start_sec, end_sec)` preallocated sector extents.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ExtentSet {
    intervals: BTreeMap<u64, u64>,
}

impl ExtentSet {
    pub fn is_empty(&self) -> bool {
        self.intervals.is_empty()
    }

    #[allow(dead_code)]
    pub fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.intervals.iter().map(|(&s, &e)| (s, e))
    }

    pub fn insert(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let mut merged_start = start;
        let mut merged_end = end;

        if let Some((&prev_s, &prev_e)) = self.intervals.range(..=start).next_back() {
            if prev_e >= start {
                merged_start = prev_s;
                merged_end = merged_end.max(prev_e);
                self.intervals.remove(&prev_s);
            }
        }

        let to_merge: Vec<(u64, u64)> = self
            .intervals
            .range(merged_start..=merged_end)
            .map(|(&s, &e)| (s, e))
            .collect();
        for (s, e) in to_merge {
            merged_end = merged_end.max(e);
            self.intervals.remove(&s);
        }

        self.intervals.insert(merged_start, merged_end);
    }

    pub fn contains(&self, sec: u64) -> bool {
        self.intervals
            .range(..=sec)
            .next_back()
            .is_some_and(|(_, &e)| sec < e)
    }

    pub fn trim_above(&mut self, keep_secs: u64) {
        if keep_secs == 0 {
            self.intervals.clear();
            return;
        }
        self.intervals.retain(|&s, _| s < keep_secs);
        if let Some((_, e)) = self.intervals.range_mut(..keep_secs).next_back() {
            if *e > keep_secs {
                *e = keep_secs;
            }
        }
    }

    pub fn len_sectors(&self) -> u64 {
        self.intervals
            .iter()
            .fold(0u64, |acc, (&s, &e)| acc.saturating_add(e - s))
    }

    pub fn union(&self, other: &Self) -> Self {
        if other.is_empty() {
            return self.clone();
        }
        if self.is_empty() {
            return other.clone();
        }
        let mut out = self.clone();
        for (&s, &e) in &other.intervals {
            out.insert(s, e);
        }
        out
    }

    pub fn uncovered_in_range(&self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        let mut uncovered = 0u64;
        let mut cursor = start;
        if let Some((_, &e)) = self.intervals.range(..=start).next_back() {
            if e > cursor {
                cursor = e.min(end);
            }
        }
        if cursor >= end {
            return 0;
        }
        for (&s, &e) in self.intervals.range(cursor..end) {
            if s > cursor {
                uncovered = uncovered.saturating_add(s - cursor);
            }
            if e > cursor {
                cursor = e.min(end);
                if cursor >= end {
                    break;
                }
            }
        }
        if cursor < end {
            uncovered = uncovered.saturating_add(end - cursor);
        }
        uncovered
    }
}

/// Single un-`fsync`ed block, extent, or size mutation queued behind the volatile page cache.
#[derive(Clone, Debug)]
pub(crate) enum DirtyOp {
    SectorWrite {
        seq: u64,
        origin_op: usize,
        sub_idx: u32,
        sector_idx: u64,
        sector: Arc<[u8]>,
        write_end: u64,
    },
    MetadataSize {
        seq: u64,
        origin_op: usize,
        sub_idx: u32,
        new_size: u64,
    },
    TruncateStep {
        seq: u64,
        origin_op: usize,
        sub_idx: u32,
        new_size: u64,
        is_shrink: bool,
    },
    PreallocExtent {
        seq: u64,
        origin_op: usize,
        sub_idx: u32,
        start_sec: u64,
        end_sec: u64,
    },
}

impl DirtyOp {
    #[inline]
    pub fn seq(&self) -> u64 {
        match self {
            Self::SectorWrite { seq, .. }
            | Self::MetadataSize { seq, .. }
            | Self::TruncateStep { seq, .. }
            | Self::PreallocExtent { seq, .. } => *seq,
        }
    }

    #[inline]
    pub fn origin_key(&self) -> (usize, u32) {
        match self {
            Self::SectorWrite {
                origin_op, sub_idx, ..
            }
            | Self::MetadataSize {
                origin_op, sub_idx, ..
            }
            | Self::TruncateStep {
                origin_op, sub_idx, ..
            }
            | Self::PreallocExtent {
                origin_op, sub_idx, ..
            } => (*origin_op, *sub_idx),
        }
    }

    #[inline]
    pub fn is_sector_write(&self) -> bool {
        matches!(self, Self::SectorWrite { .. })
    }
}

/// Single un-`sync_dir`ed directory namespace mutation queued on a [`DirInode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DirtyDentryOp {
    CreateEntry {
        origin_op: usize,
        sub_idx: u32,
        name: String,
        target: InodeId,
    },
    UnlinkEntry {
        origin_op: usize,
        sub_idx: u32,
        name: String,
    },
    AtomicRename {
        origin_op: usize,
        sub_idx: u32,
        from: String,
        to: String,
        target: InodeId,
    },
}

impl DirtyDentryOp {
    pub fn origin_key(&self) -> DentryOriginKey {
        match self {
            Self::CreateEntry {
                origin_op,
                sub_idx,
                name,
                ..
            } => (*origin_op, *sub_idx, 1, name.clone()),
            Self::UnlinkEntry {
                origin_op,
                sub_idx,
                name,
            } => (*origin_op, *sub_idx, 2, name.clone()),
            Self::AtomicRename {
                origin_op,
                sub_idx,
                from,
                ..
            } => (*origin_op, *sub_idx, 3, from.clone()),
        }
    }

    pub fn target_inode(&self) -> Option<InodeId> {
        match self {
            Self::CreateEntry { target, .. } | Self::AtomicRename { target, .. } => Some(*target),
            Self::UnlinkEntry { .. } => None,
        }
    }
}

/// Per-inode volatile writeback queue separating live page cache from committed [`BlockDisk`].
#[derive(Clone, Debug, Default)]
pub(crate) struct DirtyWriteQueue {
    pub ops: Vec<DirtyOp>,
}

/// Per-directory count of un-`sync_dir`ed namespace operations (`create`/`rename`/`unlink`/`link`).
#[derive(Clone, Debug, Default)]
pub(crate) struct UnflushedDentries {
    pub count: usize,
}

/// Committed on-disk sector, extent, and size state for a regular file inode.
#[derive(Clone, Debug)]
pub(crate) struct BlockDisk {
    pub sectors: SectorMap,
    pub prealloc_extents: ExtentSet,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct FileInode {
    pub disk: BlockDisk,
    pub live_sectors: SectorMap,
    pub live_prealloc_extents: ExtentSet,
    pub live_size: u64,
    pub dirty_queue: DirtyWriteQueue,
    pub mtime_ns: u64,
}

impl FileInode {
    pub fn new(mtime_ns: u64) -> Self {
        Self {
            disk: BlockDisk {
                sectors: BTreeMap::new(),
                prealloc_extents: ExtentSet::default(),
                size: 0,
            },
            live_sectors: BTreeMap::new(),
            live_prealloc_extents: ExtentSet::default(),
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
    pub pending_dentry_ops: Vec<DirtyDentryOp>,
    pub mtime_ns: u64,
}

impl DirInode {
    pub fn new(mtime_ns: u64) -> Self {
        Self {
            committed_entries: BTreeMap::new(),
            live_entries: BTreeMap::new(),
            unflushed: UnflushedDentries::default(),
            pending_dentry_ops: Vec::new(),
            mtime_ns,
        }
    }

    pub fn record_dentry_op(&mut self, require_dir_sync: bool, op: DirtyDentryOp) {
        if require_dir_sync {
            self.unflushed.count += 1;
            self.pending_dentry_ops.push(op);
        } else {
            self.committed_entries = self.live_entries.clone();
            self.unflushed.count = 0;
            self.pending_dentry_ops.clear();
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

/// Global `seq`-ordered dirty op slot used by [`TornPolicy::PartialSectorReorder`].
#[derive(Clone, Debug)]
pub(crate) struct OrderedSlot {
    pub inode_id: InodeId,
    pub op_idx: usize,
    pub seq: u64,
    pub origin_key: (usize, u32),
    pub is_sector_write: bool,
}

/// Precomputed pre-crash index plan reused across every seed in `sweep_power_cuts`.
#[derive(Clone, Debug)]
pub(crate) enum PreCrashPlan {
    Legacy {
        is_sector_write: Vec<bool>,
    },
    PartialReorder {
        union_reachable: BTreeSet<InodeId>,
        ordered_slots: Vec<OrderedSlot>,
        is_sector_write: Vec<bool>,
        dirty_dirs: Vec<(u64, usize)>,
    },
}

impl PreCrashPlan {
    pub fn total_dirty_ops(&self) -> usize {
        match self {
            Self::Legacy { is_sector_write }
            | Self::PartialReorder {
                is_sector_write, ..
            } => is_sector_write.len(),
        }
    }

    pub fn sample_mask(
        &self,
        policy: TornPolicy,
        root_seed: u64,
        crash_seed: u64,
        sector_size: SectorSize,
    ) -> TornSectorMask {
        match self {
            Self::Legacy { is_sector_write } => {
                TornSectorMask::sample_with_kinds(policy, root_seed, crash_seed, is_sector_write)
            }
            Self::PartialReorder {
                is_sector_write,
                dirty_dirs,
                ..
            } => TornSectorMask::sample_partial_reorder(
                root_seed,
                crash_seed,
                sector_size,
                is_sector_write,
                dirty_dirs,
            ),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct InodeTable {
    pub sector_size: SectorSize,
    pub max_sectors: u32,
    pub retain_pending_dentry_targets: bool,
    pub next_id: u64,
    pub next_dirty_seq: u64,
    pub inodes: BTreeMap<InodeId, Inode>,
}

impl InodeTable {
    pub fn new(
        sector_size: SectorSize,
        max_sectors: u32,
        retain_pending_dentry_targets: bool,
        now_ns: u64,
    ) -> Self {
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
            retain_pending_dentry_targets,
            next_id: 2,
            next_dirty_seq: 1,
            inodes,
        }
    }

    #[inline]
    fn alloc_dirty_seq(&mut self) -> u64 {
        let s = self.next_dirty_seq;
        self.next_dirty_seq = self.next_dirty_seq.saturating_add(1);
        s
    }

    /// Arithmetic sector count across all inodes (in `u64`, zero double-counting of preallocated extents).
    pub fn allocated_sectors(&self) -> u64 {
        self.inodes.values().fold(0u64, |acc, ino| {
            let file_secs = match &ino.kind {
                InodeKind::File(f) => {
                    let union_ext = f.live_prealloc_extents.union(&f.disk.prealloc_extents);
                    let ext_secs = union_ext.len_sectors();
                    let extra_live = f
                        .live_sectors
                        .keys()
                        .filter(|&&k| !union_ext.contains(k))
                        .count() as u64;
                    let extra_disk = f
                        .disk
                        .sectors
                        .keys()
                        .filter(|&&k| !f.live_sectors.contains_key(&k) && !union_ext.contains(k))
                        .count() as u64;
                    ext_secs
                        .saturating_add(extra_live)
                        .saturating_add(extra_disk)
                }
                InodeKind::Dir(_) => 0,
            };
            acc.saturating_add(file_secs)
        })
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

    pub fn pending_dentry_has_ref(&self, target: InodeId) -> bool {
        self.inodes.values().any(|ino| match &ino.kind {
            InodeKind::Dir(d) => d
                .pending_dentry_ops
                .iter()
                .any(|op| op.target_inode() == Some(target)),
            InodeKind::File(_) => false,
        })
    }

    pub fn maybe_reap(&mut self, id: InodeId) {
        if id == ROOT_INODE
            || self.committed_has_ref(id)
            || (self.retain_pending_dentry_targets && self.pending_dentry_has_ref(id))
        {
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

    pub fn newly_needed_sectors(&self, id: InodeId, offset: u64, len: usize) -> io::Result<u64> {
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
        let mut newly_needed = 0u64;
        for s in first_sec..=last_sec {
            if !f.live_sectors.contains_key(&s)
                && !f.disk.sectors.contains_key(&s)
                && !f.live_prealloc_extents.contains(s)
                && !f.disk.prealloc_extents.contains(s)
            {
                newly_needed = newly_needed.saturating_add(1);
            }
        }
        Ok(newly_needed)
    }

    /// Computes uncovered sector count for half-open sector extent `[first_sec, end_sec)` in O(extents + materialized_in_range).
    pub fn newly_needed_for_extent(
        &self,
        id: InodeId,
        first_sec: u64,
        end_sec: u64,
    ) -> io::Result<u64> {
        if first_sec >= end_sec {
            return Ok(0);
        }
        let ino = self
            .inodes
            .get(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))?;
        let InodeKind::File(f) = &ino.kind else {
            return Err(io::Error::new(ErrorKind::IsADirectory, "is a directory"));
        };
        let union_ext = f.live_prealloc_extents.union(&f.disk.prealloc_extents);
        let uncovered = union_ext.uncovered_in_range(first_sec, end_sec);
        if uncovered == 0 {
            return Ok(0);
        }
        let mut mat_uncovered = 0u64;
        for (&s, _) in f.live_sectors.range(first_sec..end_sec) {
            if !union_ext.contains(s) {
                mat_uncovered = mat_uncovered.saturating_add(1);
            }
        }
        for (&s, _) in f.disk.sectors.range(first_sec..end_sec) {
            if !f.live_sectors.contains_key(&s) && !union_ext.contains(s) {
                mat_uncovered = mat_uncovered.saturating_add(1);
            }
        }
        Ok(uncovered.saturating_sub(mat_uncovered))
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
                    write_end,
                    ..
                } => {
                    let start = sector_idx.saturating_mul(sec_bytes);
                    lo = lo.min(start);
                    hi = hi.max(*write_end);
                }
                DirtyOp::MetadataSize { new_size, .. } | DirtyOp::TruncateStep { new_size, .. } => {
                    lo = lo.min(f.disk.size.min(*new_size));
                    hi = hi.max(f.disk.size.max(*new_size));
                }
                DirtyOp::PreallocExtent {
                    start_sec, end_sec, ..
                } => {
                    let start = start_sec.saturating_mul(sec_bytes);
                    let end = end_sec.saturating_mul(sec_bytes);
                    lo = lo.min(start);
                    hi = hi.max(end);
                }
            }
        }
        if lo == u64::MAX {
            Ok(None)
        } else {
            Ok(Some((lo, hi.max(lo.saturating_add(1)))))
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
        origin_op: usize,
    ) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "write offset overflow"))?;
        let sec_bytes = self.sector_size.bytes();
        let used = self.allocated_sectors();
        let newly_needed = self.newly_needed_sectors(id, offset, data.len())?;
        if used.saturating_add(newly_needed) > u64::from(self.max_sectors) {
            return Err(io::Error::new(
                ErrorKind::StorageFull,
                "max_sectors capacity exceeded",
            ));
        }

        let next_seq = &mut self.next_dirty_seq;
        let ino = self
            .inodes
            .get_mut(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))?;
        let InodeKind::File(f) = &mut ino.kind else {
            return Err(io::Error::new(ErrorKind::IsADirectory, "is a directory"));
        };

        let mut done = 0usize;
        let mut sub_idx = 0u32;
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
            let snapshot: Arc<[u8]> = Arc::from(owned);
            *entry = Arc::clone(&snapshot);
            let seq = *next_seq;
            *next_seq = next_seq.saturating_add(1);
            f.dirty_queue.ops.push(DirtyOp::SectorWrite {
                seq,
                origin_op,
                sub_idx,
                sector_idx: sec_idx,
                sector: snapshot,
                write_end: pos + chunk as u64,
            });
            sub_idx += 1;
            done += chunk;
        }
        f.live_size = f.live_size.max(end);
        f.mtime_ns = now_ns;
        Ok(data.len())
    }

    pub fn set_file_len(
        &mut self,
        id: InodeId,
        size: u64,
        now_ns: u64,
        origin_op: usize,
        sub_idx: u32,
    ) -> io::Result<()> {
        let sec_bytes = self.sector_size.bytes() as u64;
        let seq = self.alloc_dirty_seq();
        let ino = self
            .inodes
            .get_mut(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))?;
        let InodeKind::File(f) = &mut ino.kind else {
            return Err(io::Error::new(ErrorKind::IsADirectory, "is a directory"));
        };
        if size < f.live_size {
            f.live_prealloc_extents.trim_above(size.div_ceil(sec_bytes));
        }
        trim_sectors_to_size(&mut f.live_sectors, size, sec_bytes);
        f.live_size = size;
        f.dirty_queue.ops.push(DirtyOp::MetadataSize {
            seq,
            origin_op,
            sub_idx,
            new_size: size,
        });
        f.mtime_ns = now_ns;
        Ok(())
    }

    /// Multi-step non-atomic `ftruncate` emitting at most 3 dirty ops (O(1) time/memory even on `u64::MAX` sparse files).
    pub fn ftruncate_file(
        &mut self,
        id: InodeId,
        size: u64,
        now_ns: u64,
        origin_op: usize,
    ) -> io::Result<()> {
        let sec_bytes = self.sector_size.bytes() as u64;
        let next_seq = &mut self.next_dirty_seq;
        let ino = self
            .inodes
            .get_mut(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))?;
        let InodeKind::File(f) = &mut ino.kind else {
            return Err(io::Error::new(ErrorKind::IsADirectory, "is a directory"));
        };
        let old_size = f.live_size;
        if size == old_size {
            f.mtime_ns = now_ns;
            return Ok(());
        }

        let mut sub_idx = 0u32;
        if size > old_size {
            // Growth: zero tail of partial boundary sector (write_end = old_size <= min(old, new)).
            if old_size % sec_bytes != 0 {
                let tail_idx = old_size / sec_bytes;
                let tail_off = (old_size % sec_bytes) as usize;
                if let Some(sec) = f.live_sectors.get_mut(&tail_idx) {
                    let mut owned = sec.to_vec();
                    owned[tail_off..].fill(0);
                    let snap: Arc<[u8]> = Arc::from(owned);
                    *sec = Arc::clone(&snap);
                    let seq = *next_seq;
                    *next_seq = next_seq.saturating_add(1);
                    f.dirty_queue.ops.push(DirtyOp::SectorWrite {
                        seq,
                        origin_op,
                        sub_idx,
                        sector_idx: tail_idx,
                        sector: snap,
                        write_end: old_size,
                    });
                    sub_idx += 1;
                }
            }
            if size - old_size > sec_bytes {
                let mid = (old_size / sec_bytes + 1) * sec_bytes;
                let seq = *next_seq;
                *next_seq = next_seq.saturating_add(1);
                f.dirty_queue.ops.push(DirtyOp::TruncateStep {
                    seq,
                    origin_op,
                    sub_idx,
                    new_size: mid,
                    is_shrink: false,
                });
                sub_idx += 1;
            }
            let seq = *next_seq;
            *next_seq = next_seq.saturating_add(1);
            f.dirty_queue.ops.push(DirtyOp::MetadataSize {
                seq,
                origin_op,
                sub_idx,
                new_size: size,
            });
            f.live_size = size;
            f.mtime_ns = now_ns;
        } else {
            // Shrink: trim live sectors and prealloc extents, emit zero-trimmed tail (write_end = size <= min(old, new)).
            f.live_prealloc_extents.trim_above(size.div_ceil(sec_bytes));
            trim_sectors_to_size(&mut f.live_sectors, size, sec_bytes);
            if size % sec_bytes != 0 {
                let tail_idx = size / sec_bytes;
                if let Some(sec) = f.live_sectors.get(&tail_idx) {
                    let seq = *next_seq;
                    *next_seq = next_seq.saturating_add(1);
                    f.dirty_queue.ops.push(DirtyOp::SectorWrite {
                        seq,
                        origin_op,
                        sub_idx,
                        sector_idx: tail_idx,
                        sector: Arc::clone(sec),
                        write_end: size,
                    });
                    sub_idx += 1;
                }
            }
            if old_size - size > sec_bytes {
                let mid = (size / sec_bytes + 1) * sec_bytes;
                let seq = *next_seq;
                *next_seq = next_seq.saturating_add(1);
                f.dirty_queue.ops.push(DirtyOp::TruncateStep {
                    seq,
                    origin_op,
                    sub_idx,
                    new_size: mid,
                    is_shrink: true,
                });
                sub_idx += 1;
            }
            let seq = *next_seq;
            *next_seq = next_seq.saturating_add(1);
            f.dirty_queue.ops.push(DirtyOp::MetadataSize {
                seq,
                origin_op,
                sub_idx,
                new_size: size,
            });
            f.live_size = size;
            f.mtime_ns = now_ns;
        }
        Ok(())
    }

    /// O(1)-op coalesced-extent preallocation without eager zero-sector materialization.
    #[allow(clippy::too_many_arguments)]
    pub fn fallocate_file(
        &mut self,
        id: InodeId,
        mode: FallocateMode,
        first_sec: u64,
        end_sec: u64,
        byte_end: u64,
        now_ns: u64,
        origin_op: usize,
    ) -> io::Result<()> {
        let next_seq = &mut self.next_dirty_seq;
        let ino = self
            .inodes
            .get_mut(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))?;
        let InodeKind::File(f) = &mut ino.kind else {
            return Err(io::Error::new(ErrorKind::IsADirectory, "is a directory"));
        };

        f.live_prealloc_extents.insert(first_sec, end_sec);
        let seq = *next_seq;
        *next_seq = next_seq.saturating_add(1);
        f.dirty_queue.ops.push(DirtyOp::PreallocExtent {
            seq,
            origin_op,
            sub_idx: 0,
            start_sec: first_sec,
            end_sec,
        });

        if mode == FallocateMode::Allocate && byte_end > f.live_size {
            f.live_size = byte_end;
            let seq_sz = *next_seq;
            *next_seq = next_seq.saturating_add(1);
            f.dirty_queue.ops.push(DirtyOp::MetadataSize {
                seq: seq_sz,
                origin_op,
                sub_idx: 1,
                new_size: byte_end,
            });
        }
        f.mtime_ns = now_ns;
        Ok(())
    }

    pub fn sync_data_file(&mut self, id: InodeId, origin_op: usize) -> io::Result<()> {
        let sec_bytes = self.sector_size.bytes();
        let next_seq = &mut self.next_dirty_seq;
        let ino = self
            .inodes
            .get_mut(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))?;
        let InodeKind::File(f) = &mut ino.kind else {
            return Err(io::Error::new(ErrorKind::IsADirectory, "is a directory"));
        };
        if f.live_size >= f.disk.size {
            f.disk.sectors = f.live_sectors.clone();
            f.disk.prealloc_extents = f.live_prealloc_extents.clone();
        } else {
            let full_secs = f.live_size / sec_bytes as u64;
            let tail_off = (f.live_size % sec_bytes as u64) as usize;
            f.disk.sectors.retain(|&idx, _| idx >= full_secs);
            for (&idx, sec) in f.live_sectors.range(..full_secs) {
                f.disk.sectors.insert(idx, Arc::clone(sec));
            }
            if tail_off > 0
                && (f.disk.sectors.contains_key(&full_secs)
                    || f.live_sectors.contains_key(&full_secs))
            {
                let mut merged = f
                    .disk
                    .sectors
                    .get(&full_secs)
                    .map(|s| s.to_vec())
                    .unwrap_or_else(|| vec![0u8; sec_bytes]);
                if let Some(live_tail) = f.live_sectors.get(&full_secs) {
                    merged[..tail_off].copy_from_slice(&live_tail[..tail_off]);
                } else {
                    merged[..tail_off].fill(0);
                }
                f.disk.sectors.insert(full_secs, Arc::from(merged));
            }
            f.disk.prealloc_extents = f.disk.prealloc_extents.union(&f.live_prealloc_extents);
        }
        f.dirty_queue.ops.clear();
        if f.live_size != f.disk.size {
            let seq = *next_seq;
            *next_seq = next_seq.saturating_add(1);
            f.dirty_queue.ops.push(DirtyOp::MetadataSize {
                seq,
                origin_op,
                sub_idx: 0,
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
        f.disk.prealloc_extents = f.live_prealloc_extents.clone();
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
            InodeKind::Dir(d) => {
                let mut refs: Vec<InodeId> = d.committed_entries.values().copied().collect();
                for op in &d.pending_dentry_ops {
                    if let Some(target) = op.target_inode() {
                        refs.push(target);
                    }
                }
                refs
            }
            InodeKind::File(_) => {
                return Err(io::Error::new(ErrorKind::NotADirectory, "not a directory"));
            }
        };
        if let InodeKind::Dir(d) = &mut self.inodes.get_mut(&id).unwrap().kind {
            d.committed_entries = d.live_entries.clone();
            d.unflushed.count = 0;
            d.pending_dentry_ops.clear();
        }
        for old_id in prev_refs {
            self.maybe_reap(old_id);
        }
        Ok(())
    }

    /// Builds the pre-crash index plan once per pre-crash state.
    pub fn build_pre_crash_plan(&self, policy: TornPolicy) -> PreCrashPlan {
        if policy != TornPolicy::PartialSectorReorder {
            return PreCrashPlan::Legacy {
                is_sector_write: self.surviving_dirty_op_kinds(),
            };
        }
        let union_reachable = self.union_reachable_inodes();
        let mut ordered_slots = Vec::new();
        let mut dirty_dirs = Vec::new();
        for &id in &union_reachable {
            let Some(ino) = self.inodes.get(&id) else {
                continue;
            };
            match &ino.kind {
                InodeKind::File(f) => {
                    for (op_idx, op) in f.dirty_queue.ops.iter().enumerate() {
                        ordered_slots.push(OrderedSlot {
                            inode_id: id,
                            op_idx,
                            seq: op.seq(),
                            origin_key: op.origin_key(),
                            is_sector_write: op.is_sector_write(),
                        });
                    }
                }
                InodeKind::Dir(d) => {
                    if !d.pending_dentry_ops.is_empty() {
                        dirty_dirs.push((id.0, d.pending_dentry_ops.len()));
                    }
                }
            }
        }
        ordered_slots.sort_by_key(|s| (s.seq, s.inode_id, s.op_idx));
        let is_sector_write = ordered_slots.iter().map(|s| s.is_sector_write).collect();
        PreCrashPlan::PartialReorder {
            union_reachable,
            ordered_slots,
            is_sector_write,
            dirty_dirs,
        }
    }

    /// Computes which inodes survive dentry rollback (legacy v0.1 order) and counts their pending dirty ops.
    pub fn surviving_dirty_op_kinds(&self) -> Vec<bool> {
        let reachable = self.committed_reachable_inodes();
        let mut out = Vec::new();
        for (id, ino) in &self.inodes {
            if !reachable.contains(id) {
                continue;
            }
            if let InodeKind::File(f) = &ino.kind {
                for op in &f.dirty_queue.ops {
                    out.push(op.is_sector_write());
                }
            }
        }
        out
    }

    pub fn surviving_dirty_origins_for_policy(
        &self,
        policy: TornPolicy,
    ) -> Vec<((usize, u32), bool)> {
        if policy == TornPolicy::PartialSectorReorder {
            if let PreCrashPlan::PartialReorder { ordered_slots, .. } =
                self.build_pre_crash_plan(policy)
            {
                return ordered_slots
                    .into_iter()
                    .map(|s| (s.origin_key, s.is_sector_write))
                    .collect();
            }
        }
        let reachable = self.committed_reachable_inodes();
        let mut out = Vec::new();
        for (id, ino) in &self.inodes {
            if !reachable.contains(id) {
                continue;
            }
            if let InodeKind::File(f) = &ino.kind {
                for op in &f.dirty_queue.ops {
                    out.push((op.origin_key(), op.is_sector_write()));
                }
            }
        }
        out
    }

    pub fn surviving_dentry_origins(&self) -> Vec<(u64, Vec<DentryOriginKey>)> {
        let union_reachable = self.union_reachable_inodes();
        let mut out = Vec::new();
        for &id in &union_reachable {
            if let Some(ino) = self.inodes.get(&id) {
                if let InodeKind::Dir(d) = &ino.kind {
                    if !d.pending_dentry_ops.is_empty() {
                        let keys = d
                            .pending_dentry_ops
                            .iter()
                            .map(DirtyDentryOp::origin_key)
                            .collect();
                        out.push((id.0, keys));
                    }
                }
            }
        }
        out
    }

    pub fn all_dirty_origins(&self) -> BTreeSet<(usize, u32)> {
        let mut out = BTreeSet::new();
        for ino in self.inodes.values() {
            if let InodeKind::File(f) = &ino.kind {
                for op in &f.dirty_queue.ops {
                    out.insert(op.origin_key());
                }
            }
        }
        out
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

    fn union_reachable_inodes(&self) -> BTreeSet<InodeId> {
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
                    for op in &d.pending_dentry_ops {
                        if let Some(target) = op.target_inode() {
                            stack.push(target);
                        }
                    }
                }
            }
        }
        seen
    }

    /// Materializes a post-power-cut `InodeTable` using a precomputed [`PreCrashPlan`] and [`TornSectorMask`].
    pub fn materialize_with_plan(
        &self,
        plan: &PreCrashPlan,
        mask: &TornSectorMask,
    ) -> (Self, usize, usize) {
        match plan {
            PreCrashPlan::Legacy { .. } => self.materialize_crash(mask),
            PreCrashPlan::PartialReorder {
                union_reachable,
                ordered_slots,
                ..
            } => self.materialize_crash_partial_reorder(union_reachable, ordered_slots, mask),
        }
    }

    /// Legacy v0.1 `(InodeId, per-file queue)` crash materialization for the 3 v0.1 policies.
    pub fn materialize_crash(&self, mask: &TornSectorMask) -> (Self, usize, usize) {
        let mut reverted_dentries = 0usize;
        for ino in self.inodes.values() {
            if let InodeKind::Dir(d) = &ino.kind {
                reverted_dentries += d.unflushed.count;
            }
        }

        let reachable = self.committed_reachable_inodes();
        let mut file_nlinks: BTreeMap<InodeId, u32> = BTreeMap::new();
        let mut dir_subdirs: BTreeMap<InodeId, u32> = BTreeMap::new();
        for &id in &reachable {
            if let Some(ino) = self.inodes.get(&id) {
                if let InodeKind::Dir(d) = &ino.kind {
                    let mut subdirs = 0u32;
                    for &child in d.committed_entries.values() {
                        if let Some(child_ino) = self.inodes.get(&child) {
                            match child_ino.kind {
                                InodeKind::Dir(_) => subdirs = subdirs.saturating_add(1),
                                InodeKind::File(_) => {
                                    *file_nlinks.entry(child).or_insert(0) += 1;
                                }
                            }
                        }
                    }
                    dir_subdirs.insert(id, subdirs);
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
            let (nlink, kind) = match &src_ino.kind {
                InodeKind::Dir(d) => {
                    let base = if id == ROOT_INODE { 2 } else { 1 };
                    let nl = base + dir_subdirs.get(&id).copied().unwrap_or(0);
                    (
                        nl,
                        InodeKind::Dir(DirInode {
                            committed_entries: d.committed_entries.clone(),
                            live_entries: d.committed_entries.clone(),
                            unflushed: UnflushedDentries { count: 0 },
                            pending_dentry_ops: Vec::new(),
                            mtime_ns: d.mtime_ns,
                        }),
                    )
                }
                InodeKind::File(f) => {
                    let nl = file_nlinks.get(&id).copied().unwrap_or(1);
                    let mut sectors = f.disk.sectors.clone();
                    let mut prealloc_extents = f.disk.prealloc_extents.clone();
                    let mut size = f.disk.size;
                    let mut meta_barrier_intact = true;
                    let mut last_landed_sector: Option<u64> = None;
                    for op in &f.dirty_queue.ops {
                        let idx = global_idx;
                        global_idx += 1;
                        match op {
                            DirtyOp::MetadataSize { new_size, .. } => {
                                if !meta_barrier_intact || !mask.is_landed(idx) {
                                    meta_barrier_intact = false;
                                    continue;
                                }
                                landed_ops += 1;
                                if *new_size < size {
                                    prealloc_extents
                                        .trim_above(new_size.div_ceil(sec_bytes as u64));
                                }
                                size = *new_size;
                                trim_sectors_to_size(&mut sectors, size, sec_bytes as u64);
                            }
                            DirtyOp::TruncateStep {
                                new_size,
                                is_shrink,
                                ..
                            } => {
                                if !meta_barrier_intact || !mask.is_landed(idx) {
                                    meta_barrier_intact = false;
                                    continue;
                                }
                                landed_ops += 1;
                                if *is_shrink || *new_size < size {
                                    prealloc_extents
                                        .trim_above(new_size.div_ceil(sec_bytes as u64));
                                }
                                size = *new_size;
                                trim_sectors_to_size(&mut sectors, size, sec_bytes as u64);
                            }
                            DirtyOp::PreallocExtent {
                                start_sec, end_sec, ..
                            } => {
                                if !meta_barrier_intact || !mask.is_landed(idx) {
                                    continue;
                                }
                                landed_ops += 1;
                                prealloc_extents.insert(*start_sec, *end_sec);
                            }
                            DirtyOp::SectorWrite {
                                sector_idx,
                                sector,
                                write_end,
                                ..
                            } => {
                                if !meta_barrier_intact || !mask.is_landed(idx) {
                                    continue;
                                }
                                landed_ops += 1;
                                sectors.insert(*sector_idx, Arc::clone(sector));
                                size = size.max(*write_end);
                                last_landed_sector = Some(*sector_idx);
                            }
                        }
                        if let Some((corrupt_idx, xor_mask)) = mask.corrupt_tail() {
                            if corrupt_idx == idx {
                                if let Some(sec_idx) = last_landed_sector.take() {
                                    if let Some(sec_arc) = sectors.get_mut(&sec_idx) {
                                        let mut corrupted = sec_arc.to_vec();
                                        for b in &mut corrupted {
                                            *b ^= xor_mask;
                                        }
                                        *sec_arc = Arc::from(corrupted);
                                    }
                                }
                            }
                        }
                    }
                    trim_sectors_to_size(&mut sectors, size, sec_bytes as u64);
                    (
                        nl,
                        InodeKind::File(FileInode {
                            disk: BlockDisk {
                                sectors: sectors.clone(),
                                prealloc_extents: prealloc_extents.clone(),
                                size,
                            },
                            live_sectors: sectors,
                            live_prealloc_extents: prealloc_extents,
                            live_size: size,
                            dirty_queue: DirtyWriteQueue::default(),
                            mtime_ns: f.mtime_ns,
                        }),
                    )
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
                retain_pending_dentry_targets: self.retain_pending_dentry_targets,
                next_id: self.next_id,
                next_dirty_seq: self.next_dirty_seq,
                inodes: post_inodes,
            },
            reverted_dentries,
            landed_ops,
        )
    }

    /// Mask-resident [`TornPolicy::PartialSectorReorder`] crash materialization (zero seed reads).
    fn materialize_crash_partial_reorder(
        &self,
        union_reachable: &BTreeSet<InodeId>,
        ordered_slots: &[OrderedSlot],
        mask: &TornSectorMask,
    ) -> (Self, usize, usize) {
        // Step 1: Materialize per-directory entry maps from committed_entries + prefix k_dir of pending_dentry_ops.
        let mut mat_dir_entries: BTreeMap<InodeId, BTreeMap<String, InodeId>> = BTreeMap::new();
        let mut reverted_dentries = 0usize;
        for (&id, ino) in &self.inodes {
            if let InodeKind::Dir(d) = &ino.kind {
                if union_reachable.contains(&id) {
                    let k = mask.dir_dentry_prefix(id.0).min(d.pending_dentry_ops.len());
                    let mut entries = d.committed_entries.clone();
                    for op in &d.pending_dentry_ops[..k] {
                        match op {
                            DirtyDentryOp::CreateEntry { name, target, .. } => {
                                entries.insert(name.clone(), *target);
                            }
                            DirtyDentryOp::UnlinkEntry { name, .. } => {
                                entries.remove(name);
                            }
                            DirtyDentryOp::AtomicRename {
                                from, to, target, ..
                            } => {
                                entries.remove(from);
                                entries.insert(to.clone(), *target);
                            }
                        }
                    }
                    reverted_dentries += d.pending_dentry_ops.len().saturating_sub(k);
                    mat_dir_entries.insert(id, entries);
                } else {
                    reverted_dentries += d.unflushed.count;
                }
            }
        }

        // Step 2: Compute post-crash reachable inodes via DFS from ROOT_INODE over materialized entries.
        let mut reachable = BTreeSet::new();
        let mut stack = vec![ROOT_INODE];
        while let Some(id) = stack.pop() {
            if !self.inodes.contains_key(&id) || !reachable.insert(id) {
                continue;
            }
            if let Some(entries) = mat_dir_entries.get(&id) {
                for &child in entries.values() {
                    if self.inodes.contains_key(&child) {
                        stack.push(child);
                    }
                }
            }
        }

        // Compute exact post-crash nlink for all reachable files and directories.
        let mut file_nlinks: BTreeMap<InodeId, u32> = BTreeMap::new();
        let mut dir_subdirs: BTreeMap<InodeId, u32> = BTreeMap::new();
        for &id in &reachable {
            if let Some(entries) = mat_dir_entries.get(&id) {
                let mut subdirs = 0u32;
                for &child in entries.values() {
                    if let Some(child_ino) = self.inodes.get(&child) {
                        match child_ino.kind {
                            InodeKind::Dir(_) => subdirs = subdirs.saturating_add(1),
                            InodeKind::File(_) => {
                                *file_nlinks.entry(child).or_insert(0) += 1;
                            }
                        }
                    }
                }
                dir_subdirs.insert(id, subdirs);
            }
        }

        // Step 3: Walk ordered_slots in fixed global index order with per-inode metadata size barrier (F5).
        struct FileWorkState {
            sectors: SectorMap,
            prealloc_extents: ExtentSet,
            size: u64,
            meta_barrier_intact: bool,
            last_landed_sector: Option<u64>,
            mtime_ns: u64,
        }

        let mut file_states: BTreeMap<InodeId, FileWorkState> = BTreeMap::new();
        for &id in &reachable {
            if let Some(ino) = self.inodes.get(&id) {
                if let InodeKind::File(f) = &ino.kind {
                    file_states.insert(
                        id,
                        FileWorkState {
                            sectors: f.disk.sectors.clone(),
                            prealloc_extents: f.disk.prealloc_extents.clone(),
                            size: f.disk.size,
                            meta_barrier_intact: true,
                            last_landed_sector: None,
                            mtime_ns: f.mtime_ns,
                        },
                    );
                }
            }
        }

        let sec_bytes = self.sector_size.bytes();
        let mut landed_ops = 0usize;
        for (slot_idx, slot) in ordered_slots.iter().enumerate() {
            let Some(st) = file_states.get_mut(&slot.inode_id) else {
                continue;
            };
            let Some(InodeKind::File(src_file)) = self.inodes.get(&slot.inode_id).map(|i| &i.kind)
            else {
                continue;
            };
            let op = &src_file.dirty_queue.ops[slot.op_idx];
            match op {
                DirtyOp::MetadataSize { new_size, .. } => {
                    if !st.meta_barrier_intact || !mask.is_landed(slot_idx) {
                        st.meta_barrier_intact = false;
                        continue;
                    }
                    landed_ops += 1;
                    if *new_size < st.size {
                        st.prealloc_extents
                            .trim_above(new_size.div_ceil(sec_bytes as u64));
                    }
                    st.size = *new_size;
                    trim_sectors_to_size(&mut st.sectors, st.size, sec_bytes as u64);
                }
                DirtyOp::TruncateStep {
                    new_size,
                    is_shrink,
                    ..
                } => {
                    if !st.meta_barrier_intact || !mask.is_landed(slot_idx) {
                        st.meta_barrier_intact = false;
                        continue;
                    }
                    landed_ops += 1;
                    if *is_shrink || *new_size < st.size {
                        st.prealloc_extents
                            .trim_above(new_size.div_ceil(sec_bytes as u64));
                    }
                    st.size = *new_size;
                    trim_sectors_to_size(&mut st.sectors, st.size, sec_bytes as u64);
                }
                DirtyOp::PreallocExtent {
                    start_sec, end_sec, ..
                } => {
                    if !st.meta_barrier_intact || !mask.is_landed(slot_idx) {
                        continue;
                    }
                    landed_ops += 1;
                    st.prealloc_extents.insert(*start_sec, *end_sec);
                }
                DirtyOp::SectorWrite {
                    sector_idx,
                    sector,
                    write_end,
                    ..
                } => {
                    if !st.meta_barrier_intact || !mask.is_landed(slot_idx) {
                        continue;
                    }
                    landed_ops += 1;
                    let new_sec = if let Some(split_u16) = mask.partial_split(slot_idx) {
                        let split = usize::from(split_u16);
                        if split >= 1 && split < sec_bytes {
                            let mut merged = st
                                .sectors
                                .get(sector_idx)
                                .map(|old| old.to_vec())
                                .unwrap_or_else(|| vec![0u8; sec_bytes]);
                            merged[..split].copy_from_slice(&sector[..split]);
                            Arc::from(merged)
                        } else {
                            Arc::clone(sector)
                        }
                    } else {
                        Arc::clone(sector)
                    };
                    st.sectors.insert(*sector_idx, new_sec);
                    st.size = st.size.max(*write_end);
                    st.last_landed_sector = Some(*sector_idx);
                }
            }
            if let Some((corrupt_idx, xor_mask)) = mask.corrupt_tail() {
                if corrupt_idx == slot_idx {
                    if let Some(sec_idx) = st.last_landed_sector.take() {
                        if let Some(sec_arc) = st.sectors.get_mut(&sec_idx) {
                            let mut corrupted = sec_arc.to_vec();
                            for b in &mut corrupted {
                                *b ^= xor_mask;
                            }
                            *sec_arc = Arc::from(corrupted);
                        }
                    }
                }
            }
        }

        let mut post_inodes = BTreeMap::new();
        for &id in &reachable {
            let Some(src_ino) = self.inodes.get(&id) else {
                continue;
            };
            let (nlink, kind) = match &src_ino.kind {
                InodeKind::Dir(d) => {
                    let base = if id == ROOT_INODE { 2 } else { 1 };
                    let nl = base + dir_subdirs.get(&id).copied().unwrap_or(0);
                    let entries = mat_dir_entries.remove(&id).unwrap_or_default();
                    (
                        nl,
                        InodeKind::Dir(DirInode {
                            committed_entries: entries.clone(),
                            live_entries: entries,
                            unflushed: UnflushedDentries { count: 0 },
                            pending_dentry_ops: Vec::new(),
                            mtime_ns: d.mtime_ns,
                        }),
                    )
                }
                InodeKind::File(_) => {
                    let nl = file_nlinks.get(&id).copied().unwrap_or(1);
                    let mut st = file_states.remove(&id).unwrap();
                    trim_sectors_to_size(&mut st.sectors, st.size, sec_bytes as u64);
                    (
                        nl,
                        InodeKind::File(FileInode {
                            disk: BlockDisk {
                                sectors: st.sectors.clone(),
                                prealloc_extents: st.prealloc_extents.clone(),
                                size: st.size,
                            },
                            live_sectors: st.sectors,
                            live_prealloc_extents: st.prealloc_extents,
                            live_size: st.size,
                            dirty_queue: DirtyWriteQueue::default(),
                            mtime_ns: st.mtime_ns,
                        }),
                    )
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
                retain_pending_dentry_targets: self.retain_pending_dentry_targets,
                next_id: self.next_id,
                next_dirty_seq: self.next_dirty_seq,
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
