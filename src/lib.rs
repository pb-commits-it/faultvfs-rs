#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

mod fault;
mod ftrace;
mod geometry;
mod json_util;
mod metrics;
mod shrink;
mod storage;
mod trace;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, ErrorKind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::fault::{normalize_rule_path, WriteFaultAction};
pub use crate::fault::{FaultRule, FaultSchedule};
pub use crate::ftrace::{
    replay_ftrace_file, replay_ftrace_jsonl, FtraceDocument, MinimizedMeta, ReplayLimits,
    ReplayOutcome, MAX_FTRACE_FILE_BYTES, MAX_FTRACE_LINE_BYTES,
};
use crate::geometry::{canonicalize_path, split_parent};
pub use crate::geometry::{SectorSize, SplitMix64, TornPolicy, TornSectorMask};
pub use crate::metrics::{CampaignCollector, CrashCampaignSummary, WriteBarrierViolationClass};
pub use crate::shrink::{
    shrink_failing_trace, try_shrink_failing_trace, ExplorationFailure, MinimizedFailure,
    ParallelConfig, SimRunner, SweepStats, MAX_PARALLEL_WORKERS,
};
use crate::storage::{
    DentryOriginKey, DirInode, DirtyDentryOp, DirtyOp, FileInode, InodeId, InodeKind, InodeTable,
    PreCrashPlan, ROOT_INODE,
};
pub use crate::trace::{
    crc32c, crc32c_append, Error, OpKind, OpRecord, OpTrace, MAX_TRACE_RECORDS,
};

/// Preallocation mode for [`SimFs::fallocate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum FallocateMode {
    /// Preallocates extent space and extends logical file size to `offset + len` if larger.
    Allocate,
    /// Preallocates extent space without modifying logical file size (`FALLOC_FL_KEEP_SIZE`).
    KeepSize,
}

/// Summary receipt returned by [`SimFs::crash_fork`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CrashReceipt {
    pub crash_seed: u64,
    pub mask: TornSectorMask,
    pub landed_sector_ops: usize,
    pub total_dirty_sector_ops: usize,
    pub reverted_dentries: usize,
}

/// Configuration for [`SimFs`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SimConfig {
    pub sector_size: SectorSize,
    pub max_sectors: u32,
    pub torn_policy: TornPolicy,
    /// Reverts un-`fsync`ed link/unlink/rename dentries on crash when `true`.
    pub require_parent_dir_sync: bool,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            sector_size: SectorSize::B4096,
            max_sectors: 16_384,
            torn_policy: TornPolicy::AtomicSectorSubset,
            require_parent_dir_sync: true,
        }
    }
}

/// Atomic monotonic nanosecond clock with zero host-OS clock syscalls.
#[derive(Debug)]
pub struct SimClock {
    ns: AtomicU64,
    external_deltas: Option<Mutex<Vec<u64>>>,
}

impl Clone for SimClock {
    fn clone(&self) -> Self {
        match &self.external_deltas {
            Some(_) => Self::new_traced(self.now_ns()),
            None => Self::new(self.now_ns()),
        }
    }
}

impl SimClock {
    /// Creates a standalone monotonic clock starting at `epoch_ns`.
    pub const fn new(epoch_ns: u64) -> Self {
        Self {
            ns: AtomicU64::new(epoch_ns),
            external_deltas: None,
        }
    }

    pub(crate) fn new_traced(epoch_ns: u64) -> Self {
        Self {
            ns: AtomicU64::new(epoch_ns),
            external_deltas: Some(Mutex::new(Vec::new())),
        }
    }

    /// Reads the current simulated timestamp in nanoseconds.
    #[inline]
    pub fn now_ns(&self) -> u64 {
        self.ns.load(Ordering::SeqCst)
    }

    /// Advances the clock by `delta_ns` (saturating at `u64::MAX`) and returns the new timestamp.
    #[inline]
    pub fn advance_ns(&self, delta_ns: u64) -> u64 {
        let next = self.tick_internal_ns(delta_ns);
        if let Some(log) = &self.external_deltas {
            if let Ok(mut guard) = log.lock() {
                guard.push(delta_ns);
            }
        }
        next
    }

    #[inline]
    pub(crate) fn tick_internal_ns(&self, delta_ns: u64) -> u64 {
        let mut cur = self.ns.load(Ordering::SeqCst);
        loop {
            let next = cur.saturating_add(delta_ns);
            match self
                .ns
                .compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    pub(crate) fn drain_external_deltas(&self) -> Vec<u64> {
        let Some(log) = &self.external_deltas else {
            return Vec::new();
        };
        match log.lock() {
            Ok(mut guard) if !guard.is_empty() => std::mem::take(&mut *guard),
            _ => Vec::new(),
        }
    }

    pub(crate) fn peek_external_deltas(&self) -> Vec<u64> {
        let Some(log) = &self.external_deltas else {
            return Vec::new();
        };
        match log.lock() {
            Ok(guard) => guard.clone(),
            Err(_) => Vec::new(),
        }
    }
}

/// File open flags for [`SimFs::open`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OpenOpts {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub create_new: bool,
    pub truncate: bool,
    pub append: bool,
}

impl OpenOpts {
    pub const fn new() -> Self {
        Self {
            read: false,
            write: false,
            create: false,
            create_new: false,
            truncate: false,
            append: false,
        }
    }
    pub const fn read_only() -> Self {
        Self::new().read(true)
    }
    pub const fn write_create() -> Self {
        Self::new().write(true).create(true)
    }
    pub const fn read_write_create() -> Self {
        Self::new().read(true).write(true).create(true)
    }
    pub const fn read(mut self, v: bool) -> Self {
        self.read = v;
        self
    }
    pub const fn write(mut self, v: bool) -> Self {
        self.write = v;
        self
    }
    pub const fn create(mut self, v: bool) -> Self {
        self.create = v;
        self
    }
    pub const fn create_new(mut self, v: bool) -> Self {
        self.create_new = v;
        self
    }
    pub const fn truncate(mut self, v: bool) -> Self {
        self.truncate = v;
        self
    }
    pub const fn append(mut self, v: bool) -> Self {
        self.append = v;
        self
    }

    pub(crate) const fn to_bits(self) -> u64 {
        (self.read as u64)
            | ((self.write as u64) << 1)
            | ((self.create as u64) << 2)
            | ((self.create_new as u64) << 3)
            | ((self.truncate as u64) << 4)
            | ((self.append as u64) << 5)
    }

    pub(crate) const fn from_bits(bits: u64) -> Option<Self> {
        if (bits & !0b11_1111) != 0 {
            return None;
        }
        Some(Self {
            read: (bits & 1) != 0,
            write: (bits & 2) != 0,
            create: (bits & 4) != 0,
            create_new: (bits & 8) != 0,
            truncate: (bits & 16) != 0,
            append: (bits & 32) != 0,
        })
    }
}

/// Simulated open file descriptor handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FileId(pub u32);

/// Simulated open directory descriptor handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DirId(pub u32);

#[derive(Clone, Debug)]
struct OpenFile {
    inode: InodeId,
    opts: OpenOpts,
    canon_path: Option<String>,
}

/// Deterministic in-memory block, page-cache, and dentry virtual filesystem.
#[derive(Clone, Debug)]
pub struct SimFs {
    cfg: SimConfig,
    root_seed: u64,
    clock: SimClock,
    table: InodeTable,
    schedule: FaultSchedule,
    records: Vec<OpRecord>,
    current_op_idx: Option<usize>,
    next_fd: u32,
    files: BTreeMap<FileId, OpenFile>,
    dirs: BTreeMap<DirId, InodeId>,
}

impl SimFs {
    /// Creates an empty deterministic filesystem with `/` initialized.
    pub fn new(cfg: SimConfig, seed: u64) -> Self {
        Self::new_untraced(cfg, seed)
    }

    pub(crate) fn new_untraced(cfg: SimConfig, seed: u64) -> Self {
        let clock = SimClock::new_traced(1_000_000_000);
        let now = clock.now_ns();
        let retain_pending = matches!(cfg.torn_policy, TornPolicy::PartialSectorReorder);
        let table = InodeTable::new(cfg.sector_size, cfg.max_sectors, retain_pending, now);
        Self {
            cfg,
            root_seed: seed,
            clock,
            table,
            schedule: FaultSchedule::new(),
            records: Vec::new(),
            current_op_idx: None,
            next_fd: 1,
            files: BTreeMap::new(),
            dirs: BTreeMap::new(),
        }
    }

    pub fn config(&self) -> &SimConfig {
        &self.cfg
    }

    pub fn root_seed(&self) -> u64 {
        self.root_seed
    }

    pub fn clock(&self) -> &SimClock {
        &self.clock
    }

    fn flush_external_clock_ops(&mut self) {
        for delta_ns in self.clock.drain_external_deltas() {
            self.records.push(OpRecord {
                kind: OpKind::AdvanceClock { delta_ns },
                expected_ok: true,
            });
        }
    }

    #[inline]
    fn active_op_idx(&self) -> usize {
        self.current_op_idx.unwrap_or(self.records.len())
    }

    pub(crate) fn set_current_op_idx(&mut self, idx: usize) {
        self.current_op_idx = Some(idx);
    }

    /// Replaces the active deterministic [`FaultSchedule`] and records it in the op trace.
    pub fn set_schedule(&mut self, schedule: FaultSchedule) {
        self.flush_external_clock_ops();
        self.records.push(OpRecord {
            kind: OpKind::SetSchedule {
                schedule: schedule.clone(),
            },
            expected_ok: true,
        });
        self.schedule = schedule;
    }

    /// Returns a structured snapshot of the recorded operation trace (including `SimClock::advance_ns` calls).
    pub fn trace(&self) -> OpTrace {
        let mut recs = self.records.clone();
        for delta_ns in self.clock.peek_external_deltas() {
            recs.push(OpRecord {
                kind: OpKind::AdvanceClock { delta_ns },
                expected_ok: true,
            });
        }
        OpTrace::new(self.cfg.clone(), self.root_seed, recs)
    }

    /// Encodes the recorded operation trace into `FVFS\x01` little-endian wire bytes.
    pub fn export_trace_bytes(&self) -> Vec<u8> {
        self.trace().encode()
    }

    pub(crate) fn push_trace_record(&mut self, rec: OpRecord) {
        self.records.push(rec);
    }

    pub(crate) fn build_pre_crash_plan(&self) -> PreCrashPlan {
        self.table.build_pre_crash_plan(self.cfg.torn_policy)
    }

    pub(crate) fn surviving_dirty_origins(&self) -> Vec<((usize, u32), bool)> {
        self.table
            .surviving_dirty_origins_for_policy(self.cfg.torn_policy)
    }

    pub(crate) fn surviving_dentry_origins(&self) -> Vec<(u64, Vec<DentryOriginKey>)> {
        self.table.surviving_dentry_origins()
    }

    pub(crate) fn all_dirty_origins(&self) -> BTreeSet<(usize, u32)> {
        self.table.all_dirty_origins()
    }

    pub(crate) fn has_pending_size_barrier(&self) -> bool {
        self.table.inodes.values().any(|ino| match &ino.kind {
            InodeKind::File(f) => f.dirty_queue.ops.iter().any(|op| {
                matches!(
                    op,
                    DirtyOp::MetadataSize { .. } | DirtyOp::TruncateStep { .. }
                )
            }),
            InodeKind::Dir(_) => false,
        })
    }

    fn check_write_eio(&self, canon_path: Option<&str>, range: (u64, u64)) -> io::Result<()> {
        let Some(cp) = canon_path else {
            return Ok(());
        };
        if range.0 >= range.1 {
            return Ok(());
        }
        for rule in self.schedule.rules() {
            if let FaultRule::Eio {
                path,
                byte_range,
                sync_only: false,
            } = rule
            {
                if normalize_rule_path(path) == cp
                    && range.0 < byte_range.1
                    && byte_range.0 < range.1
                {
                    return Err(io::Error::other("scheduled EIO on write"));
                }
            }
        }
        Ok(())
    }

    /// Creates a single directory at `path`.
    pub fn create_dir(&mut self, path: &str) -> io::Result<()> {
        self.flush_external_clock_ops();
        let res = self.do_create_dir(path);
        self.records.push(OpRecord {
            kind: OpKind::CreateDir {
                path: path.to_owned(),
                all: false,
            },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_create_dir(&mut self, path: &str) -> io::Result<()> {
        self.do_create_dir_sub(path, 0)
    }

    fn do_create_dir_sub(&mut self, path: &str, sub_idx: u32) -> io::Result<()> {
        let segs = canonicalize_path(path)?;
        let (parent_segs, leaf) = split_parent(&segs)?;
        let parent_id = self.table.resolve(parent_segs)?;
        let exists = match &self.table.inodes.get(&parent_id).unwrap().kind {
            InodeKind::Dir(d) => d.live_entries.contains_key(leaf),
            InodeKind::File(_) => {
                return Err(io::Error::new(ErrorKind::NotADirectory, "not a directory"));
            }
        };
        if exists {
            return Err(io::Error::new(ErrorKind::AlreadyExists, "already exists"));
        }
        let origin = self.active_op_idx();
        let now = self.clock.tick_internal_ns(1);
        let new_id = self.table.alloc_inode(InodeKind::Dir(DirInode::new(now)));
        let req_sync = self.cfg.require_parent_dir_sync;
        if let Some(parent) = self.table.inodes.get_mut(&parent_id) {
            parent.nlink = parent.nlink.saturating_add(1);
            if let InodeKind::Dir(d) = &mut parent.kind {
                d.live_entries.insert(leaf.to_owned(), new_id);
                d.record_dentry_op(
                    req_sync,
                    DirtyDentryOp::CreateEntry {
                        origin_op: origin,
                        sub_idx,
                        name: leaf.to_owned(),
                        target: new_id,
                    },
                );
                d.mtime_ns = now;
            }
        }
        Ok(())
    }

    /// Recursively creates `path` and all missing parent directories.
    pub fn create_dir_all(&mut self, path: &str) -> io::Result<()> {
        self.flush_external_clock_ops();
        let res = self.do_create_dir_all(path);
        self.records.push(OpRecord {
            kind: OpKind::CreateDir {
                path: path.to_owned(),
                all: true,
            },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_create_dir_all(&mut self, path: &str) -> io::Result<()> {
        let segs = canonicalize_path(path)?;
        let mut cur = String::from("/");
        for (idx, seg) in segs.into_iter().enumerate() {
            if cur.len() > 1 {
                cur.push('/');
            }
            cur.push_str(&seg);
            match self.do_create_dir_sub(&cur, idx as u32) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    let id = self.table.resolve(&canonicalize_path(&cur)?)?;
                    if !matches!(self.table.inodes[&id].kind, InodeKind::Dir(_)) {
                        return Err(io::Error::new(ErrorKind::NotADirectory, "not a directory"));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Opens or creates a regular file according to `opts`.
    pub fn open(&mut self, path: &str, opts: OpenOpts) -> io::Result<FileId> {
        self.flush_external_clock_ops();
        let candidate_fd = self.alloc_free_file_id()?;
        let res = self.do_open_with_fd(candidate_fd, path, opts);
        let rec_fd = if res.is_ok() {
            self.next_fd = candidate_fd.0.saturating_add(1);
            candidate_fd
        } else {
            FileId(0)
        };
        self.records.push(OpRecord {
            kind: OpKind::Open {
                fd: rec_fd,
                path: path.to_owned(),
                opts,
            },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_open_with_fd(&mut self, fd: FileId, path: &str, opts: OpenOpts) -> io::Result<FileId> {
        if !opts.read && !opts.write {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "open requires read or write",
            ));
        }
        if (opts.create || opts.create_new || opts.truncate) && !opts.write {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "create/truncate requires write",
            ));
        }
        let segs = canonicalize_path(path)?;
        if segs.is_empty() {
            return Err(io::Error::new(ErrorKind::IsADirectory, "root is directory"));
        }
        let (parent_segs, leaf) = split_parent(&segs)?;
        let parent_id = self.table.resolve(parent_segs)?;
        let existing = match &self.table.inodes.get(&parent_id).unwrap().kind {
            InodeKind::Dir(d) => d.live_entries.get(leaf).copied(),
            InodeKind::File(_) => {
                return Err(io::Error::new(ErrorKind::NotADirectory, "not a directory"));
            }
        };

        let origin = self.active_op_idx();
        let now = self.clock.tick_internal_ns(1);
        let inode_id = match existing {
            Some(id) => {
                if opts.create_new {
                    return Err(io::Error::new(ErrorKind::AlreadyExists, "file exists"));
                }
                if matches!(self.table.inodes[&id].kind, InodeKind::Dir(_)) {
                    return Err(io::Error::new(ErrorKind::IsADirectory, "is a directory"));
                }
                if opts.truncate {
                    self.table.set_file_len(id, 0, now, origin, 0)?;
                }
                id
            }
            None => {
                if !opts.create && !opts.create_new {
                    return Err(io::Error::new(ErrorKind::NotFound, "file not found"));
                }
                let req_sync = self.cfg.require_parent_dir_sync;
                let new_id = self.table.alloc_inode(InodeKind::File(FileInode::new(now)));
                if let InodeKind::Dir(d) = &mut self.table.inodes.get_mut(&parent_id).unwrap().kind
                {
                    d.live_entries.insert(leaf.to_owned(), new_id);
                    d.record_dentry_op(
                        req_sync,
                        DirtyDentryOp::CreateEntry {
                            origin_op: origin,
                            sub_idx: 0,
                            name: leaf.to_owned(),
                            target: new_id,
                        },
                    );
                    d.mtime_ns = now;
                }
                new_id
            }
        };

        if let Some(prev) = self.files.remove(&fd) {
            if let Some(ino) = self.table.inodes.get_mut(&prev.inode) {
                ino.open_refs = ino.open_refs.saturating_sub(1);
            }
            self.table.maybe_reap(prev.inode);
        }
        self.table.inodes.get_mut(&inode_id).unwrap().open_refs += 1;
        self.files.insert(
            fd,
            OpenFile {
                inode: inode_id,
                opts,
                canon_path: Some(format!("/{}", segs.join("/"))),
            },
        );
        Ok(fd)
    }

    /// Opens a directory descriptor for `sync_dir`.
    pub fn open_dir(&mut self, path: &str) -> io::Result<DirId> {
        self.flush_external_clock_ops();
        let candidate_dir = self.alloc_free_dir_id()?;
        let res = self.do_open_dir_with_id(candidate_dir, path);
        let rec_dir = if res.is_ok() {
            self.next_fd = candidate_dir.0.saturating_add(1);
            candidate_dir
        } else {
            DirId(0)
        };
        self.records.push(OpRecord {
            kind: OpKind::OpenDir {
                dir: rec_dir,
                path: path.to_owned(),
            },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_open_dir_with_id(&mut self, dir: DirId, path: &str) -> io::Result<DirId> {
        let segs = canonicalize_path(path)?;
        let id = if segs.is_empty() {
            ROOT_INODE
        } else {
            self.table.resolve(&segs)?
        };
        if !matches!(self.table.inodes[&id].kind, InodeKind::Dir(_)) {
            return Err(io::Error::new(ErrorKind::NotADirectory, "not a directory"));
        }
        self.clock.tick_internal_ns(1);
        if let Some(prev_id) = self.dirs.remove(&dir) {
            if let Some(ino) = self.table.inodes.get_mut(&prev_id) {
                ino.open_refs = ino.open_refs.saturating_sub(1);
            }
        }
        self.table.inodes.get_mut(&id).unwrap().open_refs += 1;
        self.dirs.insert(dir, id);
        Ok(dir)
    }

    /// Closes an open file descriptor.
    pub fn close(&mut self, fd: FileId) -> io::Result<()> {
        self.flush_external_clock_ops();
        let res = self.do_close(fd);
        self.records.push(OpRecord {
            kind: OpKind::Close { fd },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_close(&mut self, fd: FileId) -> io::Result<()> {
        let of = self
            .files
            .remove(&fd)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "bad FileId"))?;
        if let Some(ino) = self.table.inodes.get_mut(&of.inode) {
            ino.open_refs = ino.open_refs.saturating_sub(1);
        }
        self.table.maybe_reap(of.inode);
        Ok(())
    }

    /// Closes an open directory descriptor.
    pub fn close_dir(&mut self, dir: DirId) -> io::Result<()> {
        self.flush_external_clock_ops();
        let res = self.do_close_dir(dir);
        self.records.push(OpRecord {
            kind: OpKind::CloseDir { dir },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_close_dir(&mut self, dir: DirId) -> io::Result<()> {
        let id = self
            .dirs
            .remove(&dir)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "bad DirId"))?;
        if let Some(ino) = self.table.inodes.get_mut(&id) {
            ino.open_refs = ino.open_refs.saturating_sub(1);
        }
        Ok(())
    }

    /// Positional read without mutating cursor or live filesystem state.
    pub fn pread(&self, fd: FileId, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let of = self
            .files
            .get(&fd)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "bad FileId"))?;
        if !of.opts.read {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "fd not open for reading",
            ));
        }
        self.table.read_file_at(of.inode, offset, buf)
    }

    /// Positional write into the live page cache.
    pub fn pwrite(&mut self, fd: FileId, offset: u64, data: &[u8]) -> io::Result<usize> {
        self.flush_external_clock_ops();
        let res = self.do_pwrite(fd, offset, data);
        self.records.push(OpRecord {
            kind: OpKind::Pwrite {
                fd,
                offset,
                data: data.to_vec(),
            },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_pwrite(&mut self, fd: FileId, offset: u64, data: &[u8]) -> io::Result<usize> {
        let of = self
            .files
            .get(&fd)
            .copied_like()
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "bad FileId"))?;
        if !of.opts.write {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "fd not open for writing",
            ));
        }
        let eff_offset = if of.opts.append {
            match &self.table.inodes[&of.inode].kind {
                InodeKind::File(f) => f.live_size,
                InodeKind::Dir(_) => 0,
            }
        } else {
            offset
        };
        let origin = self.active_op_idx();
        let sec_bytes = self.cfg.sector_size.bytes();
        let action = match of.canon_path.as_deref() {
            Some(cp) => self
                .schedule
                .evaluate_pwrite(cp, eff_offset, data.len(), sec_bytes),
            None => WriteFaultAction::Allow,
        };
        match action {
            WriteFaultAction::FailEio => {
                return Err(io::Error::other("scheduled EIO on pwrite"));
            }
            WriteFaultAction::PartialWriteThenEio(prefix) => {
                if prefix > 0 {
                    let needed = self
                        .table
                        .newly_needed_sectors(of.inode, eff_offset, prefix)?;
                    if self.table.allocated_sectors().saturating_add(needed)
                        > u64::from(self.cfg.max_sectors)
                    {
                        return Err(io::Error::new(
                            ErrorKind::StorageFull,
                            "max_sectors capacity exceeded",
                        ));
                    }
                    let needed_u32 = u32::try_from(needed).map_err(|_| {
                        io::Error::new(ErrorKind::StorageFull, "max_sectors capacity exceeded")
                    })?;
                    self.schedule.check_sector_growth(needed_u32)?;
                    let now = self.clock.tick_internal_ns(1);
                    self.table
                        .write_file_at(of.inode, eff_offset, &data[..prefix], now, origin)?;
                }
                return Err(io::Error::other("scheduled TornSector EIO on pwrite"));
            }
            WriteFaultAction::Allow => {}
        }
        let needed = self
            .table
            .newly_needed_sectors(of.inode, eff_offset, data.len())?;
        if self.table.allocated_sectors().saturating_add(needed) > u64::from(self.cfg.max_sectors) {
            return Err(io::Error::new(
                ErrorKind::StorageFull,
                "max_sectors capacity exceeded",
            ));
        }
        let needed_u32 = u32::try_from(needed)
            .map_err(|_| io::Error::new(ErrorKind::StorageFull, "max_sectors capacity exceeded"))?;
        self.schedule.check_sector_growth(needed_u32)?;
        let now = self.clock.tick_internal_ns(1);
        self.table
            .write_file_at(of.inode, eff_offset, data, now, origin)
    }

    /// Truncates or zero-extends `fd` to `size` bytes (single metadata-size dirty op).
    pub fn set_len(&mut self, fd: FileId, size: u64) -> io::Result<()> {
        self.flush_external_clock_ops();
        let res = self.do_set_len(fd, size);
        self.records.push(OpRecord {
            kind: OpKind::SetLen { fd, size },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_set_len(&mut self, fd: FileId, size: u64) -> io::Result<()> {
        let of = self
            .files
            .get(&fd)
            .copied_like()
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "bad FileId"))?;
        if !of.opts.write {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "fd not open for writing",
            ));
        }
        let origin = self.active_op_idx();
        let now = self.clock.tick_internal_ns(1);
        self.table.set_file_len(of.inode, size, now, origin, 0)
    }

    /// Non-atomic POSIX `ftruncate` modeling intermediate sector-aligned size steps and tail zeroing (`<= 3` dirty ops).
    pub fn ftruncate(&mut self, fd: FileId, size: u64) -> io::Result<()> {
        self.flush_external_clock_ops();
        let res = self.do_ftruncate(fd, size);
        self.records.push(OpRecord {
            kind: OpKind::Ftruncate { fd, size },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_ftruncate(&mut self, fd: FileId, size: u64) -> io::Result<()> {
        let of = self
            .files
            .get(&fd)
            .copied_like()
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "bad FileId"))?;
        if !of.opts.write {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "fd not open for writing",
            ));
        }
        let old_size = match self.table.inodes.get(&of.inode).map(|i| &i.kind) {
            Some(InodeKind::File(f)) => f.live_size,
            Some(InodeKind::Dir(_)) => {
                return Err(io::Error::new(ErrorKind::IsADirectory, "is a directory"));
            }
            None => return Err(io::Error::new(ErrorKind::NotFound, "missing inode")),
        };
        if size != old_size {
            self.check_write_eio(
                of.canon_path.as_deref(),
                (old_size.min(size), old_size.max(size)),
            )?;
        }
        let origin = self.active_op_idx();
        let now = self.clock.tick_internal_ns(1);
        self.table.ftruncate_file(of.inode, size, now, origin)
    }

    /// Extent-based POSIX `fallocate` (`Allocate` or `KeepSize`) in O(1) dirty ops and O(1) memory.
    pub fn fallocate(
        &mut self,
        fd: FileId,
        mode: FallocateMode,
        offset: u64,
        len: u64,
    ) -> io::Result<()> {
        self.flush_external_clock_ops();
        let res = self.do_fallocate(fd, mode, offset, len);
        self.records.push(OpRecord {
            kind: OpKind::Fallocate {
                fd,
                mode,
                offset,
                len,
            },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_fallocate(
        &mut self,
        fd: FileId,
        mode: FallocateMode,
        offset: u64,
        len: u64,
    ) -> io::Result<()> {
        let of = self
            .files
            .get(&fd)
            .copied_like()
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "bad FileId"))?;
        if !of.opts.write {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "fd not open for writing",
            ));
        }
        let end = offset
            .checked_add(len)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "fallocate range overflow"))?;
        if len == 0 {
            return Ok(());
        }
        self.check_write_eio(of.canon_path.as_deref(), (offset, end))?;

        let sec_bytes = self.cfg.sector_size.bytes() as u64;
        let first_sec = offset / sec_bytes;
        let last_sec = (end - 1) / sec_bytes;
        let end_sec = last_sec + 1;
        if end_sec - first_sec > u64::from(self.cfg.max_sectors) {
            return Err(io::Error::new(
                ErrorKind::StorageFull,
                "max_sectors capacity exceeded",
            ));
        }
        let needed = self
            .table
            .newly_needed_for_extent(of.inode, first_sec, end_sec)?;
        if self.table.allocated_sectors().saturating_add(needed) > u64::from(self.cfg.max_sectors) {
            return Err(io::Error::new(
                ErrorKind::StorageFull,
                "max_sectors capacity exceeded",
            ));
        }
        let needed_u32 = u32::try_from(needed)
            .map_err(|_| io::Error::new(ErrorKind::StorageFull, "max_sectors capacity exceeded"))?;
        self.schedule.check_sector_growth(needed_u32)?;
        let origin = self.active_op_idx();
        let now = self.clock.tick_internal_ns(1);
        self.table
            .fallocate_file(of.inode, mode, first_sec, end_sec, end, now, origin)
    }

    /// Creates a hard link at `new_link` referring to existing regular file `existing`.
    pub fn link(&mut self, existing: &str, new_link: &str) -> io::Result<()> {
        self.flush_external_clock_ops();
        let res = self.do_link(existing, new_link);
        self.records.push(OpRecord {
            kind: OpKind::Link {
                src: existing.to_owned(),
                dst: new_link.to_owned(),
            },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_link(&mut self, existing: &str, new_link: &str) -> io::Result<()> {
        let src_segs = canonicalize_path(existing)?;
        let dst_segs = canonicalize_path(new_link)?;
        let src_id = if src_segs.is_empty() {
            ROOT_INODE
        } else {
            self.table.resolve(&src_segs)?
        };
        if matches!(self.table.inodes[&src_id].kind, InodeKind::Dir(_)) {
            return Err(io::Error::new(
                ErrorKind::IsADirectory,
                "cannot hard-link directory",
            ));
        }
        let (dst_p_segs, dst_leaf) = split_parent(&dst_segs)?;
        let dst_parent = self.table.resolve(dst_p_segs)?;
        let exists = match &self.table.inodes[&dst_parent].kind {
            InodeKind::Dir(d) => d.live_entries.contains_key(dst_leaf),
            InodeKind::File(_) => {
                return Err(io::Error::new(ErrorKind::NotADirectory, "not a directory"));
            }
        };
        if exists {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                "link target exists",
            ));
        }
        let origin = self.active_op_idx();
        let now = self.clock.tick_internal_ns(1);
        let req_sync = self.cfg.require_parent_dir_sync;
        if let InodeKind::Dir(d) = &mut self.table.inodes.get_mut(&dst_parent).unwrap().kind {
            d.live_entries.insert(dst_leaf.to_owned(), src_id);
            d.record_dentry_op(
                req_sync,
                DirtyDentryOp::CreateEntry {
                    origin_op: origin,
                    sub_idx: 0,
                    name: dst_leaf.to_owned(),
                    target: src_id,
                },
            );
            d.mtime_ns = now;
        }
        if let Some(ino) = self.table.inodes.get_mut(&src_id) {
            ino.nlink = ino.nlink.saturating_add(1);
        }
        Ok(())
    }

    /// Flushes dirty file blocks while intentionally gating extended inode size metadata until `sync_all`.
    ///
    /// Note: in-place overwrites within `[0..committed_size]` become durable immediately, whereas
    /// appends that grow `size` remain subject to crash rollback unless the file was preallocated or
    /// `sync_all` is called (modeling lazy-metadata writeback filesystems).
    pub fn sync_data(&mut self, fd: FileId) -> io::Result<()> {
        self.flush_external_clock_ops();
        let res = self.do_sync_data(fd);
        self.records.push(OpRecord {
            kind: OpKind::SyncData { fd },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_sync_data(&mut self, fd: FileId) -> io::Result<()> {
        let of = self
            .files
            .get(&fd)
            .copied_like()
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "bad FileId"))?;
        let span = self.table.dirty_byte_span(of.inode)?;
        if let Some(cp) = of.canon_path.as_deref() {
            self.schedule.check_sync(cp, span)?;
        }
        let origin = self.active_op_idx();
        self.clock.tick_internal_ns(1);
        self.table.sync_data_file(of.inode, origin)
    }

    /// Barrier: persists dirty sectors and inode size for `fd`.
    ///
    /// On a scheduled `EIO`, returns `Err` and retains dirty sectors in the volatile queue (uncommitted
    /// across crashes, retryable while live).
    pub fn sync_all(&mut self, fd: FileId) -> io::Result<()> {
        self.flush_external_clock_ops();
        let res = self.do_sync_all(fd);
        self.records.push(OpRecord {
            kind: OpKind::SyncAll { fd },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_sync_all(&mut self, fd: FileId) -> io::Result<()> {
        let of = self
            .files
            .get(&fd)
            .copied_like()
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "bad FileId"))?;
        let span = self.table.dirty_byte_span(of.inode)?;
        if let Some(cp) = of.canon_path.as_deref() {
            self.schedule.check_sync(cp, span)?;
        }
        self.clock.tick_internal_ns(1);
        self.table.sync_all_file(of.inode)
    }

    /// Barrier: persists directory create/rename/unlink dentries for `dir`.
    pub fn sync_dir(&mut self, dir: DirId) -> io::Result<()> {
        self.flush_external_clock_ops();
        let res = self.do_sync_dir(dir);
        self.records.push(OpRecord {
            kind: OpKind::SyncDir { dir },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_sync_dir(&mut self, dir: DirId) -> io::Result<()> {
        let dir_ino = *self
            .dirs
            .get(&dir)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "bad DirId"))?;
        self.clock.tick_internal_ns(1);
        self.table.sync_dir_inode(dir_ino)
    }

    /// Atomically renames `from` to `to`, replacing an existing destination file if present.
    ///
    /// Under [`TornPolicy::PartialSectorReorder`], same-directory renames emit one atomic dentry op
    /// (either `from` or `to` survives), whereas cross-directory renames decompose into independent
    /// source-unlink and destination-create ops. Consequently, a power cut where only the source
    /// directory flushes can yield a **model-only outcome** where neither name survives (stricter
    /// than journaling filesystems that commit cross-directory renames in a single transaction).
    pub fn rename(&mut self, from: &str, to: &str) -> io::Result<()> {
        self.flush_external_clock_ops();
        let res = self.do_rename(from, to);
        self.records.push(OpRecord {
            kind: OpKind::Rename {
                from: from.to_owned(),
                to: to.to_owned(),
            },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_rename(&mut self, from: &str, to: &str) -> io::Result<()> {
        let from_segs = canonicalize_path(from)?;
        let to_segs = canonicalize_path(to)?;
        let (src_p_segs, src_leaf) = split_parent(&from_segs)?;
        let (dst_p_segs, dst_leaf) = split_parent(&to_segs)?;
        let src_parent = self.table.resolve(src_p_segs)?;
        let dst_parent = self.table.resolve(dst_p_segs)?;

        let src_ino = match &self.table.inodes[&src_parent].kind {
            InodeKind::Dir(d) => *d
                .live_entries
                .get(src_leaf)
                .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "source not found"))?,
            InodeKind::File(_) => {
                return Err(io::Error::new(ErrorKind::NotADirectory, "not a directory"));
            }
        };
        if matches!(self.table.inodes[&src_ino].kind, InodeKind::Dir(_)) {
            return Err(io::Error::new(
                ErrorKind::IsADirectory,
                "directory rename unsupported",
            ));
        }
        if src_parent == dst_parent && src_leaf == dst_leaf {
            return Ok(());
        }

        let dst_existing = match &self.table.inodes[&dst_parent].kind {
            InodeKind::Dir(d) => d.live_entries.get(dst_leaf).copied(),
            InodeKind::File(_) => {
                return Err(io::Error::new(ErrorKind::NotADirectory, "not a directory"));
            }
        };
        if let Some(dst_ino) = dst_existing {
            if matches!(self.table.inodes[&dst_ino].kind, InodeKind::Dir(_)) {
                return Err(io::Error::new(
                    ErrorKind::IsADirectory,
                    "cannot overwrite directory with file",
                ));
            }
            if dst_ino == src_ino {
                // POSIX rename(2): renaming two hard links referring to the same inode is a no-op.
                return Ok(());
            }
        }

        let origin = self.active_op_idx();
        let now = self.clock.tick_internal_ns(1);
        let req_sync = self.cfg.require_parent_dir_sync;
        if src_parent == dst_parent {
            if let InodeKind::Dir(d) = &mut self.table.inodes.get_mut(&src_parent).unwrap().kind {
                d.live_entries.remove(src_leaf);
                d.live_entries.insert(dst_leaf.to_owned(), src_ino);
                d.record_dentry_op(
                    req_sync,
                    DirtyDentryOp::AtomicRename {
                        origin_op: origin,
                        sub_idx: 0,
                        from: src_leaf.to_owned(),
                        to: dst_leaf.to_owned(),
                        target: src_ino,
                    },
                );
                d.mtime_ns = now;
            }
        } else {
            if let InodeKind::Dir(d) = &mut self.table.inodes.get_mut(&src_parent).unwrap().kind {
                d.live_entries.remove(src_leaf);
                d.record_dentry_op(
                    req_sync,
                    DirtyDentryOp::UnlinkEntry {
                        origin_op: origin,
                        sub_idx: 0,
                        name: src_leaf.to_owned(),
                    },
                );
                d.mtime_ns = now;
            }
            if let InodeKind::Dir(d) = &mut self.table.inodes.get_mut(&dst_parent).unwrap().kind {
                d.live_entries.insert(dst_leaf.to_owned(), src_ino);
                d.record_dentry_op(
                    req_sync,
                    DirtyDentryOp::CreateEntry {
                        origin_op: origin,
                        sub_idx: 1,
                        name: dst_leaf.to_owned(),
                        target: src_ino,
                    },
                );
                d.mtime_ns = now;
            }
        }
        let canon_from = normalize_rule_path(from);
        let canon_to = normalize_rule_path(to);
        if let Some(dst_ino) = dst_existing {
            if dst_ino != src_ino {
                if let Some(replaced) = self.table.inodes.get_mut(&dst_ino) {
                    replaced.nlink = replaced.nlink.saturating_sub(1);
                }
                // Clear path on open FDs bound to the replaced orphan inode so path rules target only `src_ino`.
                for of in self.files.values_mut() {
                    if of.inode == dst_ino && of.canon_path.as_deref() == Some(canon_to.as_str()) {
                        of.canon_path = None;
                    }
                }
                self.table.maybe_reap(dst_ino);
            }
        }
        for of in self.files.values_mut() {
            if of.inode == src_ino && of.canon_path.as_deref() == Some(canon_from.as_str()) {
                of.canon_path = Some(canon_to.clone());
            }
        }
        Ok(())
    }

    /// Unlinks a regular file entry at `path`.
    pub fn unlink(&mut self, path: &str) -> io::Result<()> {
        self.flush_external_clock_ops();
        let res = self.do_unlink(path);
        self.records.push(OpRecord {
            kind: OpKind::Unlink {
                path: path.to_owned(),
            },
            expected_ok: res.is_ok(),
        });
        res
    }

    fn do_unlink(&mut self, path: &str) -> io::Result<()> {
        let segs = canonicalize_path(path)?;
        let (parent_segs, leaf) = split_parent(&segs)?;
        let parent_id = self.table.resolve(parent_segs)?;
        let target_id = match &self.table.inodes[&parent_id].kind {
            InodeKind::Dir(d) => *d
                .live_entries
                .get(leaf)
                .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "entry not found"))?,
            InodeKind::File(_) => {
                return Err(io::Error::new(ErrorKind::NotADirectory, "not a directory"));
            }
        };
        if matches!(self.table.inodes[&target_id].kind, InodeKind::Dir(_)) {
            return Err(io::Error::new(
                ErrorKind::IsADirectory,
                "cannot unlink directory",
            ));
        }
        let origin = self.active_op_idx();
        let now = self.clock.tick_internal_ns(1);
        let req_sync = self.cfg.require_parent_dir_sync;
        if let InodeKind::Dir(d) = &mut self.table.inodes.get_mut(&parent_id).unwrap().kind {
            d.live_entries.remove(leaf);
            d.record_dentry_op(
                req_sync,
                DirtyDentryOp::UnlinkEntry {
                    origin_op: origin,
                    sub_idx: 0,
                    name: leaf.to_owned(),
                },
            );
            d.mtime_ns = now;
        }
        let canon = normalize_rule_path(path);
        if let Some(ino) = self.table.inodes.get_mut(&target_id) {
            ino.nlink = ino.nlink.saturating_sub(1);
        }
        for of in self.files.values_mut() {
            if of.inode == target_id && of.canon_path.as_deref() == Some(canon.as_str()) {
                of.canon_path = None;
            }
        }
        self.table.maybe_reap(target_id);
        Ok(())
    }

    fn alloc_free_file_id(&self) -> io::Result<FileId> {
        let start = self.next_fd.max(1);
        let mut cand = start;
        loop {
            if cand != 0 && !self.files.contains_key(&FileId(cand)) {
                return Ok(FileId(cand));
            }
            cand = cand.wrapping_add(1);
            if cand == 0 {
                cand = 1;
            }
            if cand == start {
                return Err(io::Error::other("FileId u32 space exhausted"));
            }
        }
    }

    fn alloc_free_dir_id(&self) -> io::Result<DirId> {
        let start = self.next_fd.max(1);
        let mut cand = start;
        loop {
            if cand != 0 && !self.dirs.contains_key(&DirId(cand)) {
                return Ok(DirId(cand));
            }
            cand = cand.wrapping_add(1);
            if cand == 0 {
                cand = 1;
            }
            if cand == start {
                return Err(io::Error::other("DirId u32 space exhausted"));
            }
        }
    }

    pub(crate) fn apply_replayed_op(&mut self, kind: &OpKind, expected_ok: bool) -> bool {
        match kind {
            OpKind::CreateDir { path, all: false } => self.do_create_dir(path).is_ok(),
            OpKind::CreateDir { path, all: true } => self.do_create_dir_all(path).is_ok(),
            OpKind::Open { fd, path, opts } => {
                let target_fd = if expected_ok {
                    *fd
                } else {
                    match self.alloc_free_file_id() {
                        Ok(id) => id,
                        Err(_) => return false,
                    }
                };
                let ok = self.do_open_with_fd(target_fd, path, *opts).is_ok();
                if ok {
                    if !expected_ok {
                        let _ = self.do_close(target_fd);
                    } else {
                        self.next_fd = self.next_fd.max(fd.0.saturating_add(1));
                    }
                }
                ok
            }
            OpKind::OpenDir { dir, path } => {
                let target_dir = if expected_ok {
                    *dir
                } else {
                    match self.alloc_free_dir_id() {
                        Ok(id) => id,
                        Err(_) => return false,
                    }
                };
                let ok = self.do_open_dir_with_id(target_dir, path).is_ok();
                if ok {
                    if !expected_ok {
                        let _ = self.do_close_dir(target_dir);
                    } else {
                        self.next_fd = self.next_fd.max(dir.0.saturating_add(1));
                    }
                }
                ok
            }
            OpKind::Close { fd } => self.do_close(*fd).is_ok(),
            OpKind::CloseDir { dir } => self.do_close_dir(*dir).is_ok(),
            OpKind::Pwrite { fd, offset, data } => self.do_pwrite(*fd, *offset, data).is_ok(),
            OpKind::SetLen { fd, size } => self.do_set_len(*fd, *size).is_ok(),
            OpKind::SyncData { fd } => self.do_sync_data(*fd).is_ok(),
            OpKind::SyncAll { fd } => self.do_sync_all(*fd).is_ok(),
            OpKind::SyncDir { dir } => self.do_sync_dir(*dir).is_ok(),
            OpKind::Rename { from, to } => self.do_rename(from, to).is_ok(),
            OpKind::Unlink { path } => self.do_unlink(path).is_ok(),
            OpKind::AdvanceClock { delta_ns } => {
                self.clock.tick_internal_ns(*delta_ns);
                true
            }
            OpKind::SetSchedule { schedule } => {
                self.schedule = schedule.clone();
                true
            }
            OpKind::Crash { mask, .. } => {
                let plan = self.build_pre_crash_plan();
                let (post_table, _, _) = self.table.materialize_with_plan(&plan, mask);
                self.table = post_table;
                self.schedule = FaultSchedule::new();
                self.next_fd = 1;
                self.files.clear();
                self.dirs.clear();
                true
            }
            OpKind::Link { src, dst } => self.do_link(src, dst).is_ok(),
            OpKind::Fallocate {
                fd,
                mode,
                offset,
                len,
            } => self.do_fallocate(*fd, *mode, *offset, *len).is_ok(),
            OpKind::Ftruncate { fd, size } => self.do_ftruncate(*fd, *size).is_ok(),
        }
    }

    /// Forks a post-power-cut filesystem image without mutating live pre-crash state.
    pub fn crash_fork(&self, crash_seed: u64) -> (SimFs, CrashReceipt) {
        let plan = self.build_pre_crash_plan();
        let mask = plan.sample_mask(
            self.cfg.torn_policy,
            self.root_seed,
            crash_seed,
            self.cfg.sector_size,
        );
        self.crash_fork_with_plan_and_mask(crash_seed, &plan, mask)
    }

    /// Read-only crash fork fast-path for `sweep_power_cuts` (avoids cloning pre-crash `OpRecord` payloads).
    pub(crate) fn crash_fork_readonly(
        &self,
        crash_seed: u64,
        plan: &PreCrashPlan,
    ) -> (SimFs, CrashReceipt) {
        let mask = plan.sample_mask(
            self.cfg.torn_policy,
            self.root_seed,
            crash_seed,
            self.cfg.sector_size,
        );
        let (post_table, reverted_dentries, landed_sector_ops) =
            self.table.materialize_with_plan(plan, &mask);
        let post_fs = SimFs {
            cfg: self.cfg.clone(),
            root_seed: self.root_seed,
            clock: SimClock::new(self.clock.now_ns()),
            table: post_table,
            schedule: FaultSchedule::new(),
            records: Vec::new(),
            current_op_idx: None,
            next_fd: 1,
            files: BTreeMap::new(),
            dirs: BTreeMap::new(),
        };
        let receipt = CrashReceipt {
            crash_seed,
            mask,
            landed_sector_ops,
            total_dirty_sector_ops: plan.total_dirty_ops(),
            reverted_dentries,
        };
        (post_fs, receipt)
    }

    /// Forks a post-power-cut filesystem image using an explicit [`TornSectorMask`].
    pub fn crash_fork_with_mask(
        &self,
        crash_seed: u64,
        mask: TornSectorMask,
    ) -> (SimFs, CrashReceipt) {
        let plan = self.build_pre_crash_plan();
        self.crash_fork_with_plan_and_mask(crash_seed, &plan, mask)
    }

    fn crash_fork_with_plan_and_mask(
        &self,
        crash_seed: u64,
        plan: &PreCrashPlan,
        mask: TornSectorMask,
    ) -> (SimFs, CrashReceipt) {
        let total_dirty_sector_ops = plan.total_dirty_ops();
        let (post_table, reverted_dentries, landed_sector_ops) =
            self.table.materialize_with_plan(plan, &mask);
        let mut post_records = Vec::with_capacity(self.records.len() + 1);
        post_records.extend_from_slice(&self.records);
        for delta_ns in self.clock.peek_external_deltas() {
            post_records.push(OpRecord {
                kind: OpKind::AdvanceClock { delta_ns },
                expected_ok: true,
            });
        }
        post_records.push(OpRecord {
            kind: OpKind::Crash {
                crash_seed,
                mask: mask.clone(),
            },
            expected_ok: true,
        });
        let post_fs = SimFs {
            cfg: self.cfg.clone(),
            root_seed: self.root_seed,
            clock: self.clock.clone(),
            table: post_table,
            schedule: FaultSchedule::new(),
            records: post_records,
            current_op_idx: None,
            next_fd: 1,
            files: BTreeMap::new(),
            dirs: BTreeMap::new(),
        };
        let receipt = CrashReceipt {
            crash_seed,
            mask,
            landed_sector_ops,
            total_dirty_sector_ops,
            reverted_dentries,
        };
        (post_fs, receipt)
    }

    /// Returns `true` if `path` currently resolves in the live namespace.
    pub fn exists(&self, path: &str) -> bool {
        canonicalize_path(path)
            .and_then(|s| {
                if s.is_empty() {
                    Ok(ROOT_INODE)
                } else {
                    self.table.resolve(&s)
                }
            })
            .is_ok()
    }

    /// Returns the live byte length of regular file `path`.
    pub fn file_len(&self, path: &str) -> io::Result<u64> {
        let segs = canonicalize_path(path)?;
        let id = self.table.resolve(&segs)?;
        match &self.table.inodes[&id].kind {
            InodeKind::File(f) => Ok(f.live_size),
            InodeKind::Dir(_) => Err(io::Error::new(ErrorKind::IsADirectory, "is a directory")),
        }
    }

    /// Maximum whole-file buffer (`256 MiB`) allocated by [`SimFs::read_file`] (`pread` reads any sparse offset).
    pub const MAX_READ_FILE_BYTES: u64 = 256 * 1024 * 1024;

    /// Reads the entire contents of regular file `path` without mutating open-FD state.
    pub fn read_file(&self, path: &str) -> io::Result<Vec<u8>> {
        let len = self.file_len(path)?;
        if len > Self::MAX_READ_FILE_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "file exceeds 256 MiB read_file cap; use pread for huge sparse files",
            ));
        }
        let cap = usize::try_from(len)
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "file length overflows usize"))?;
        let segs = canonicalize_path(path)?;
        let id = self.table.resolve(&segs)?;
        let mut out = Vec::new();
        out.try_reserve_exact(cap)
            .map_err(|_| io::Error::new(ErrorKind::OutOfMemory, "read_file allocation failed"))?;
        out.resize(cap, 0);
        self.table.read_file_at(id, 0, &mut out)?;
        Ok(out)
    }

    /// Lists sorted entry names in directory `path`.
    pub fn list_dir(&self, path: &str) -> io::Result<Vec<String>> {
        let segs = canonicalize_path(path)?;
        let id = if segs.is_empty() {
            ROOT_INODE
        } else {
            self.table.resolve(&segs)?
        };
        match &self.table.inodes[&id].kind {
            InodeKind::Dir(d) => Ok(d.live_entries.keys().cloned().collect()),
            InodeKind::File(_) => Err(io::Error::new(ErrorKind::NotADirectory, "not a directory")),
        }
    }

    /// Returns the link count (`nlink`) of file or directory `path`.
    ///
    /// For directories, `nlink` equals `(2 if "/" else 1) + direct_subdir_count`, matching both
    /// live state and post-crash recovery.
    pub fn nlink(&self, path: &str) -> io::Result<u32> {
        let segs = canonicalize_path(path)?;
        let id = if segs.is_empty() {
            ROOT_INODE
        } else {
            self.table.resolve(&segs)?
        };
        self.table
            .inodes
            .get(&id)
            .map(|ino| ino.nlink)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing inode"))
    }

    /// Returns the inode identifier of file or directory `path`.
    pub fn inode_number(&self, path: &str) -> io::Result<u64> {
        let segs = canonicalize_path(path)?;
        let id = if segs.is_empty() {
            ROOT_INODE
        } else {
            self.table.resolve(&segs)?
        };
        if self.table.inodes.contains_key(&id) {
            Ok(id.0)
        } else {
            Err(io::Error::new(ErrorKind::NotFound, "missing inode"))
        }
    }

    /// Returns total allocated sectors across all live and committed files (preallocated extents
    /// and materialized sectors counted without double-counting).
    pub fn allocated_sectors(&self) -> u64 {
        self.table.allocated_sectors()
    }

    /// Computes a deterministic canonical 64-bit digest of the entire live filesystem tree.
    ///
    /// Traverses iteratively from `/` in sorted canonical path order using an explicit heap stack
    /// (`O(1)` call stack, `O(N)` time with zero path-prefix reallocations), mixing each node's
    /// `(parent_ordinal, entry_name)` alongside canonical inode ordinals (`0, 1, 2, ...`) so hashes
    /// are immune to deep-directory stack overflow, independent of raw `InodeId` values, consistent
    /// pre/post crash for identical trees, and collision-free across hard-link topologies.
    pub fn state_hash(&self) -> u64 {
        let mut h = mix_u64(0x6A09_E667_F3BC_C908, self.cfg.sector_size.bytes() as u64);
        let mut ordinals: BTreeMap<InodeId, u64> = BTreeMap::new();
        let mut next_ord = 0u64;
        let mut stack: Vec<(u64, &str, InodeId)> = vec![(u64::MAX, "/", ROOT_INODE)];

        while let Some((parent_ord, name, id)) = stack.pop() {
            let Some(ino) = self.table.inodes.get(&id) else {
                continue;
            };
            let first_visit = !ordinals.contains_key(&id);
            let ord = *ordinals.entry(id).or_insert_with(|| {
                let assigned = next_ord;
                next_ord = next_ord.wrapping_add(1);
                assigned
            });
            let kind_tag: u64 = match &ino.kind {
                InodeKind::Dir(_) => 1,
                InodeKind::File(_) => 2,
            };
            h = mix_u64(h, parent_ord);
            h = mix_bytes(h, name.as_bytes());
            h = mix_u64(h, kind_tag);
            h = mix_u64(h, ord);
            h = mix_u64(h, u64::from(ino.nlink));

            match &ino.kind {
                InodeKind::Dir(d) => {
                    h = mix_u64(h, d.live_entries.len() as u64);
                    for (child_name, &child_id) in d.live_entries.iter().rev() {
                        stack.push((ord, child_name.as_str(), child_id));
                    }
                }
                InodeKind::File(f) => {
                    if first_visit {
                        h = mix_u64(h, f.live_size);
                        let mut ext_count = 0u64;
                        for (s, e) in f.live_prealloc_extents.iter() {
                            h = mix_u64(h, s);
                            h = mix_u64(h, e);
                            ext_count += 1;
                        }
                        h = mix_u64(h, ext_count);
                        h = mix_u64(h, f.live_sectors.len() as u64);
                        for (&sec_idx, sec_bytes) in &f.live_sectors {
                            h = mix_u64(h, sec_idx);
                            h = mix_bytes(h, sec_bytes);
                        }
                    }
                }
            }
        }
        h
    }
}

#[inline]
fn mix_u64(mut acc: u64, word: u64) -> u64 {
    acc ^= word.wrapping_add(0x9E37_79B9_7F4A_7C15);
    acc = (acc ^ (acc >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    acc = (acc ^ (acc >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    acc ^ (acc >> 31)
}

#[inline]
fn mix_bytes(mut acc: u64, bytes: &[u8]) -> u64 {
    acc = mix_u64(acc, bytes.len() as u64);
    acc = mix_u64(acc, u64::from(crc32c(bytes)));
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        let w = u64::from_le_bytes(chunk.try_into().unwrap());
        acc = mix_u64(acc, w);
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut tail = [0u8; 8];
        tail[..rem.len()].copy_from_slice(rem);
        acc = mix_u64(acc, u64::from_le_bytes(tail));
    }
    acc
}

trait CopyOpenFile {
    fn copied_like(&self) -> Option<OpenFile>;
}

impl CopyOpenFile for Option<&OpenFile> {
    fn copied_like(&self) -> Option<OpenFile> {
        self.cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_deep_dir_fs(depth: usize) -> SimFs {
        let mut fs = SimFs::new(SimConfig::default(), 1);
        let now = fs.clock().now_ns();
        let mut parent_id = ROOT_INODE;
        for _ in 0..depth {
            let child_id = fs.table.alloc_inode(InodeKind::Dir(DirInode::new(now)));
            if let Some(parent) = fs.table.inodes.get_mut(&parent_id) {
                parent.nlink = parent.nlink.saturating_add(1);
                if let InodeKind::Dir(d) = &mut parent.kind {
                    d.live_entries.insert(String::from("d"), child_id);
                    d.committed_entries.insert(String::from("d"), child_id);
                }
            }
            parent_id = child_id;
        }
        fs
    }

    #[test]
    fn state_hash_handles_50k_deep_directory_tree_iteratively_without_stack_overflow() {
        let fs1 = build_deep_dir_fs(50_000);
        let fs2 = build_deep_dir_fs(50_000);
        let h1 = fs1.state_hash();
        let h2 = fs2.state_hash();
        assert_eq!(h1, h2);
        assert_ne!(h1, SimFs::new(SimConfig::default(), 1).state_hash());
        assert_ne!(h1, build_deep_dir_fs(49_999).state_hash());

        // Distinct directory placements (/a/x vs /b/x) produce distinct state_hash values.
        let mut fa = SimFs::new(SimConfig::default(), 1);
        fa.create_dir("/a").unwrap();
        fa.create_dir("/b").unwrap();
        let fd_a = fa.open("/a/x", OpenOpts::read_write_create()).unwrap();
        fa.pwrite(fd_a, 0, b"payload").unwrap();

        let mut fb = SimFs::new(SimConfig::default(), 1);
        fb.create_dir("/a").unwrap();
        fb.create_dir("/b").unwrap();
        let fd_b = fb.open("/b/x", OpenOpts::read_write_create()).unwrap();
        fb.pwrite(fd_b, 0, b"payload").unwrap();

        assert_ne!(fa.state_hash(), fb.state_hash());
    }
}
