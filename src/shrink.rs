use std::collections::{BTreeMap, BTreeSet};
use std::io;

use crate::geometry::{TornPolicy, TornSectorMask};
use crate::trace::{OpKind, OpRecord, OpTrace};
use crate::{DirId, FileId, SimConfig, SimFs};

/// Minimized crash trace and sector-tear bitmask produced by [`shrink_failing_trace`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MinimizedFailure {
    pub ops: Vec<OpRecord>,
    pub trace: OpTrace,
    pub crash_seed: u64,
    pub mask: TornSectorMask,
    pub failure_message: String,
    pub original_op_count: usize,
    pub original_landed_bits: usize,
    pub evaluations: usize,
}

/// Aggregate metrics from [`SimRunner::sweep_power_cuts`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SweepStats {
    pub cuts: u64,
    pub total_landed_sector_ops: u64,
    pub total_reverted_dentries: u64,
}

/// Failure report returned by [`SimRunner::explore`] or [`SimRunner::explore_stateful`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ExplorationFailure {
    pub failing_seed: u64,
    pub seeds_tested: u64,
    pub minimized: Box<MinimizedFailure>,
}

/// Multi-seed deterministic power-cut exploration harness.
#[derive(Clone, Debug)]
pub struct SimRunner {
    cfg: SimConfig,
}

impl SimRunner {
    pub fn new(cfg: SimConfig) -> Self {
        Self { cfg }
    }

    pub fn config(&self) -> &SimConfig {
        &self.cfg
    }

    /// Runs `workload` + `crash_fork` across `0..seeds`, automatically shrinking the first failure.
    pub fn explore<W, C>(
        &self,
        seeds: u64,
        mut workload: W,
        mut check: C,
    ) -> Result<(), ExplorationFailure>
    where
        W: FnMut(&mut SimFs, u64) -> io::Result<()>,
        C: FnMut(&SimFs) -> Result<(), String>,
    {
        for seed in 0..seeds {
            let mut fs = SimFs::new(self.cfg.clone(), seed);
            if let Err(e) = workload(&mut fs, seed) {
                let trace = fs.trace().with_crash_seed(seed);
                let msg = format!("workload io error on seed {seed}: {e}");
                return Err(ExplorationFailure {
                    failing_seed: seed,
                    seeds_tested: seed + 1,
                    minimized: Box::new(MinimizedFailure {
                        ops: trace.records.clone(),
                        trace,
                        crash_seed: seed,
                        mask: TornSectorMask::new(Vec::new(), None),
                        failure_message: msg,
                        original_op_count: fs.trace().records.len(),
                        original_landed_bits: 0,
                        evaluations: 1,
                    }),
                });
            }
            let (crashed, receipt) = fs.crash_fork(seed);
            if check(&crashed).is_err() {
                let full_trace = fs.trace().with_crash_mask(seed, receipt.mask);
                let minimized = shrink_failing_trace(&full_trace, &mut check);
                return Err(ExplorationFailure {
                    failing_seed: seed,
                    seeds_tested: seed + 1,
                    minimized: Box::new(minimized),
                });
            }
        }
        Ok(())
    }

    /// Stateful variant where `workload` returns an oracle state `S` checked after `crash_fork`.
    pub fn explore_stateful<S, W, C>(
        &self,
        seeds: u64,
        mut workload: W,
        mut check: C,
    ) -> Result<(), ExplorationFailure>
    where
        W: FnMut(&mut SimFs, u64) -> io::Result<S>,
        C: FnMut(&S, &SimFs) -> Result<(), String>,
    {
        for seed in 0..seeds {
            let mut fs = SimFs::new(self.cfg.clone(), seed);
            let state = match workload(&mut fs, seed) {
                Ok(s) => s,
                Err(e) => {
                    let trace = fs.trace().with_crash_seed(seed);
                    return Err(ExplorationFailure {
                        failing_seed: seed,
                        seeds_tested: seed + 1,
                        minimized: Box::new(MinimizedFailure {
                            ops: trace.records.clone(),
                            trace,
                            crash_seed: seed,
                            mask: TornSectorMask::new(Vec::new(), None),
                            failure_message: format!("workload io error: {e}"),
                            original_op_count: fs.trace().records.len(),
                            original_landed_bits: 0,
                            evaluations: 1,
                        }),
                    });
                }
            };
            let (crashed, receipt) = fs.crash_fork(seed);
            if check(&state, &crashed).is_err() {
                let full_trace = fs.trace().with_crash_mask(seed, receipt.mask);
                let minimized = shrink_failing_trace(&full_trace, |cand| check(&state, cand));
                return Err(ExplorationFailure {
                    failing_seed: seed,
                    seeds_tested: seed + 1,
                    minimized: Box::new(minimized),
                });
            }
        }
        Ok(())
    }

    /// Forks `cuts` seeded power cuts from a prepared pre-crash [`SimFs`], shrinking on failure.
    pub fn sweep_power_cuts<C>(
        &self,
        pre_crash_fs: &SimFs,
        cuts: u64,
        mut check: C,
    ) -> Result<SweepStats, ExplorationFailure>
    where
        C: FnMut(&SimFs, u64) -> Result<(), String>,
    {
        let mut stats = SweepStats::default();
        for seed in 0..cuts {
            let (crashed, receipt) = pre_crash_fs.crash_fork(seed);
            stats.cuts += 1;
            stats.total_landed_sector_ops += receipt.landed_sector_ops as u64;
            stats.total_reverted_dentries += receipt.reverted_dentries as u64;
            if check(&crashed, seed).is_err() {
                let full_trace = pre_crash_fs.trace().with_crash_mask(seed, receipt.mask);
                let minimized = shrink_failing_trace(&full_trace, |cand| check(cand, seed));
                return Err(ExplorationFailure {
                    failing_seed: seed,
                    seeds_tested: seed + 1,
                    minimized: Box::new(minimized),
                });
            }
        }
        Ok(stats)
    }
}

/// Minimizes a failing [`OpTrace`] via Zeller's `ddmin` across both operations and crash-mask bits.
pub fn shrink_failing_trace<F>(trace: &OpTrace, mut check: F) -> MinimizedFailure
where
    F: FnMut(&SimFs) -> Result<(), String>,
{
    let original_op_count = trace.records.len();
    let mut evaluations = 0usize;

    let orig_pre = trace
        .replay()
        .unwrap_or_else(|_| SimFs::new_untraced(trace.config.clone(), trace.root_seed));
    evaluations += 1;
    let require_pre_ok = check(&orig_pre).is_ok();

    let (orig_post, orig_receipt) = match &trace.crash_mask {
        Some(m) => orig_pre.crash_fork_with_mask(trace.crash_seed, m.clone()),
        None => orig_pre.crash_fork(trace.crash_seed),
    };
    let original_landed_bits = orig_receipt.mask.landed_count();
    let mut best_seed = trace.crash_seed;
    let mut best_mask = orig_receipt.mask;
    let mut best_msg = check(&orig_post)
        .err()
        .unwrap_or_else(|| String::from("invariant failed"));

    // Phase 1: Zeller ddmin over OpRecord sequence, preserving replay validity.
    let min_ops = ddmin(trace.records.clone(), |cand_slice| {
        let realized = realize_valid_ops(&trace.config, trace.root_seed, cand_slice)?;
        if realized.len() >= cand_slice.len() && cand_slice.len() == original_op_count {
            return None;
        }
        let cand_trace = OpTrace::new(trace.config.clone(), trace.root_seed, realized.clone());
        let pre_fs = cand_trace.replay().ok()?;
        if require_pre_ok {
            evaluations += 1;
            if check(&pre_fs).is_err() {
                return None;
            }
        }
        for step in 0..=16u64 {
            let probe_seed = if step == 0 {
                best_seed
            } else {
                trace.crash_seed.wrapping_add(step)
            };
            let (post_fs, receipt) = pre_fs.crash_fork(probe_seed);
            evaluations += 1;
            if let Err(msg) = check(&post_fs) {
                best_seed = probe_seed;
                best_mask = receipt.mask;
                best_msg = msg;
                return Some(realized);
            }
            if pre_fs.dirty_op_count_for_shrink() == 0 {
                break;
            }
        }
        None
    });

    let canon_ops = canonicalize_handles(&min_ops);
    let mut min_trace = OpTrace::new(trace.config.clone(), trace.root_seed, canon_ops.clone());
    let min_pre = min_trace
        .replay()
        .unwrap_or_else(|_| SimFs::new_untraced(trace.config.clone(), trace.root_seed));

    // Re-confirm failure mask on canonicalized minimal trace before Phase 2 bit minimization.
    let total_dirty = min_pre.dirty_op_count_for_shrink();
    if best_mask.len() != total_dirty
        || check(&min_pre.crash_fork_with_mask(best_seed, best_mask.clone()).0).is_ok()
    {
        for step in 0..=16u64 {
            let probe = if step == 0 {
                best_seed
            } else {
                trace.crash_seed.wrapping_add(step)
            };
            let (post_fs, r) = min_pre.crash_fork(probe);
            evaluations += 1;
            if let Err(msg) = check(&post_fs) {
                best_seed = probe;
                best_mask = r.mask;
                best_msg = msg;
                break;
            }
        }
    }

    // Phase 2: Minimize set bits in TornSectorMask while respecting TornPolicy invariants.
    match trace.config.torn_policy {
        TornPolicy::AtomicSectorSubset => {
            let set_indices = best_mask.set_bit_indices();
            let min_set = ddmin(set_indices, |kept_indices| {
                let mut bits = vec![false; total_dirty];
                for &idx in kept_indices {
                    if idx < total_dirty {
                        bits[idx] = true;
                    }
                }
                let cand_mask = TornSectorMask::new(bits, None);
                let (post_fs, _) = min_pre.crash_fork_with_mask(best_seed, cand_mask.clone());
                evaluations += 1;
                if let Err(msg) = check(&post_fs) {
                    best_mask = cand_mask;
                    best_msg = msg;
                    Some(kept_indices.to_vec())
                } else {
                    None
                }
            });
            let mut final_bits = vec![false; total_dirty];
            for idx in min_set {
                if idx < total_dirty {
                    final_bits[idx] = true;
                }
            }
            best_mask = TornSectorMask::new(final_bits, None);
        }
        TornPolicy::PrefixSectorsOnly => {
            let cur_k = best_mask.landed_count();
            for k in 0..cur_k {
                let mut bits = vec![false; total_dirty];
                bits[..k].fill(true);
                let cand_mask = TornSectorMask::new(bits, None);
                let (post_fs, _) = min_pre.crash_fork_with_mask(best_seed, cand_mask.clone());
                evaluations += 1;
                if let Err(msg) = check(&post_fs) {
                    best_mask = cand_mask;
                    best_msg = msg;
                    break;
                }
            }
        }
        TornPolicy::CorruptFinalTornSector(raw_xor) => {
            let eff = if raw_xor == 0 { 0xFF } else { raw_xor };
            let cur_len = best_mask.landed_count();
            for torn_idx in 0..cur_len.min(total_dirty) {
                let mut bits = vec![false; total_dirty];
                bits[..=torn_idx].fill(true);
                let cand_mask = TornSectorMask::new(bits, Some((torn_idx, eff)));
                let (post_fs, _) = min_pre.crash_fork_with_mask(best_seed, cand_mask.clone());
                evaluations += 1;
                if let Err(msg) = check(&post_fs) {
                    best_mask = cand_mask;
                    best_msg = msg;
                    break;
                }
            }
        }
    }

    min_trace = min_trace.with_crash_mask(best_seed, best_mask.clone());
    MinimizedFailure {
        ops: canon_ops,
        trace: min_trace,
        crash_seed: best_seed,
        mask: best_mask,
        failure_message: best_msg,
        original_op_count,
        original_landed_bits,
        evaluations,
    }
}

fn realize_valid_ops(cfg: &SimConfig, root_seed: u64, slice: &[OpRecord]) -> Option<Vec<OpRecord>> {
    let mut fs = SimFs::new_untraced(cfg.clone(), root_seed);
    let mut open_files = BTreeSet::new();
    let mut open_dirs = BTreeSet::new();
    let mut out = Vec::with_capacity(slice.len());

    for rec in slice {
        match &rec.kind {
            OpKind::Pwrite { fd, .. }
            | OpKind::SetLen { fd, .. }
            | OpKind::SyncData { fd }
            | OpKind::SyncAll { fd }
            | OpKind::Close { fd }
                if !open_files.contains(fd) =>
            {
                continue;
            }
            OpKind::SyncDir { dir } | OpKind::CloseDir { dir } if !open_dirs.contains(dir) => {
                continue;
            }
            _ => {}
        }
        let ok = fs.apply_replayed_op(&rec.kind);
        if ok != rec.expected_ok {
            continue;
        }
        match &rec.kind {
            OpKind::Open { fd, .. } if ok => {
                open_files.insert(*fd);
            }
            OpKind::Close { fd } if ok => {
                open_files.remove(fd);
            }
            OpKind::OpenDir { dir, .. } if ok => {
                open_dirs.insert(*dir);
            }
            OpKind::CloseDir { dir } if ok => {
                open_dirs.remove(dir);
            }
            _ => {}
        }
        out.push(rec.clone());
    }
    Some(out)
}

fn canonicalize_handles(ops: &[OpRecord]) -> Vec<OpRecord> {
    let mut next_id = 1u32;
    let mut file_map: BTreeMap<FileId, FileId> = BTreeMap::new();
    let mut dir_map: BTreeMap<DirId, DirId> = BTreeMap::new();
    let mut out = Vec::with_capacity(ops.len());

    for rec in ops {
        let kind = match &rec.kind {
            OpKind::Open { fd, path, opts } if rec.expected_ok => {
                let mapped = FileId(next_id);
                next_id += 1;
                file_map.insert(*fd, mapped);
                OpKind::Open {
                    fd: mapped,
                    path: path.clone(),
                    opts: *opts,
                }
            }
            OpKind::OpenDir { dir, path } if rec.expected_ok => {
                let mapped = DirId(next_id);
                next_id += 1;
                dir_map.insert(*dir, mapped);
                OpKind::OpenDir {
                    dir: mapped,
                    path: path.clone(),
                }
            }
            OpKind::Close { fd } => OpKind::Close {
                fd: file_map.remove(fd).unwrap_or(*fd),
            },
            OpKind::CloseDir { dir } => OpKind::CloseDir {
                dir: dir_map.remove(dir).unwrap_or(*dir),
            },
            OpKind::Pwrite { fd, offset, data } => OpKind::Pwrite {
                fd: file_map.get(fd).copied().unwrap_or(*fd),
                offset: *offset,
                data: data.clone(),
            },
            OpKind::SetLen { fd, size } => OpKind::SetLen {
                fd: file_map.get(fd).copied().unwrap_or(*fd),
                size: *size,
            },
            OpKind::SyncData { fd } => OpKind::SyncData {
                fd: file_map.get(fd).copied().unwrap_or(*fd),
            },
            OpKind::SyncAll { fd } => OpKind::SyncAll {
                fd: file_map.get(fd).copied().unwrap_or(*fd),
            },
            OpKind::SyncDir { dir } => OpKind::SyncDir {
                dir: dir_map.get(dir).copied().unwrap_or(*dir),
            },
            other => other.clone(),
        };
        out.push(OpRecord {
            kind,
            expected_ok: rec.expected_ok,
        });
    }
    out
}

fn ddmin<T: Clone, F>(initial: Vec<T>, mut test: F) -> Vec<T>
where
    F: FnMut(&[T]) -> Option<Vec<T>>,
{
    let mut cur = initial;
    if cur.is_empty() {
        return cur;
    }
    let mut n = 2usize;
    loop {
        let len = cur.len();
        if len == 0 {
            break;
        }
        if len == 1 {
            if let Some(empty) = test(&[]) {
                cur = empty;
            }
            break;
        }
        let actual_n = n.min(len);
        let mut reduced = false;

        // 1. Reduce to a single subset chunk if any chunk alone reproduces.
        for i in 0..actual_n {
            let start = i * len / actual_n;
            let end = (i + 1) * len / actual_n;
            let chunk = &cur[start..end];
            if !chunk.is_empty() && chunk.len() < len {
                if let Some(next_cur) = test(chunk) {
                    if next_cur.len() < len {
                        cur = next_cur;
                        n = 2;
                        reduced = true;
                        break;
                    }
                }
            }
        }
        if reduced {
            continue;
        }

        // 2. Reduce to a complement `cur \ chunk` if removing `chunk` still reproduces.
        for i in 0..actual_n {
            let start = i * len / actual_n;
            let end = (i + 1) * len / actual_n;
            if end <= start {
                continue;
            }
            let mut comp = Vec::with_capacity(len - (end - start));
            comp.extend_from_slice(&cur[..start]);
            comp.extend_from_slice(&cur[end..]);
            if let Some(next_cur) = test(&comp) {
                if next_cur.len() < len {
                    cur = next_cur;
                    n = (actual_n - 1).max(2);
                    reduced = true;
                    break;
                }
            }
        }
        if reduced {
            continue;
        }

        if actual_n >= len {
            break;
        }
        n = (actual_n * 2).min(len);
    }
    cur
}
