use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::ftrace::{FtraceDocument, MinimizedMeta};
use crate::geometry::{TornPolicy, TornSectorMask};
use crate::metrics::{CampaignCollector, CrashCampaignSummary, WriteBarrierViolationClass};
use crate::storage::DentryOriginKey;
use crate::trace::{Error, OpKind, OpRecord, OpTrace};
use crate::{CrashReceipt, DirId, FileId, SimConfig, SimFs};

/// Hard upper bound on parallel worker threads spawned by [`SimRunner`].
pub const MAX_PARALLEL_WORKERS: usize = 256;

/// Configuration for deterministic parallel multi-seed exploration on [`SimRunner`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ParallelConfig {
    /// Requested worker count (clamped to `1..=MAX_PARALLEL_WORKERS` and `<= seeds`).
    pub workers: usize,
    /// Seeds claimed per atomic CAS chunk (clamped to `>= 1`).
    pub chunk_size: u64,
}

impl Default for ParallelConfig {
    fn default() -> Self {
        let workers = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .clamp(1, MAX_PARALLEL_WORKERS);
        Self {
            workers,
            chunk_size: 16,
        }
    }
}

impl ParallelConfig {
    /// Sets the requested worker thread count (clamped to `1..=MAX_PARALLEL_WORKERS`).
    pub const fn with_workers(mut self, workers: usize) -> Self {
        self.workers = if workers == 0 {
            1
        } else if workers > MAX_PARALLEL_WORKERS {
            MAX_PARALLEL_WORKERS
        } else {
            workers
        };
        self
    }

    /// Sets the atomic seed claim chunk size (clamped to `>= 1`).
    pub const fn with_chunk_size(mut self, chunk_size: u64) -> Self {
        self.chunk_size = if chunk_size == 0 { 1 } else { chunk_size };
        self
    }

    #[inline]
    pub(crate) fn effective_workers(self, seeds: u64) -> usize {
        let capped = self.workers.clamp(1, MAX_PARALLEL_WORKERS);
        usize::try_from(seeds).map_or(capped, |s| capped.min(s))
    }

    #[inline]
    pub(crate) fn effective_chunk_size(self) -> u64 {
        self.chunk_size.max(1)
    }
}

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

impl MinimizedFailure {
    /// Encodes this minimized failure (including `minimized_meta`) as canonical `ftrace.v1` JSONL.
    pub fn to_ftrace_jsonl(&self) -> Result<String, Error> {
        FtraceDocument::new(self.trace.clone())
            .with_minimized_meta(MinimizedMeta {
                failure_message: self.failure_message.clone(),
                original_op_count: self.original_op_count,
                original_landed_bits: self.original_landed_bits,
                evaluations: self.evaluations,
            })
            .to_jsonl()
    }

    /// Writes this minimized failure (including `minimized_meta`) to `path` as `ftrace.v1` JSONL.
    pub fn write_ftrace_file(&self, path: impl AsRef<Path>) -> Result<(), Error> {
        FtraceDocument::new(self.trace.clone())
            .with_minimized_meta(MinimizedMeta {
                failure_message: self.failure_message.clone(),
                original_op_count: self.original_op_count,
                original_landed_bits: self.original_landed_bits,
                evaluations: self.evaluations,
            })
            .write_file(path)
    }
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
        let plan = pre_crash_fs.build_pre_crash_plan();
        for seed in 0..cuts {
            let (crashed, receipt) = pre_crash_fs.crash_fork_readonly(seed, &plan);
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

    /// Deterministically explores `0..seeds` across `workers` threads using `std::thread::scope`.
    ///
    /// Guarantees bit-for-bit identical lowest `failing_seed`, `seeds_tested`, and `minimized` output
    /// regardless of `workers` or thread scheduling.
    pub fn explore_parallel<W, C>(
        &self,
        seeds: u64,
        workers: usize,
        workload: W,
        check: C,
    ) -> Result<(), ExplorationFailure>
    where
        W: Fn(&mut SimFs, u64) -> io::Result<()> + Sync,
        C: Fn(&SimFs) -> Result<(), String> + Sync,
    {
        let pcfg = ParallelConfig::default().with_workers(workers);
        self.explore_parallel_with_config(seeds, pcfg, workload, check)
    }

    /// Parallel [`Self::explore`] with explicit [`ParallelConfig`].
    pub fn explore_parallel_with_config<W, C>(
        &self,
        seeds: u64,
        pcfg: ParallelConfig,
        workload: W,
        check: C,
    ) -> Result<(), ExplorationFailure>
    where
        W: Fn(&mut SimFs, u64) -> io::Result<()> + Sync,
        C: Fn(&SimFs) -> Result<(), String> + Sync,
    {
        self.explore_stateful_parallel_inner(seeds, pcfg, true, &workload, |_: &(), fs: &SimFs| {
            check(fs)
        })
    }

    /// Deterministically explores stateful workloads across `workers` threads using `std::thread::scope`.
    pub fn explore_stateful_parallel<S, W, C>(
        &self,
        seeds: u64,
        workers: usize,
        workload: W,
        check: C,
    ) -> Result<(), ExplorationFailure>
    where
        S: Send,
        W: Fn(&mut SimFs, u64) -> io::Result<S> + Sync,
        C: Fn(&S, &SimFs) -> Result<(), String> + Sync,
    {
        let pcfg = ParallelConfig::default().with_workers(workers);
        self.explore_stateful_parallel_with_config(seeds, pcfg, workload, check)
    }

    /// Parallel [`Self::explore_stateful`] with explicit [`ParallelConfig`].
    pub fn explore_stateful_parallel_with_config<S, W, C>(
        &self,
        seeds: u64,
        pcfg: ParallelConfig,
        workload: W,
        check: C,
    ) -> Result<(), ExplorationFailure>
    where
        S: Send,
        W: Fn(&mut SimFs, u64) -> io::Result<S> + Sync,
        C: Fn(&S, &SimFs) -> Result<(), String> + Sync,
    {
        self.explore_stateful_parallel_inner(seeds, pcfg, false, &workload, check)
    }

    fn explore_stateful_parallel_inner<S, W, C>(
        &self,
        seeds: u64,
        pcfg: ParallelConfig,
        include_seed_in_io_err: bool,
        workload: &W,
        check: C,
    ) -> Result<(), ExplorationFailure>
    where
        S: Send,
        W: Fn(&mut SimFs, u64) -> io::Result<S> + Sync,
        C: Fn(&S, &SimFs) -> Result<(), String> + Sync,
    {
        if seeds == 0 {
            return Ok(());
        }
        let effective_workers = pcfg.effective_workers(seeds);
        let chunk_size = pcfg.effective_chunk_size();

        enum ExploreCandidate<S> {
            WorkloadIoErr { trace: OpTrace, message: String },
            CheckFailed { trace: OpTrace, state: S },
        }

        let next_seed = AtomicU64::new(0);
        let min_failing_seed = AtomicU64::new(u64::MAX);
        let check_ref = &check;
        let cfg_ref = &self.cfg;

        let run_worker = || -> Option<(u64, ExploreCandidate<S>)> {
            let mut best: Option<(u64, ExploreCandidate<S>)> = None;
            while let Some((start, end)) =
                claim_seed_chunk(&next_seed, &min_failing_seed, seeds, chunk_size)
            {
                for seed in start..end {
                    if seed >= min_failing_seed.load(Ordering::Acquire) {
                        break;
                    }
                    let mut fs = SimFs::new(cfg_ref.clone(), seed);
                    let state = match workload(&mut fs, seed) {
                        Ok(s) => s,
                        Err(e) => {
                            min_failing_seed.fetch_min(seed, Ordering::AcqRel);
                            let trace = fs.trace().with_crash_seed(seed);
                            let message = if include_seed_in_io_err {
                                format!("workload io error on seed {seed}: {e}")
                            } else {
                                format!("workload io error: {e}")
                            };
                            if best.as_ref().is_none_or(|(b, _)| seed < *b) {
                                best = Some((
                                    seed,
                                    ExploreCandidate::WorkloadIoErr { trace, message },
                                ));
                            }
                            break;
                        }
                    };
                    let (crashed, receipt) = fs.crash_fork(seed);
                    if check_ref(&state, &crashed).is_err() {
                        min_failing_seed.fetch_min(seed, Ordering::AcqRel);
                        let trace = fs.trace().with_crash_mask(seed, receipt.mask);
                        if best.as_ref().is_none_or(|(b, _)| seed < *b) {
                            best = Some((seed, ExploreCandidate::CheckFailed { trace, state }));
                        }
                        break;
                    }
                }
            }
            best
        };

        let mut worker_results: Vec<Option<(u64, ExploreCandidate<S>)>> =
            (0..effective_workers).map(|_| None).collect();
        if effective_workers == 1 {
            worker_results[0] = run_worker();
        } else {
            std::thread::scope(|scope| {
                let (main_slot, helper_slots) = worker_results.split_first_mut().unwrap();
                let mut handles = Vec::with_capacity(helper_slots.len());
                for (idx, slot) in helper_slots.iter_mut().enumerate() {
                    let spawn_res = std::thread::Builder::new()
                        .name(format!("faultvfs-w{}", idx + 1))
                        .spawn_scoped(scope, || {
                            *slot = run_worker();
                        });
                    if let Ok(h) = spawn_res {
                        handles.push(h);
                    }
                }
                *main_slot = run_worker();
                join_scoped_handles(handles);
            });
        }

        let winning_seed = min_failing_seed.load(Ordering::Acquire);
        if winning_seed == u64::MAX {
            return Ok(());
        }
        let (_, winner) = worker_results
            .into_iter()
            .flatten()
            .find(|(s, _)| *s == winning_seed)
            .expect("winning failing seed candidate must exist");
        match winner {
            ExploreCandidate::WorkloadIoErr { trace, message } => {
                let orig_ops = trace.records.len();
                Err(ExplorationFailure {
                    failing_seed: winning_seed,
                    seeds_tested: winning_seed + 1,
                    minimized: Box::new(MinimizedFailure {
                        ops: trace.records.clone(),
                        trace,
                        crash_seed: winning_seed,
                        mask: TornSectorMask::new(Vec::new(), None),
                        failure_message: message,
                        original_op_count: orig_ops,
                        original_landed_bits: 0,
                        evaluations: 1,
                    }),
                })
            }
            ExploreCandidate::CheckFailed { trace, state } => {
                let minimized = shrink_failing_trace(&trace, |cand| check_ref(&state, cand));
                Err(ExplorationFailure {
                    failing_seed: winning_seed,
                    seeds_tested: winning_seed + 1,
                    minimized: Box::new(minimized),
                })
            }
        }
    }

    /// Forks `cuts` seeded power cuts from a prepared pre-crash [`SimFs`] across `workers` threads.
    ///
    /// Precomputes [`crate::storage::PreCrashPlan`] once and shares `&SimFs` read-only with zero lock contention.
    pub fn sweep_power_cuts_parallel<C>(
        &self,
        pre_crash_fs: &SimFs,
        cuts: u64,
        workers: usize,
        check: C,
    ) -> Result<SweepStats, ExplorationFailure>
    where
        C: Fn(&SimFs, u64) -> Result<(), String> + Sync,
    {
        let pcfg = ParallelConfig::default().with_workers(workers);
        self.sweep_power_cuts_parallel_with_config(pre_crash_fs, cuts, pcfg, check)
    }

    /// Parallel [`Self::sweep_power_cuts`] with explicit [`ParallelConfig`].
    pub fn sweep_power_cuts_parallel_with_config<C>(
        &self,
        pre_crash_fs: &SimFs,
        cuts: u64,
        pcfg: ParallelConfig,
        check: C,
    ) -> Result<SweepStats, ExplorationFailure>
    where
        C: Fn(&SimFs, u64) -> Result<(), String> + Sync,
    {
        if cuts == 0 {
            return Ok(SweepStats::default());
        }
        let effective_workers = pcfg.effective_workers(cuts);
        let chunk_size = pcfg.effective_chunk_size();
        let plan = pre_crash_fs.build_pre_crash_plan();
        let plan_ref = &plan;
        let check_ref = &check;

        let next_seed = AtomicU64::new(0);
        let min_failing_seed = AtomicU64::new(u64::MAX);

        let run_worker = || -> (SweepStats, Option<(u64, TornSectorMask)>) {
            let mut local_stats = SweepStats::default();
            let mut best: Option<(u64, TornSectorMask)> = None;
            while let Some((start, end)) =
                claim_seed_chunk(&next_seed, &min_failing_seed, cuts, chunk_size)
            {
                for seed in start..end {
                    if seed >= min_failing_seed.load(Ordering::Acquire) {
                        break;
                    }
                    let (crashed, receipt) = pre_crash_fs.crash_fork_readonly(seed, plan_ref);
                    local_stats.cuts += 1;
                    local_stats.total_landed_sector_ops += receipt.landed_sector_ops as u64;
                    local_stats.total_reverted_dentries += receipt.reverted_dentries as u64;
                    if check_ref(&crashed, seed).is_err() {
                        min_failing_seed.fetch_min(seed, Ordering::AcqRel);
                        if best.as_ref().is_none_or(|(b, _)| seed < *b) {
                            best = Some((seed, receipt.mask));
                        }
                        break;
                    }
                }
            }
            (local_stats, best)
        };

        let mut worker_results: Vec<(SweepStats, Option<(u64, TornSectorMask)>)> = (0
            ..effective_workers)
            .map(|_| (SweepStats::default(), None))
            .collect();
        if effective_workers == 1 {
            worker_results[0] = run_worker();
        } else {
            std::thread::scope(|scope| {
                let (main_slot, helper_slots) = worker_results.split_first_mut().unwrap();
                let mut handles = Vec::with_capacity(helper_slots.len());
                for (idx, slot) in helper_slots.iter_mut().enumerate() {
                    let spawn_res = std::thread::Builder::new()
                        .name(format!("faultvfs-w{}", idx + 1))
                        .spawn_scoped(scope, || {
                            *slot = run_worker();
                        });
                    if let Ok(h) = spawn_res {
                        handles.push(h);
                    }
                }
                *main_slot = run_worker();
                join_scoped_handles(handles);
            });
        }

        let winning_seed = min_failing_seed.load(Ordering::Acquire);
        if winning_seed == u64::MAX {
            let mut total = SweepStats::default();
            for (st, _) in worker_results {
                total.cuts += st.cuts;
                total.total_landed_sector_ops += st.total_landed_sector_ops;
                total.total_reverted_dentries += st.total_reverted_dentries;
            }
            return Ok(total);
        }

        let (_, win_mask) = worker_results
            .into_iter()
            .filter_map(|(_, b)| b)
            .find(|(s, _)| *s == winning_seed)
            .expect("winning sweep failure candidate must exist");
        let full_trace = pre_crash_fs.trace().with_crash_mask(winning_seed, win_mask);
        let minimized = shrink_failing_trace(&full_trace, |cand| check_ref(cand, winning_seed));
        Err(ExplorationFailure {
            failing_seed: winning_seed,
            seeds_tested: winning_seed + 1,
            minimized: Box::new(minimized),
        })
    }

    /// Runs a multi-seed exploration campaign using default [`ParallelConfig`] and returns both
    /// the exploration result and a deterministic [`CrashCampaignSummary`].
    pub fn run_campaign<W, C>(
        &self,
        seeds: u64,
        workload: W,
        check: C,
    ) -> (Result<(), ExplorationFailure>, CrashCampaignSummary)
    where
        W: Fn(&mut SimFs, u64) -> io::Result<()> + Sync,
        C: Fn(&SimFs) -> Result<(), String> + Sync,
    {
        self.run_campaign_with_config(seeds, ParallelConfig::default(), workload, check)
    }

    /// Runs a multi-seed exploration campaign with explicit [`ParallelConfig`], measuring wall time
    /// strictly outside [`SimFs`]/[`crate::SimClock`] and merging per-seed metrics deterministically.
    pub fn run_campaign_with_config<W, C>(
        &self,
        seeds: u64,
        pcfg: ParallelConfig,
        workload: W,
        check: C,
    ) -> (Result<(), ExplorationFailure>, CrashCampaignSummary)
    where
        W: Fn(&mut SimFs, u64) -> io::Result<()> + Sync,
        C: Fn(&SimFs) -> Result<(), String> + Sync,
    {
        let started = Instant::now();
        if seeds == 0 {
            let elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            return (Ok(()), CampaignCollector::new().finish(elapsed_ns, 0));
        }
        let effective_workers = pcfg.effective_workers(seeds);
        let chunk_size = pcfg.effective_chunk_size();

        struct SeedMetric {
            seed: u64,
            state_hash: u64,
            ops_executed: u64,
            landed_sector_ops: usize,
            reverted_dentries: usize,
            failure_classes: Option<BTreeSet<WriteBarrierViolationClass>>,
        }
        enum CampaignCandidate {
            WorkloadIoErr { trace: OpTrace, message: String },
            CheckFailed { trace: OpTrace },
        }

        let next_seed = AtomicU64::new(0);
        let min_failing_seed = AtomicU64::new(u64::MAX);
        let workload_ref = &workload;
        let check_ref = &check;
        let cfg_ref = &self.cfg;

        let run_worker = || -> (Vec<SeedMetric>, Option<(u64, CampaignCandidate)>) {
            let mut local_metrics = Vec::new();
            let mut best: Option<(u64, CampaignCandidate)> = None;
            while let Some((start, end)) =
                claim_seed_chunk(&next_seed, &min_failing_seed, seeds, chunk_size)
            {
                for seed in start..end {
                    if seed >= min_failing_seed.load(Ordering::Acquire) {
                        break;
                    }
                    let mut fs = SimFs::new(cfg_ref.clone(), seed);
                    if let Err(e) = workload_ref(&mut fs, seed) {
                        min_failing_seed.fetch_min(seed, Ordering::AcqRel);
                        let ops_executed = fs.trace().records.len() as u64;
                        let empty_receipt = CrashReceipt {
                            crash_seed: seed,
                            mask: TornSectorMask::new(Vec::new(), None),
                            landed_sector_ops: 0,
                            total_dirty_sector_ops: 0,
                            reverted_dentries: 0,
                        };
                        let classes = WriteBarrierViolationClass::classify(
                            &empty_receipt,
                            fs.has_pending_size_barrier(),
                            true,
                        );
                        local_metrics.push(SeedMetric {
                            seed,
                            state_hash: fs.state_hash(),
                            ops_executed,
                            landed_sector_ops: 0,
                            reverted_dentries: 0,
                            failure_classes: Some(classes),
                        });
                        let trace = fs.trace().with_crash_seed(seed);
                        let message = format!("workload io error on seed {seed}: {e}");
                        if best.as_ref().is_none_or(|(b, _)| seed < *b) {
                            best =
                                Some((seed, CampaignCandidate::WorkloadIoErr { trace, message }));
                        }
                        break;
                    }
                    let ops_executed = fs.trace().records.len() as u64;
                    let has_size_barrier = fs.has_pending_size_barrier();
                    let (crashed, receipt) = fs.crash_fork(seed);
                    let state_hash = crashed.state_hash();
                    let failed = check_ref(&crashed).is_err();
                    let failure_classes = if failed {
                        Some(WriteBarrierViolationClass::classify(
                            &receipt,
                            has_size_barrier,
                            false,
                        ))
                    } else {
                        None
                    };
                    local_metrics.push(SeedMetric {
                        seed,
                        state_hash,
                        ops_executed,
                        landed_sector_ops: receipt.landed_sector_ops,
                        reverted_dentries: receipt.reverted_dentries,
                        failure_classes,
                    });
                    if failed {
                        min_failing_seed.fetch_min(seed, Ordering::AcqRel);
                        let trace = fs.trace().with_crash_mask(seed, receipt.mask);
                        if best.as_ref().is_none_or(|(b, _)| seed < *b) {
                            best = Some((seed, CampaignCandidate::CheckFailed { trace }));
                        }
                        break;
                    }
                }
            }
            (local_metrics, best)
        };

        type CampaignWorkerResult = (Vec<SeedMetric>, Option<(u64, CampaignCandidate)>);
        let mut worker_results: Vec<CampaignWorkerResult> =
            (0..effective_workers).map(|_| (Vec::new(), None)).collect();
        if effective_workers == 1 {
            worker_results[0] = run_worker();
        } else {
            std::thread::scope(|scope| {
                let (main_slot, helper_slots) = worker_results.split_first_mut().unwrap();
                let mut handles = Vec::with_capacity(helper_slots.len());
                for (idx, slot) in helper_slots.iter_mut().enumerate() {
                    let spawn_res = std::thread::Builder::new()
                        .name(format!("faultvfs-c{}", idx + 1))
                        .spawn_scoped(scope, || {
                            *slot = run_worker();
                        });
                    if let Ok(h) = spawn_res {
                        handles.push(h);
                    }
                }
                *main_slot = run_worker();
                join_scoped_handles(handles);
            });
        }

        let winning_seed = min_failing_seed.load(Ordering::Acquire);
        let mut collector = CampaignCollector::new();
        let mut winner: Option<CampaignCandidate> = None;
        for (metrics, cand) in worker_results {
            for m in metrics {
                if m.seed <= winning_seed {
                    collector.record_seed(
                        m.state_hash,
                        m.ops_executed,
                        m.landed_sector_ops,
                        m.reverted_dentries,
                    );
                    if let Some(classes) = m.failure_classes {
                        collector.record_failure(&classes);
                    }
                }
            }
            if let Some((s, c)) = cand {
                if s == winning_seed {
                    winner = Some(c);
                }
            }
        }

        let res = if winning_seed == u64::MAX {
            Ok(())
        } else {
            match winner.expect("winning campaign candidate must exist") {
                CampaignCandidate::WorkloadIoErr { trace, message } => {
                    let orig_ops = trace.records.len();
                    collector.record_minimized(orig_ops, orig_ops);
                    Err(ExplorationFailure {
                        failing_seed: winning_seed,
                        seeds_tested: winning_seed + 1,
                        minimized: Box::new(MinimizedFailure {
                            ops: trace.records.clone(),
                            trace,
                            crash_seed: winning_seed,
                            mask: TornSectorMask::new(Vec::new(), None),
                            failure_message: message,
                            original_op_count: orig_ops,
                            original_landed_bits: 0,
                            evaluations: 1,
                        }),
                    })
                }
                CampaignCandidate::CheckFailed { trace } => {
                    let minimized = shrink_failing_trace(&trace, check_ref);
                    collector.record_minimized(minimized.original_op_count, minimized.ops.len());
                    Err(ExplorationFailure {
                        failing_seed: winning_seed,
                        seeds_tested: winning_seed + 1,
                        minimized: Box::new(minimized),
                    })
                }
            }
        };

        let elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        (res, collector.finish(elapsed_ns, effective_workers))
    }

    /// Sweeps `cuts` seeded power cuts from `pre_crash_fs` using default [`ParallelConfig`] and
    /// returns both the sweep result and a deterministic [`CrashCampaignSummary`].
    pub fn sweep_power_cuts_with_summary<C>(
        &self,
        pre_crash_fs: &SimFs,
        cuts: u64,
        check: C,
    ) -> (Result<SweepStats, ExplorationFailure>, CrashCampaignSummary)
    where
        C: Fn(&SimFs, u64) -> Result<(), String> + Sync,
    {
        self.sweep_power_cuts_with_summary_config(
            pre_crash_fs,
            cuts,
            ParallelConfig::default(),
            check,
        )
    }

    /// Sweeps `cuts` seeded power cuts with explicit [`ParallelConfig`], returning deterministic
    /// coverage metrics invariant across worker counts.
    pub fn sweep_power_cuts_with_summary_config<C>(
        &self,
        pre_crash_fs: &SimFs,
        cuts: u64,
        pcfg: ParallelConfig,
        check: C,
    ) -> (Result<SweepStats, ExplorationFailure>, CrashCampaignSummary)
    where
        C: Fn(&SimFs, u64) -> Result<(), String> + Sync,
    {
        let started = Instant::now();
        if cuts == 0 {
            let elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            return (
                Ok(SweepStats::default()),
                CampaignCollector::new().finish(elapsed_ns, 0),
            );
        }
        let effective_workers = pcfg.effective_workers(cuts);
        let chunk_size = pcfg.effective_chunk_size();
        let plan = pre_crash_fs.build_pre_crash_plan();
        let plan_ref = &plan;
        let check_ref = &check;
        let has_size_barrier = pre_crash_fs.has_pending_size_barrier();
        let ops_per_cut = (pre_crash_fs.trace().records.len() as u64).max(1);

        struct CutMetric {
            seed: u64,
            state_hash: u64,
            landed_sector_ops: usize,
            reverted_dentries: usize,
            failure_classes: Option<BTreeSet<WriteBarrierViolationClass>>,
        }

        let next_seed = AtomicU64::new(0);
        let min_failing_seed = AtomicU64::new(u64::MAX);

        let run_worker = || -> (Vec<CutMetric>, Option<(u64, TornSectorMask)>) {
            let mut local_metrics = Vec::new();
            let mut best: Option<(u64, TornSectorMask)> = None;
            while let Some((start, end)) =
                claim_seed_chunk(&next_seed, &min_failing_seed, cuts, chunk_size)
            {
                for seed in start..end {
                    if seed >= min_failing_seed.load(Ordering::Acquire) {
                        break;
                    }
                    let (crashed, receipt) = pre_crash_fs.crash_fork_readonly(seed, plan_ref);
                    let state_hash = crashed.state_hash();
                    let failed = check_ref(&crashed, seed).is_err();
                    let failure_classes = if failed {
                        Some(WriteBarrierViolationClass::classify(
                            &receipt,
                            has_size_barrier,
                            false,
                        ))
                    } else {
                        None
                    };
                    local_metrics.push(CutMetric {
                        seed,
                        state_hash,
                        landed_sector_ops: receipt.landed_sector_ops,
                        reverted_dentries: receipt.reverted_dentries,
                        failure_classes,
                    });
                    if failed {
                        min_failing_seed.fetch_min(seed, Ordering::AcqRel);
                        if best.as_ref().is_none_or(|(b, _)| seed < *b) {
                            best = Some((seed, receipt.mask));
                        }
                        break;
                    }
                }
            }
            (local_metrics, best)
        };

        type SweepWorkerResult = (Vec<CutMetric>, Option<(u64, TornSectorMask)>);
        let mut worker_results: Vec<SweepWorkerResult> =
            (0..effective_workers).map(|_| (Vec::new(), None)).collect();
        if effective_workers == 1 {
            worker_results[0] = run_worker();
        } else {
            std::thread::scope(|scope| {
                let (main_slot, helper_slots) = worker_results.split_first_mut().unwrap();
                let mut handles = Vec::with_capacity(helper_slots.len());
                for (idx, slot) in helper_slots.iter_mut().enumerate() {
                    let spawn_res = std::thread::Builder::new()
                        .name(format!("faultvfs-s{}", idx + 1))
                        .spawn_scoped(scope, || {
                            *slot = run_worker();
                        });
                    if let Ok(h) = spawn_res {
                        handles.push(h);
                    }
                }
                *main_slot = run_worker();
                join_scoped_handles(handles);
            });
        }

        let winning_seed = min_failing_seed.load(Ordering::Acquire);
        let mut collector = CampaignCollector::new();
        let mut stats = SweepStats::default();
        let mut win_mask: Option<TornSectorMask> = None;
        for (metrics, cand) in worker_results {
            for m in metrics {
                if m.seed <= winning_seed {
                    collector.record_seed(
                        m.state_hash,
                        ops_per_cut,
                        m.landed_sector_ops,
                        m.reverted_dentries,
                    );
                    stats.cuts += 1;
                    stats.total_landed_sector_ops += m.landed_sector_ops as u64;
                    stats.total_reverted_dentries += m.reverted_dentries as u64;
                    if let Some(classes) = m.failure_classes {
                        collector.record_failure(&classes);
                    }
                }
            }
            if let Some((s, mask)) = cand {
                if s == winning_seed {
                    win_mask = Some(mask);
                }
            }
        }

        let res = if winning_seed == u64::MAX {
            Ok(stats)
        } else {
            let mask = win_mask.expect("winning sweep mask must exist");
            let full_trace = pre_crash_fs.trace().with_crash_mask(winning_seed, mask);
            let minimized = shrink_failing_trace(&full_trace, |cand| check_ref(cand, winning_seed));
            collector.record_minimized(minimized.original_op_count, minimized.ops.len());
            Err(ExplorationFailure {
                failing_seed: winning_seed,
                seeds_tested: winning_seed + 1,
                minimized: Box::new(minimized),
            })
        };

        let elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        (res, collector.finish(elapsed_ns, effective_workers))
    }
}

/// Joins every spawned scoped worker thread and re-raises the first panic payload, if any.
fn join_scoped_handles(handles: Vec<std::thread::ScopedJoinHandle<'_, ()>>) {
    let mut first_panic: Option<Box<dyn std::any::Any + Send>> = None;
    for h in handles {
        if let Err(payload) = h.join() {
            if first_panic.is_none() {
                first_panic = Some(payload);
            }
        }
    }
    if let Some(payload) = first_panic {
        std::panic::resume_unwind(payload);
    }
}

/// Overflow-safe CAS chunk claimer bounded by `seeds` and `min_failing_seed`.
pub(crate) fn claim_seed_chunk(
    next_seed: &AtomicU64,
    min_failing_seed: &AtomicU64,
    seeds: u64,
    chunk_size: u64,
) -> Option<(u64, u64)> {
    let eff_chunk = chunk_size.max(1);
    let mut cur = next_seed.load(Ordering::Relaxed);
    loop {
        let bound = min_failing_seed.load(Ordering::Acquire);
        if cur >= seeds || cur >= bound {
            return None;
        }
        let end = cur.saturating_add(eff_chunk).min(seeds).min(bound);
        if end <= cur {
            return None;
        }
        match next_seed.compare_exchange_weak(cur, end, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Some((cur, end)),
            Err(actual) => cur = actual,
        }
    }
}

/// Fallible variant of [`shrink_failing_trace`] returning `Err` if `trace` cannot replay or does not fail `check`.
pub fn try_shrink_failing_trace<F>(trace: &OpTrace, mut check: F) -> Result<MinimizedFailure, Error>
where
    F: FnMut(&SimFs) -> Result<(), String>,
{
    let pre = trace.replay()?;
    let (post, _) = match &trace.crash_mask {
        Some(m) => pre.crash_fork_with_mask(trace.crash_seed, m.clone()),
        None => pre.crash_fork(trace.crash_seed),
    };
    if check(&post).is_ok() {
        return Err(Error::ReplayFailed(String::from(
            "trace does not fail check after crash_fork",
        )));
    }
    Ok(shrink_failing_trace(trace, check))
}

#[derive(Clone, Copy, Debug, Default)]
struct OriginOutcome {
    landed: bool,
    corrupt_xor: Option<u8>,
    partial_split: Option<u16>,
}

type OriginMaskMap = BTreeMap<(usize, u32), OriginOutcome>;

/// Minimizes a failing [`OpTrace`] via Zeller's `ddmin` across both operations and crash-mask bits.
pub fn shrink_failing_trace<F>(trace: &OpTrace, mut check: F) -> MinimizedFailure
where
    F: FnMut(&SimFs) -> Result<(), String>,
{
    let original_op_count = trace.records.len();
    let mut evaluations = 0usize;

    let Ok(orig_pre) = trace.replay() else {
        let fallback_mask = trace
            .crash_mask
            .clone()
            .unwrap_or_else(|| TornSectorMask::new(Vec::new(), None));
        return MinimizedFailure {
            ops: trace.records.clone(),
            trace: trace.clone(),
            crash_seed: trace.crash_seed,
            original_landed_bits: fallback_mask.landed_count(),
            mask: fallback_mask,
            failure_message: String::from("trace failed initial replay; returned unminimized"),
            original_op_count,
            evaluations: 0,
        };
    };

    evaluations += 1;
    let require_pre_ok = check(&orig_pre).is_ok();

    let (orig_post, orig_receipt) = match &trace.crash_mask {
        Some(m) => orig_pre.crash_fork_with_mask(trace.crash_seed, m.clone()),
        None => orig_pre.crash_fork(trace.crash_seed),
    };
    let original_landed_bits = orig_receipt.mask.landed_count();
    let orig_all_dirty = orig_pre.all_dirty_origins();
    let orig_origins = orig_pre.surviving_dirty_origins();
    let mut origin_map: OriginMaskMap = BTreeMap::new();
    for key in &orig_all_dirty {
        origin_map.insert(*key, OriginOutcome::default());
    }
    for (slot, (key, _)) in orig_origins.iter().enumerate() {
        let landed = orig_receipt.mask.is_landed(slot);
        let corrupt_xor = orig_receipt
            .mask
            .corrupt_tail()
            .and_then(|(ti, x)| (ti == slot).then_some(x));
        let partial_split = orig_receipt.mask.partial_split(slot);
        origin_map.insert(
            *key,
            OriginOutcome {
                landed,
                corrupt_xor,
                partial_split,
            },
        );
    }
    let mut dentry_origin_map: BTreeMap<DentryOriginKey, bool> = BTreeMap::new();
    if trace.config.torn_policy == TornPolicy::PartialSectorReorder {
        for (dir_ino, keys) in orig_pre.surviving_dentry_origins() {
            let k_dir = orig_receipt.mask.dir_dentry_prefix(dir_ino).min(keys.len());
            for (idx, key) in keys.into_iter().enumerate() {
                dentry_origin_map.insert(key, idx < k_dir);
            }
        }
    }

    let crash_seed = trace.crash_seed;
    let mut verified_ops = trace.records.clone();
    let mut verified_mask = orig_receipt.mask.clone();
    evaluations += 1;
    let mut verified_msg = match check(&orig_post) {
        Err(msg) => msg,
        Ok(()) => {
            let unmin = trace
                .clone()
                .with_crash_mask(crash_seed, verified_mask.clone());
            return MinimizedFailure {
                ops: verified_ops,
                trace: unmin,
                crash_seed,
                mask: verified_mask,
                failure_message: String::from("trace did not fail check; returned unminimized"),
                original_op_count,
                original_landed_bits,
                evaluations,
            };
        }
    };

    // Phase 1: Zeller ddmin over original OpRecord indices, projecting exact original mask bits.
    let initial_indices: Vec<usize> = (0..original_op_count).collect();
    let _ = ddmin(initial_indices, |cand_indices| {
        let (realized_indices, realized_ops, pre_fs) = realize_valid_indexed_ops(
            &trace.config,
            trace.root_seed,
            &trace.records,
            cand_indices,
        )?;
        if realized_indices.len() >= cand_indices.len() && cand_indices.len() == original_op_count {
            return None;
        }
        if require_pre_ok {
            evaluations += 1;
            if check(&pre_fs).is_err() {
                return None;
            }
        }
        let cand_origins = pre_fs.surviving_dirty_origins();
        let cand_dentries = if trace.config.torn_policy == TornPolicy::PartialSectorReorder {
            pre_fs.surviving_dentry_origins()
        } else {
            Vec::new()
        };
        let proj_mask = project_mask(
            &cand_origins,
            &origin_map,
            &cand_dentries,
            &dentry_origin_map,
            trace.config.torn_policy,
        );
        let (post_fs, _) = pre_fs.crash_fork_with_mask(crash_seed, proj_mask.clone());
        evaluations += 1;
        if let Err(msg) = check(&post_fs) {
            verified_ops = realized_ops;
            verified_mask = proj_mask;
            verified_msg = msg;
            return Some(realized_indices);
        }
        None
    });

    // Canonicalize FileId/DirId handles and verify replay + failure before accepting canonicalization.
    let canon_candidate = canonicalize_handles(&verified_ops);
    let canon_trace = OpTrace::new(
        trace.config.clone(),
        trace.root_seed,
        canon_candidate.clone(),
    );
    let (mut final_ops, min_pre) = if let Ok(c_pre) = canon_trace.replay() {
        let pre_ok = !require_pre_ok || check(&c_pre).is_ok();
        let (c_post, _) = c_pre.crash_fork_with_mask(crash_seed, verified_mask.clone());
        evaluations += 1 + usize::from(require_pre_ok);
        if pre_ok && check(&c_post).is_err() {
            (canon_candidate, c_pre)
        } else {
            let fallback_trace =
                OpTrace::new(trace.config.clone(), trace.root_seed, verified_ops.clone());
            match fallback_trace.replay() {
                Ok(f_pre) => (verified_ops, f_pre),
                Err(_) => (trace.records.clone(), orig_pre.clone()),
            }
        }
    } else {
        let fallback_trace =
            OpTrace::new(trace.config.clone(), trace.root_seed, verified_ops.clone());
        match fallback_trace.replay() {
            Ok(f_pre) => (verified_ops, f_pre),
            Err(_) => (trace.records.clone(), orig_pre.clone()),
        }
    };

    // Phase 2: Minimize set bits in TornSectorMask while respecting TornPolicy invariants.
    let cand_origins = min_pre.surviving_dirty_origins();
    let total_dirty = cand_origins.len();
    match trace.config.torn_policy {
        TornPolicy::AtomicSectorSubset => {
            let set_indices = verified_mask.set_bit_indices();
            let _ = ddmin(set_indices, |kept_indices| {
                let mut bits = vec![false; total_dirty];
                for &idx in kept_indices {
                    if idx < total_dirty {
                        bits[idx] = true;
                    }
                }
                let cand_mask = TornSectorMask::new(bits, None);
                let (post_fs, _) = min_pre.crash_fork_with_mask(crash_seed, cand_mask.clone());
                evaluations += 1;
                if let Err(msg) = check(&post_fs) {
                    verified_mask = cand_mask;
                    verified_msg = msg;
                    Some(kept_indices.to_vec())
                } else {
                    None
                }
            });
        }
        TornPolicy::PrefixSectorsOnly => {
            let cur_k = verified_mask.landed_count();
            for k in 0..cur_k {
                let mut bits = vec![false; total_dirty];
                bits[..k].fill(true);
                let cand_mask = TornSectorMask::new(bits, None);
                let (post_fs, _) = min_pre.crash_fork_with_mask(crash_seed, cand_mask.clone());
                evaluations += 1;
                if let Err(msg) = check(&post_fs) {
                    verified_mask = cand_mask;
                    verified_msg = msg;
                    break;
                }
            }
        }
        TornPolicy::CorruptFinalTornSector(raw_xor) => {
            let eff = if raw_xor == 0 { 0xFF } else { raw_xor };
            let cur_len = verified_mask.landed_count();
            for (torn_idx, &(_, is_write)) in cand_origins
                .iter()
                .enumerate()
                .take(cur_len.min(total_dirty))
            {
                if !is_write {
                    continue;
                }
                let mut bits = vec![false; total_dirty];
                bits[..=torn_idx].fill(true);
                let cand_mask = TornSectorMask::new(bits, Some((torn_idx, eff)));
                let (post_fs, _) = min_pre.crash_fork_with_mask(crash_seed, cand_mask.clone());
                evaluations += 1;
                if let Err(msg) = check(&post_fs) {
                    verified_mask = cand_mask;
                    verified_msg = msg;
                    break;
                }
            }
        }
        TornPolicy::PartialSectorReorder => {
            // 2a. Minimize landed dirty-op bits while preserving partial_splits for kept bits & dir prefixes.
            let set_indices = verified_mask.set_bit_indices();
            let _ = ddmin(set_indices, |kept_indices| {
                let mut bits = vec![false; total_dirty];
                let mut kept_splits = BTreeMap::new();
                for &idx in kept_indices {
                    if idx < total_dirty {
                        bits[idx] = true;
                        if let Some(sp) = verified_mask.partial_split(idx) {
                            kept_splits.insert(idx, sp);
                        }
                    }
                }
                let cand_mask = TornSectorMask::new(bits, None)
                    .with_partial_splits(kept_splits)
                    .with_dir_dentry_prefixes(verified_mask.dir_dentry_prefixes().clone());
                let (post_fs, _) = min_pre.crash_fork_with_mask(crash_seed, cand_mask.clone());
                evaluations += 1;
                if let Err(msg) = check(&post_fs) {
                    verified_mask = cand_mask;
                    verified_msg = msg;
                    Some(kept_indices.to_vec())
                } else {
                    None
                }
            });

            // 2b. Minimize partial_splits (remove sub-sector splits that are not needed to reproduce).
            let split_keys: Vec<usize> = verified_mask.partial_splits().keys().copied().collect();
            for slot in split_keys {
                let mut reduced_splits = verified_mask.partial_splits().clone();
                reduced_splits.remove(&slot);
                let cand_mask = TornSectorMask::new(verified_mask.bits().to_vec(), None)
                    .with_partial_splits(reduced_splits)
                    .with_dir_dentry_prefixes(verified_mask.dir_dentry_prefixes().clone());
                let (post_fs, _) = min_pre.crash_fork_with_mask(crash_seed, cand_mask.clone());
                evaluations += 1;
                if let Err(msg) = check(&post_fs) {
                    verified_mask = cand_mask;
                    verified_msg = msg;
                }
            }

            // 2c. Minimize dir_dentry_prefixes (shrink each directory's prefix_len toward 0).
            let dir_keys: Vec<(u64, usize)> = verified_mask
                .dir_dentry_prefixes()
                .iter()
                .map(|(&ino, &k)| (ino, k))
                .collect();
            for (dir_ino, cur_k) in dir_keys {
                for cand_k in 0..cur_k {
                    let mut reduced_dirs = verified_mask.dir_dentry_prefixes().clone();
                    if cand_k == 0 {
                        reduced_dirs.remove(&dir_ino);
                    } else {
                        reduced_dirs.insert(dir_ino, cand_k);
                    }
                    let cand_mask = TornSectorMask::new(verified_mask.bits().to_vec(), None)
                        .with_partial_splits(verified_mask.partial_splits().clone())
                        .with_dir_dentry_prefixes(reduced_dirs);
                    let (post_fs, _) = min_pre.crash_fork_with_mask(crash_seed, cand_mask.clone());
                    evaluations += 1;
                    if let Err(msg) = check(&post_fs) {
                        verified_mask = cand_mask;
                        verified_msg = msg;
                        break;
                    }
                }
            }
        }
    }

    // Final end-to-end verification before returning.
    let final_trace = OpTrace::new(trace.config.clone(), trace.root_seed, final_ops.clone())
        .with_crash_mask(crash_seed, verified_mask.clone());
    if let Ok(re_pre) = final_trace.replay() {
        let (re_post, _) = re_pre.crash_fork_with_mask(crash_seed, verified_mask.clone());
        if let Err(msg) = check(&re_post) {
            verified_msg = msg;
        } else {
            final_ops = trace.records.clone();
            verified_mask = orig_receipt.mask;
        }
    }
    let out_trace = OpTrace::new(trace.config.clone(), trace.root_seed, final_ops.clone())
        .with_crash_mask(crash_seed, verified_mask.clone());
    MinimizedFailure {
        ops: final_ops,
        trace: out_trace,
        crash_seed,
        mask: verified_mask,
        failure_message: verified_msg,
        original_op_count,
        original_landed_bits,
        evaluations,
    }
}

fn project_mask(
    cand_origins: &[((usize, u32), bool)],
    origin_map: &OriginMaskMap,
    cand_dentries: &[(u64, Vec<DentryOriginKey>)],
    dentry_origin_map: &BTreeMap<DentryOriginKey, bool>,
    policy: TornPolicy,
) -> TornSectorMask {
    let total = cand_origins.len();
    let mut bits = vec![false; total];
    let mut tail: Option<(usize, u8)> = None;
    let mut splits: BTreeMap<usize, u16> = BTreeMap::new();
    for (i, (key, is_write)) in cand_origins.iter().enumerate() {
        if let Some(&outcome) = origin_map.get(key) {
            bits[i] = outcome.landed;
            if *is_write {
                if let Some(xor) = outcome.corrupt_xor {
                    tail = Some((i, xor));
                }
                if outcome.landed {
                    if let Some(sp) = outcome.partial_split {
                        splits.insert(i, sp);
                    }
                }
            }
        } else {
            // Op was already flushed to BlockDisk via sync_all/sync_data before crash in the original run.
            bits[i] = true;
        }
    }
    match policy {
        TornPolicy::AtomicSectorSubset => TornSectorMask::new(bits, None),
        TornPolicy::PrefixSectorsOnly => {
            let prefix_len = bits.iter().take_while(|&&b| b).count();
            let mut pbits = vec![false; total];
            pbits[..prefix_len].fill(true);
            TornSectorMask::new(pbits, None)
        }
        TornPolicy::CorruptFinalTornSector(raw_xor) => {
            let eff = if raw_xor == 0 { 0xFF } else { raw_xor };
            if let Some((ti, xor)) = tail {
                let mut cbits = vec![false; total];
                cbits[..=ti].fill(true);
                TornSectorMask::new(cbits, Some((ti, xor)))
            } else if let Some(last_landed_write) = cand_origins
                .iter()
                .enumerate()
                .rev()
                .find_map(|(i, &(_, w))| (bits[i] && w).then_some(i))
            {
                let mut cbits = vec![false; total];
                cbits[..=last_landed_write].fill(true);
                TornSectorMask::new(cbits, Some((last_landed_write, eff)))
            } else {
                TornSectorMask::new(vec![false; total], None)
            }
        }
        TornPolicy::PartialSectorReorder => {
            let mut dir_prefixes = BTreeMap::new();
            for (dir_ino, keys) in cand_dentries {
                let prefix_len = keys
                    .iter()
                    .take_while(|k| dentry_origin_map.get(*k).copied().unwrap_or(false))
                    .count();
                if prefix_len > 0 {
                    dir_prefixes.insert(*dir_ino, prefix_len);
                }
            }
            TornSectorMask::new(bits, None)
                .with_partial_splits(splits)
                .with_dir_dentry_prefixes(dir_prefixes)
        }
    }
}

fn realize_valid_indexed_ops(
    cfg: &SimConfig,
    root_seed: u64,
    all_records: &[OpRecord],
    indices: &[usize],
) -> Option<(Vec<usize>, Vec<OpRecord>, SimFs)> {
    let mut fs = SimFs::new_untraced(cfg.clone(), root_seed);
    let mut open_files = BTreeSet::new();
    let mut open_dirs = BTreeSet::new();
    let mut out_indices = Vec::with_capacity(indices.len());
    let mut out_ops = Vec::with_capacity(indices.len());

    for &orig_idx in indices {
        let rec = all_records.get(orig_idx)?;
        match &rec.kind {
            OpKind::Pwrite { fd, .. }
            | OpKind::SetLen { fd, .. }
            | OpKind::Ftruncate { fd, .. }
            | OpKind::Fallocate { fd, .. }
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
        // Snapshot pre-step SimFs if op is multi-step (`CreateDir { all: true }`, `Pwrite`, `Ftruncate`,
        // `Fallocate`) or expected_ok == false, so any mismatched outcome rolls back cleanly.
        let backup = if matches!(
            rec.kind,
            OpKind::CreateDir { all: true, .. }
                | OpKind::Pwrite { .. }
                | OpKind::Ftruncate { .. }
                | OpKind::Fallocate { .. }
        ) || !rec.expected_ok
        {
            Some((fs.clone(), open_files.clone(), open_dirs.clone()))
        } else {
            None
        };
        fs.set_current_op_idx(orig_idx);
        let ok = fs.apply_replayed_op(&rec.kind, rec.expected_ok);
        if ok != rec.expected_ok {
            if let Some((prev_fs, prev_f, prev_d)) = backup {
                fs = prev_fs;
                open_files = prev_f;
                open_dirs = prev_d;
            }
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
            OpKind::Crash { .. } if ok => {
                open_files.clear();
                open_dirs.clear();
            }
            _ => {}
        }
        fs.push_trace_record(rec.clone());
        out_indices.push(orig_idx);
        out_ops.push(rec.clone());
    }
    Some((out_indices, out_ops, fs))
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
            OpKind::Ftruncate { fd, size } => OpKind::Ftruncate {
                fd: file_map.get(fd).copied().unwrap_or(*fd),
                size: *size,
            },
            OpKind::Fallocate {
                fd,
                mode,
                offset,
                len,
            } => OpKind::Fallocate {
                fd: file_map.get(fd).copied().unwrap_or(*fd),
                mode: *mode,
                offset: *offset,
                len: *len,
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
            OpKind::Crash { crash_seed, mask } => {
                file_map.clear();
                dir_map.clear();
                next_id = 1;
                OpKind::Crash {
                    crash_seed: *crash_seed,
                    mask: mask.clone(),
                }
            }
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
