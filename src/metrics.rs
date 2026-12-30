use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::json_util::write_json_str;
use crate::CrashReceipt;

/// Deterministic receipt-based **heuristic** write-barrier anomaly classification.
///
/// Tags all write-barrier anomalies observable on a failing cut from its [`CrashReceipt`] counters,
/// mask shape, pending size-barrier metadata, and I/O fault indicator. This classifier is a
/// deterministic diagnostic heuristic for coverage reporting and does not claim formal causal
/// root-cause proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum WriteBarrierViolationClass {
    /// One or more un-`sync_dir`ed directory entries reverted during the power cut.
    MissingDirSync,
    /// One or more dirty file ops did not land (`landed_sector_ops < total_dirty_sector_ops`).
    MissingFileSync,
    /// A later dirty op landed while an earlier dirty op remained unlanded (non-prefix gap).
    OutOfOrderSectorWriteback,
    /// A sector experienced XOR corruption (`corrupt_tail`) or sub-sector partial tear (`partial_splits`).
    TornSectorCorruption,
    /// An un-synced inode size metadata barrier (`set_len` / `ftruncate` / `sync_data` growth) was pending.
    MetadataSizeRollback,
    /// The workload failed directly due to a scheduled or runtime I/O error.
    ScheduledIoFault,
    /// Check failed on a clean disk state without any observable write-barrier anomaly.
    InvariantViolation,
}

impl WriteBarrierViolationClass {
    /// Returns the stable `snake_case` JSON label for this violation class.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingDirSync => "missing_dir_sync",
            Self::MissingFileSync => "missing_file_sync",
            Self::OutOfOrderSectorWriteback => "out_of_order_sector_writeback",
            Self::TornSectorCorruption => "torn_sector_corruption",
            Self::MetadataSizeRollback => "metadata_size_rollback",
            Self::ScheduledIoFault => "scheduled_io_fault",
            Self::InvariantViolation => "invariant_violation",
        }
    }

    /// Deterministically tags all write-barrier anomalies present on a failing cut.
    ///
    /// This is a receipt-based heuristic classifier (not a formal causal proof): multiple classes
    /// may be returned together when multiple anomalies coincide on the failing cut, and
    /// [`Self::InvariantViolation`] is returned when no barrier or I/O anomaly is present.
    pub fn classify(
        receipt: &CrashReceipt,
        has_size_barrier: bool,
        is_io_fault: bool,
    ) -> BTreeSet<Self> {
        let mut out = BTreeSet::new();
        if is_io_fault {
            out.insert(Self::ScheduledIoFault);
        }
        if receipt.reverted_dentries > 0 {
            out.insert(Self::MissingDirSync);
        }
        if receipt.total_dirty_sector_ops > 0 {
            if receipt.landed_sector_ops < receipt.total_dirty_sector_ops {
                out.insert(Self::MissingFileSync);
            }
            if receipt.mask.bits().windows(2).any(|w| !w[0] && w[1]) {
                out.insert(Self::OutOfOrderSectorWriteback);
            }
            if receipt.mask.corrupt_tail().is_some() || !receipt.mask.partial_splits().is_empty() {
                out.insert(Self::TornSectorCorruption);
            }
        }
        if has_size_barrier {
            out.insert(Self::MetadataSizeRollback);
        }
        if out.is_empty() {
            out.insert(Self::InvariantViolation);
        }
        out
    }
}

/// Deterministic coverage and fault-injection metrics summary produced by campaign runners.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CrashCampaignSummary {
    pub seeds_explored: u64,
    pub total_ops_executed: u64,
    pub unique_crash_state_hashes: usize,
    pub state_hash_samples_digest: u64,
    pub failures_detected: u64,
    pub distinct_violation_classes: BTreeSet<WriteBarrierViolationClass>,
    pub violation_class_counts: BTreeMap<WriteBarrierViolationClass, u64>,
    pub total_landed_sector_ops: u64,
    pub total_reverted_dentries: u64,
    pub original_op_count: Option<usize>,
    pub minimized_op_count: Option<usize>,
    pub shrink_ratio_ppm: Option<u64>,
    pub elapsed_ns: u64,
    pub throughput_ops_per_sec: u64,
    pub workers_used: usize,
}

impl CrashCampaignSummary {
    /// Returns the fraction of operations removed by `ddmin` in `[0.0, 1.0]`, if minimization ran.
    #[inline]
    pub fn shrink_ratio(&self) -> Option<f64> {
        self.shrink_ratio_ppm.map(|ppm| (ppm as f64) / 1_000_000.0)
    }

    /// Replaces `elapsed_ns` and deterministically recomputes `throughput_ops_per_sec`.
    pub fn with_elapsed_ns(mut self, elapsed_ns: u64) -> Self {
        self.elapsed_ns = elapsed_ns;
        self.throughput_ops_per_sec =
            compute_throughput_ops_per_sec(self.total_ops_executed, elapsed_ns);
        self
    }

    /// Emits canonical deterministic RFC-8259 JSON including host-timing fields.
    pub fn to_json(&self) -> String {
        self.format_json(true)
    }

    /// Emits canonical deterministic RFC-8259 JSON omitting host-timing and worker-count fields
    /// (`elapsed_ns`, `throughput_ops_per_sec`, `workers_used`) so structural coverage compares
    /// byte-for-byte identically across worker counts and machines.
    pub fn to_deterministic_json(&self) -> String {
        self.format_json(false)
    }

    fn format_json(&self, include_host_timing: bool) -> String {
        let mut out = String::with_capacity(512);
        let _ = write!(
            out,
            "{{\"schema\":\"campaign_summary.v1\",\"seeds_explored\":{},\"total_ops_executed\":{},\"unique_crash_state_hashes\":{},\"state_hash_samples_digest\":\"0x{:016x}\",\"failures_detected\":{},\"distinct_violation_classes\":[",
            self.seeds_explored,
            self.total_ops_executed,
            self.unique_crash_state_hashes,
            self.state_hash_samples_digest,
            self.failures_detected,
        );
        for (i, cls) in self.distinct_violation_classes.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write_json_str(&mut out, cls.as_str());
        }
        out.push_str("],\"violation_class_counts\":{");
        for (i, (cls, &cnt)) in self.violation_class_counts.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write_json_str(&mut out, cls.as_str());
            let _ = write!(out, ":{cnt}");
        }
        let _ = write!(
            out,
            "}},\"total_landed_sector_ops\":{},\"total_reverted_dentries\":{},\"original_op_count\":",
            self.total_landed_sector_ops, self.total_reverted_dentries
        );
        write_opt_usize(&mut out, self.original_op_count);
        out.push_str(",\"minimized_op_count\":");
        write_opt_usize(&mut out, self.minimized_op_count);
        out.push_str(",\"shrink_ratio_ppm\":");
        match self.shrink_ratio_ppm {
            Some(ppm) => {
                let _ = write!(out, "{ppm}");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"shrink_ratio\":");
        match self.shrink_ratio_ppm {
            Some(ppm) => {
                let whole = ppm / 1_000_000;
                let frac = ppm % 1_000_000;
                let _ = write!(out, "{whole}.{frac:06}");
            }
            None => out.push_str("null"),
        }
        if include_host_timing {
            let _ = write!(
                out,
                ",\"elapsed_ns\":{},\"throughput_ops_per_sec\":{},\"workers_used\":{}",
                self.elapsed_ns, self.throughput_ops_per_sec, self.workers_used
            );
        }
        out.push('}');
        out
    }
}

/// Incremental deterministic accumulator for building a [`CrashCampaignSummary`].
#[derive(Clone, Debug, Default)]
pub struct CampaignCollector {
    seeds_explored: u64,
    total_ops_executed: u64,
    state_hashes: BTreeSet<u64>,
    failures_detected: u64,
    distinct_violation_classes: BTreeSet<WriteBarrierViolationClass>,
    violation_class_counts: BTreeMap<WriteBarrierViolationClass, u64>,
    total_landed_sector_ops: u64,
    total_reverted_dentries: u64,
    original_op_count: Option<usize>,
    minimized_op_count: Option<usize>,
}

impl CampaignCollector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a single evaluated seed's post-crash state hash and counters.
    pub fn record_seed(
        &mut self,
        state_hash: u64,
        ops_executed: u64,
        landed_sector_ops: usize,
        reverted_dentries: usize,
    ) {
        self.seeds_explored = self.seeds_explored.saturating_add(1);
        self.total_ops_executed = self.total_ops_executed.saturating_add(ops_executed);
        self.state_hashes.insert(state_hash);
        self.total_landed_sector_ops = self
            .total_landed_sector_ops
            .saturating_add(landed_sector_ops as u64);
        self.total_reverted_dentries = self
            .total_reverted_dentries
            .saturating_add(reverted_dentries as u64);
    }

    /// Records a detected failure together with its heuristic violation classes.
    pub fn record_failure(&mut self, classes: &BTreeSet<WriteBarrierViolationClass>) {
        self.failures_detected = self.failures_detected.saturating_add(1);
        for &cls in classes {
            self.distinct_violation_classes.insert(cls);
            let entry = self.violation_class_counts.entry(cls).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    /// Records `ddmin` shrink counts for the campaign's failing trace.
    pub fn record_minimized(&mut self, original_op_count: usize, minimized_op_count: usize) {
        self.original_op_count = Some(original_op_count);
        self.minimized_op_count = Some(minimized_op_count);
    }

    /// Deterministically merges another collector into `self`.
    pub fn merge(&mut self, other: Self) {
        self.seeds_explored = self.seeds_explored.saturating_add(other.seeds_explored);
        self.total_ops_executed = self
            .total_ops_executed
            .saturating_add(other.total_ops_executed);
        self.state_hashes.extend(other.state_hashes);
        self.failures_detected = self
            .failures_detected
            .saturating_add(other.failures_detected);
        self.distinct_violation_classes
            .extend(other.distinct_violation_classes);
        for (cls, cnt) in other.violation_class_counts {
            let entry = self.violation_class_counts.entry(cls).or_insert(0);
            *entry = entry.saturating_add(cnt);
        }
        self.total_landed_sector_ops = self
            .total_landed_sector_ops
            .saturating_add(other.total_landed_sector_ops);
        self.total_reverted_dentries = self
            .total_reverted_dentries
            .saturating_add(other.total_reverted_dentries);
        if other.original_op_count.is_some() {
            self.original_op_count = other.original_op_count;
            self.minimized_op_count = other.minimized_op_count;
        }
    }

    /// Finalizes the collected metrics into a [`CrashCampaignSummary`].
    pub fn finish(self, elapsed_ns: u64, workers_used: usize) -> CrashCampaignSummary {
        let digest = digest_state_hashes(&self.state_hashes);
        let shrink_ratio_ppm = match (self.original_op_count, self.minimized_op_count) {
            (Some(orig), Some(min)) => Some(compute_shrink_ratio_ppm(orig, min)),
            _ => None,
        };
        let throughput_ops_per_sec =
            compute_throughput_ops_per_sec(self.total_ops_executed, elapsed_ns);
        CrashCampaignSummary {
            seeds_explored: self.seeds_explored,
            total_ops_executed: self.total_ops_executed,
            unique_crash_state_hashes: self.state_hashes.len(),
            state_hash_samples_digest: digest,
            failures_detected: self.failures_detected,
            distinct_violation_classes: self.distinct_violation_classes,
            violation_class_counts: self.violation_class_counts,
            total_landed_sector_ops: self.total_landed_sector_ops,
            total_reverted_dentries: self.total_reverted_dentries,
            original_op_count: self.original_op_count,
            minimized_op_count: self.minimized_op_count,
            shrink_ratio_ppm,
            elapsed_ns,
            throughput_ops_per_sec,
            workers_used,
        }
    }
}

fn write_opt_usize(out: &mut String, val: Option<usize>) {
    match val {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
        None => out.push_str("null"),
    }
}

fn compute_shrink_ratio_ppm(orig: usize, min: usize) -> u64 {
    if orig == 0 {
        return 0;
    }
    let reduced = orig.saturating_sub(min);
    let ppm = ((reduced as u128) * 1_000_000u128) / (orig as u128);
    ppm.min(1_000_000) as u64
}

fn compute_throughput_ops_per_sec(total_ops: u64, elapsed_ns: u64) -> u64 {
    if elapsed_ns == 0 {
        return 0;
    }
    let scaled = u128::from(total_ops).saturating_mul(1_000_000_000u128);
    let rate = scaled / u128::from(elapsed_ns);
    rate.min(u128::from(u64::MAX)) as u64
}

fn digest_state_hashes(hashes: &BTreeSet<u64>) -> u64 {
    if hashes.is_empty() {
        return 0;
    }
    let mut acc = 0x9E37_79B9_7F4A_7C15u64 ^ (hashes.len() as u64);
    for &h in hashes {
        acc ^= h.wrapping_add(0x9E37_79B9_7F4A_7C15);
        acc = (acc ^ (acc >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        acc = (acc ^ (acc >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        acc ^= acc >> 31;
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json_util::parse_json;

    #[test]
    fn summary_json_parses_strictly_under_json_util() {
        let mut col = CampaignCollector::new();
        col.record_seed(0xABCD_1234, 42, 3, 1);
        col.record_failure(&BTreeSet::from([
            WriteBarrierViolationClass::MissingDirSync,
            WriteBarrierViolationClass::TornSectorCorruption,
        ]));
        col.record_minimized(50, 5);
        let summary = col.finish(1_000_000, 4);

        let full = summary.to_json();
        let det = summary.to_deterministic_json();
        let parsed_full = parse_json(&full).expect("to_json must parse strictly under json_util");
        let parsed_det =
            parse_json(&det).expect("to_deterministic_json must parse strictly under json_util");
        let full_obj = parsed_full.as_object().unwrap();
        let det_obj = parsed_det.as_object().unwrap();
        assert!(full_obj.contains_key("elapsed_ns"));
        assert!(full_obj.contains_key("throughput_ops_per_sec"));
        assert!(full_obj.contains_key("workers_used"));
        assert!(!det_obj.contains_key("elapsed_ns"));
        assert!(!det_obj.contains_key("throughput_ops_per_sec"));
        assert!(!det_obj.contains_key("workers_used"));
    }
}
