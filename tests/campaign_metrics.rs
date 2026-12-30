use std::collections::{BTreeMap, BTreeSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use faultvfs::{
    CampaignCollector, CrashCampaignSummary, CrashReceipt, OpenOpts, ParallelConfig, SectorSize,
    SimConfig, SimFs, SimRunner, SplitMix64, TornPolicy, TornSectorMask,
    WriteBarrierViolationClass,
};

#[test]
fn all_seven_write_barrier_violation_classes_classified_and_labeled() {
    let base_receipt = CrashReceipt {
        crash_seed: 1,
        mask: TornSectorMask::new(Vec::new(), None),
        landed_sector_ops: 0,
        total_dirty_sector_ops: 0,
        reverted_dentries: 0,
    };

    // 1. InvariantViolation (clean receipt, no barrier/io anomaly)
    let c_inv = WriteBarrierViolationClass::classify(&base_receipt, false, false);
    assert_eq!(
        c_inv,
        BTreeSet::from([WriteBarrierViolationClass::InvariantViolation])
    );

    // 2. MissingDirSync
    let mut r_dir = base_receipt.clone();
    r_dir.reverted_dentries = 2;
    let c_dir = WriteBarrierViolationClass::classify(&r_dir, false, false);
    assert!(c_dir.contains(&WriteBarrierViolationClass::MissingDirSync));

    // 3. MissingFileSync + 4. OutOfOrderSectorWriteback
    let r_ooo = CrashReceipt {
        crash_seed: 2,
        mask: TornSectorMask::new(vec![false, true], None),
        landed_sector_ops: 1,
        total_dirty_sector_ops: 2,
        reverted_dentries: 0,
    };
    let c_ooo = WriteBarrierViolationClass::classify(&r_ooo, false, false);
    assert!(c_ooo.contains(&WriteBarrierViolationClass::MissingFileSync));
    assert!(c_ooo.contains(&WriteBarrierViolationClass::OutOfOrderSectorWriteback));

    // 5. TornSectorCorruption (via corrupt_tail AND via partial_splits)
    let r_torn_xor = CrashReceipt {
        crash_seed: 3,
        mask: TornSectorMask::new(vec![true], Some((0, 0x5A))),
        landed_sector_ops: 1,
        total_dirty_sector_ops: 1,
        reverted_dentries: 0,
    };
    assert!(
        WriteBarrierViolationClass::classify(&r_torn_xor, false, false)
            .contains(&WriteBarrierViolationClass::TornSectorCorruption)
    );

    let r_torn_split = CrashReceipt {
        crash_seed: 4,
        mask: TornSectorMask::new(vec![true], None).with_partial_splits(BTreeMap::from([(0, 64)])),
        landed_sector_ops: 1,
        total_dirty_sector_ops: 1,
        reverted_dentries: 0,
    };
    assert!(
        WriteBarrierViolationClass::classify(&r_torn_split, false, false)
            .contains(&WriteBarrierViolationClass::TornSectorCorruption)
    );

    // 6. MetadataSizeRollback
    let c_meta = WriteBarrierViolationClass::classify(&base_receipt, true, false);
    assert!(c_meta.contains(&WriteBarrierViolationClass::MetadataSizeRollback));

    // 7. ScheduledIoFault
    let c_io = WriteBarrierViolationClass::classify(&base_receipt, false, true);
    assert!(c_io.contains(&WriteBarrierViolationClass::ScheduledIoFault));

    // Stable snake_case labels for all 7 classes.
    let all = [
        (
            WriteBarrierViolationClass::MissingDirSync,
            "missing_dir_sync",
        ),
        (
            WriteBarrierViolationClass::MissingFileSync,
            "missing_file_sync",
        ),
        (
            WriteBarrierViolationClass::OutOfOrderSectorWriteback,
            "out_of_order_sector_writeback",
        ),
        (
            WriteBarrierViolationClass::TornSectorCorruption,
            "torn_sector_corruption",
        ),
        (
            WriteBarrierViolationClass::MetadataSizeRollback,
            "metadata_size_rollback",
        ),
        (
            WriteBarrierViolationClass::ScheduledIoFault,
            "scheduled_io_fault",
        ),
        (
            WriteBarrierViolationClass::InvariantViolation,
            "invariant_violation",
        ),
    ];
    let mut seen_labels = BTreeSet::new();
    for (cls, label) in all {
        assert_eq!(cls.as_str(), label);
        assert!(seen_labels.insert(label));
    }
    assert_eq!(seen_labels.len(), 7);
}

#[test]
fn splitmix64_100_iteration_property_tests_and_arithmetic_edge_cases() {
    let classes_pool = [
        WriteBarrierViolationClass::MissingDirSync,
        WriteBarrierViolationClass::MissingFileSync,
        WriteBarrierViolationClass::OutOfOrderSectorWriteback,
        WriteBarrierViolationClass::TornSectorCorruption,
        WriteBarrierViolationClass::MetadataSizeRollback,
        WriteBarrierViolationClass::ScheduledIoFault,
        WriteBarrierViolationClass::InvariantViolation,
    ];

    // Explicit seeds_explored == 0 property test.
    let empty: CrashCampaignSummary = CampaignCollector::new().finish(0, 1);
    assert_eq!(empty.seeds_explored, 0);
    assert_eq!(empty.unique_crash_state_hashes, 0);
    assert_eq!(empty.state_hash_samples_digest, 0);
    assert_eq!(empty.failures_detected, 0);
    assert_eq!(empty.throughput_ops_per_sec, 0);
    assert_eq!(empty.shrink_ratio(), None);
    let empty_json = empty.to_json();
    assert_eq!(empty_json, empty.to_json());
    assert!(!empty_json.contains("NaN"));
    assert!(!empty_json.contains("Infinity"));

    // Overflow & div-by-zero safety: elapsed_ns = 0 and u64::MAX / 2 ops!
    let mut huge_col = CampaignCollector::new();
    huge_col.record_seed(0x1234_5678, u64::MAX / 2, 10, 2);
    let s_zero_ns = huge_col.clone().finish(0, 4);
    assert_eq!(s_zero_ns.throughput_ops_per_sec, 0);
    let s_one_ns = s_zero_ns.with_elapsed_ns(1);
    assert_eq!(s_one_ns.throughput_ops_per_sec, u64::MAX);
    let s_one_sec = s_one_ns.with_elapsed_ns(1_000_000_000);
    assert_eq!(s_one_sec.throughput_ops_per_sec, u64::MAX / 2);

    // 100 randomized property campaigns via SplitMix64.
    let mut rng = SplitMix64::new(0xC001_CAFE_2026);
    for iter in 0..100u64 {
        let mut col = CampaignCollector::new();
        let n_seeds = if iter == 0 { 0 } else { 1 + rng.next_usize(64) };
        let mut prev_seeds = 0u64;
        let mut prev_ops = 0u64;
        let mut prev_unique = 0usize;

        for _ in 0..n_seeds {
            let hash = rng.next_u64() % 19; // force hash collisions as well as distinct hashes
            let ops = 1 + (rng.next_u64() % 500);
            let landed = rng.next_usize(16);
            let reverted = rng.next_usize(5);
            col.record_seed(hash, ops, landed, reverted);
            if rng.next_usize(5) == 0 {
                let mut set = BTreeSet::new();
                let k = 1 + rng.next_usize(3);
                for _ in 0..k {
                    set.insert(classes_pool[rng.next_usize(classes_pool.len())]);
                }
                col.record_failure(&set);
            }
            let snap = col.clone().finish(1_000_000, 1);
            // Monotonicity invariants.
            assert!(snap.seeds_explored >= prev_seeds);
            assert!(snap.total_ops_executed >= prev_ops);
            assert!(snap.unique_crash_state_hashes >= prev_unique);
            prev_seeds = snap.seeds_explored;
            prev_ops = snap.total_ops_executed;
            prev_unique = snap.unique_crash_state_hashes;
        }

        if n_seeds > 0 && rng.next_usize(2) == 0 {
            let orig = rng.next_usize(500);
            let min = rng.next_usize(orig + 1);
            col.record_minimized(orig, min);
        }

        let elapsed = rng.next_u64() % 5_000_000_000;
        let summary = col.finish(elapsed, 1 + rng.next_usize(8));

        assert_eq!(summary.seeds_explored, n_seeds as u64);
        if n_seeds == 0 {
            assert_eq!(summary.unique_crash_state_hashes, 0);
        } else {
            assert!(summary.unique_crash_state_hashes >= 1);
            assert!((summary.unique_crash_state_hashes as u64) <= summary.seeds_explored);
        }
        if let Some(r) = summary.shrink_ratio() {
            assert!((0.0..=1.0).contains(&r), "shrink_ratio out of bounds: {r}");
        }
        assert_eq!(
            summary.distinct_violation_classes.len(),
            summary.violation_class_counts.len()
        );
        let j1 = summary.to_json();
        let j2 = summary.to_json();
        assert_eq!(j1, j2, "to_json() must be byte-for-byte deterministic");
        assert!(!j1.contains("NaN"));
        assert!(!j1.contains("Infinity"));
    }
}

#[test]
fn campaign_and_sweep_summaries_are_worker_count_invariant_across_1_2_4() {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 256,
        torn_policy: TornPolicy::PartialSectorReorder,
        require_parent_dir_sync: true,
    };
    let runner = SimRunner::new(cfg.clone());

    // 1. Failing campaign: to_deterministic_json() must be byte-for-byte identical across workers 1, 2, 4!
    let fail_workload = |fs: &mut SimFs, seed: u64| {
        let root = fs.open_dir("/")?;
        let fd = fs.open("/data.tmp", OpenOpts::read_write_create())?;
        fs.pwrite(fd, 0, format!("tx-{seed}").as_bytes())?;
        fs.sync_all(fd)?;
        fs.close(fd)?;
        fs.rename("/data.tmp", "/data.db")?;
        if seed != 9 {
            fs.sync_dir(root)?;
        }
        Ok(())
    };
    let fail_check = |crashed: &SimFs| -> Result<(), String> {
        if crashed.exists("/data.db") {
            Ok(())
        } else {
            Err("lost /data.db".into())
        }
    };

    let mut base_det_json = None;
    for workers in [1, 2, 4] {
        let pcfg = ParallelConfig::default()
            .with_workers(workers)
            .with_chunk_size(3);
        let (res, summary) = runner.run_campaign_with_config(32, pcfg, fail_workload, fail_check);
        let err = res.expect_err("campaign must detect failing seed 9");
        assert_eq!(err.failing_seed, 9);
        assert_eq!(summary.seeds_explored, 10);
        assert_eq!(summary.failures_detected, 1);
        assert!(summary
            .distinct_violation_classes
            .contains(&WriteBarrierViolationClass::MissingDirSync));
        assert!(summary.original_op_count.is_some());
        assert!(summary.minimized_op_count.is_some());
        assert!(summary.shrink_ratio().is_some());

        let det = summary.to_deterministic_json();
        if let Some(prev) = &base_det_json {
            assert_eq!(
                prev, &det,
                "worker count {workers} diverged in deterministic JSON"
            );
        } else {
            base_det_json = Some(det);
        }
    }

    // 2. Passing sweep_power_cuts_with_summary_config: identical across workers 1, 2, 4!
    let mut pre = SimFs::new(cfg, 707);
    let root = pre.open_dir("/").unwrap();
    let fd = pre.open("/wal.seg", OpenOpts::read_write_create()).unwrap();
    pre.pwrite(fd, 0, &[0xAA; 1024]).unwrap();
    pre.sync_all(fd).unwrap();
    pre.sync_dir(root).unwrap();
    pre.pwrite(fd, 1024, &[0xBB; 1024]).unwrap();

    let (default_res, default_sum) =
        runner.sweep_power_cuts_with_summary(&pre, 64, |crashed, _| {
            let bytes = crashed.read_file("/wal.seg").map_err(|e| e.to_string())?;
            if bytes.len() >= 1024 && bytes[..1024].iter().all(|&b| b == 0xAA) {
                Ok(())
            } else {
                Err("committed prefix lost".into())
            }
        });
    assert!(default_res.is_ok());
    assert_eq!(default_sum.seeds_explored, 64);
    assert_eq!(default_sum.failures_detected, 0);
    assert!(default_sum.unique_crash_state_hashes >= 1);
    assert!(default_sum.unique_crash_state_hashes <= 64);

    let want_sweep_det = default_sum.to_deterministic_json();
    for workers in [1, 2, 4] {
        let pcfg = ParallelConfig::default()
            .with_workers(workers)
            .with_chunk_size(5);
        let (res, sum) =
            runner.sweep_power_cuts_with_summary_config(&pre, 64, pcfg, |crashed, _| {
                let bytes = crashed.read_file("/wal.seg").map_err(|e| e.to_string())?;
                if bytes.len() >= 1024 && bytes[..1024].iter().all(|&b| b == 0xAA) {
                    Ok(())
                } else {
                    Err("committed prefix lost".into())
                }
            });
        assert!(res.is_ok());
        assert_eq!(sum.to_deterministic_json(), want_sweep_det);
    }

    // 3. Zero-seed campaign via run_campaign returns clean empty summary.
    let (z_res, z_sum) = runner.run_campaign(0, |_, _| Ok(()), |_| Ok(()));
    assert!(z_res.is_ok());
    assert_eq!(z_sum.seeds_explored, 0);
    assert_eq!(z_sum.unique_crash_state_hashes, 0);
}

#[test]
fn helper_thread_panics_propagate_across_campaign_and_sweep_with_summary() {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 64,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    };
    let runner = SimRunner::new(cfg.clone());

    let mut pre = SimFs::new(cfg, 808);
    let root = pre.open_dir("/").unwrap();
    let fd = pre.open("/c.bin", OpenOpts::read_write_create()).unwrap();
    pre.pwrite(fd, 0, &[0x33; 512]).unwrap();
    pre.sync_all(fd).unwrap();
    pre.sync_dir(root).unwrap();
    pre.pwrite(fd, 512, &[0x44; 512]).unwrap();

    let is_helper = || {
        std::thread::current()
            .name()
            .is_some_and(|n| n.starts_with("faultvfs-"))
    };

    for workers in [2, 4, 8] {
        let pcfg = ParallelConfig::default().with_workers(workers);

        // 1. run_campaign_with_config helper panic must propagate.
        {
            let helper_hit = AtomicBool::new(false);
            let res = catch_unwind(AssertUnwindSafe(|| {
                let _ = runner.run_campaign_with_config(
                    128,
                    pcfg,
                    |_, _| Ok(()),
                    |_| {
                        if is_helper() {
                            helper_hit.store(true, Ordering::Release);
                            panic!("intentional helper panic: run_campaign");
                        }
                        for _ in 0..500 {
                            if helper_hit.load(Ordering::Acquire) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Ok(())
                    },
                );
            }));
            let payload = res.expect_err("helper panic in run_campaign_with_config must propagate");
            let msg = payload.downcast_ref::<&str>().copied().unwrap_or_default();
            assert!(msg.contains("intentional helper panic: run_campaign"));
        }

        // 2. sweep_power_cuts_with_summary_config helper panic must propagate.
        {
            let helper_hit = AtomicBool::new(false);
            let res = catch_unwind(AssertUnwindSafe(|| {
                let _ = runner.sweep_power_cuts_with_summary_config(&pre, 128, pcfg, |_, _| {
                    if is_helper() {
                        helper_hit.store(true, Ordering::Release);
                        panic!("intentional helper panic: sweep_power_cuts_with_summary");
                    }
                    for _ in 0..500 {
                        if helper_hit.load(Ordering::Acquire) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Ok(())
                });
            }));
            let payload = res
                .expect_err("helper panic in sweep_power_cuts_with_summary_config must propagate");
            let msg = payload.downcast_ref::<&str>().copied().unwrap_or_default();
            assert!(msg.contains("intentional helper panic: sweep_power_cuts_with_summary"));
        }
    }

    // 3. Also verify default run_campaign and sweep_power_cuts_with_summary entry points on multi-core hosts.
    if std::thread::available_parallelism().map_or(1, usize::from) >= 2 {
        let helper_hit = AtomicBool::new(false);
        let res = catch_unwind(AssertUnwindSafe(|| {
            let _ = runner.run_campaign(
                256,
                |_, _| Ok(()),
                |_| {
                    if is_helper() {
                        helper_hit.store(true, Ordering::Release);
                        panic!("intentional helper panic: default run_campaign");
                    }
                    for _ in 0..500 {
                        if helper_hit.load(Ordering::Acquire) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Ok(())
                },
            );
        }));
        assert!(res.is_err());

        let helper_hit2 = AtomicBool::new(false);
        let res2 = catch_unwind(AssertUnwindSafe(|| {
            let _ = runner.sweep_power_cuts_with_summary(&pre, 256, |_, _| {
                if is_helper() {
                    helper_hit2.store(true, Ordering::Release);
                    panic!("intentional helper panic: default sweep_power_cuts_with_summary");
                }
                for _ in 0..500 {
                    if helper_hit2.load(Ordering::Acquire) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Ok(())
            });
        }));
        assert!(res2.is_err());
    }
}
