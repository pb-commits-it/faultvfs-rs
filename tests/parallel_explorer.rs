use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use faultvfs::{
    OpenOpts, ParallelConfig, SectorSize, SimConfig, SimFs, SimRunner, SplitMix64, TornPolicy,
    MAX_PARALLEL_WORKERS,
};

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn simfs_and_parallel_config_are_send_and_sync() {
    assert_send_sync::<SimFs>();
    assert_send_sync::<ParallelConfig>();
    assert_eq!(MAX_PARALLEL_WORKERS, 256);
}

#[test]
fn parallel_explore_and_stateful_match_single_thread_across_workers_and_chunks() {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 256,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    };
    let runner = SimRunner::new(cfg);

    // 1. explore_parallel oracle equivalence vs single-thread explore.
    let workload = |fs: &mut SimFs, seed: u64| {
        let root = fs.open_dir("/")?;
        let fd = fs.open("/wal.bin", OpenOpts::read_write_create())?;
        fs.set_len(fd, 4096)?;
        fs.sync_all(fd)?;
        fs.sync_dir(root)?;
        let mut rng = SplitMix64::new(seed ^ 0xBEEF);
        let mut buf = [0u8; 4096];
        for s in 0..8 {
            buf[s * 512] = if rng.next_u64() % 3 == 0 { 0xDD } else { 0xEE };
        }
        fs.pwrite(fd, 0, &buf)?;
        Ok(())
    };
    let check = |crashed: &SimFs| -> Result<(), String> {
        let Ok(bytes) = crashed.read_file("/wal.bin") else {
            return Ok(());
        };
        if bytes.len() < 4096 {
            return Ok(());
        }
        let head = bytes[0] != 0;
        let tail = (1..8).any(|s| bytes[s * 512] != 0);
        if !head && tail {
            Err("tail sector landed without header sector".into())
        } else {
            Ok(())
        }
    };

    let seq_err = runner
        .explore(64, workload, check)
        .expect_err("single-thread explore must find out-of-order tear");

    for workers in [1, 2, 4, 8] {
        let par_err = runner
            .explore_parallel(64, workers, workload, check)
            .expect_err("explore_parallel must find same failure");
        assert_eq!(par_err.failing_seed, seq_err.failing_seed);
        assert_eq!(par_err.seeds_tested, seq_err.seeds_tested);
        assert_eq!(par_err.minimized.ops, seq_err.minimized.ops);
        assert_eq!(par_err.minimized.mask, seq_err.minimized.mask);
        assert_eq!(
            par_err.minimized.trace.encode(),
            seq_err.minimized.trace.encode()
        );

        for chunk_size in [1, 3, 17] {
            let pcfg = ParallelConfig::default()
                .with_workers(workers)
                .with_chunk_size(chunk_size);
            let cfg_err = runner
                .explore_parallel_with_config(64, pcfg, workload, check)
                .expect_err("explore_parallel_with_config must match");
            assert_eq!(cfg_err.failing_seed, seq_err.failing_seed);
            assert_eq!(cfg_err.seeds_tested, seq_err.seeds_tested);
            assert_eq!(cfg_err.minimized.ops, seq_err.minimized.ops);
            assert_eq!(cfg_err.minimized.mask, seq_err.minimized.mask);
            assert_eq!(
                cfg_err.minimized.trace.encode(),
                seq_err.minimized.trace.encode()
            );
        }
    }

    // 2. explore_stateful_parallel oracle equivalence vs single-thread explore_stateful.
    let stateful_workload = |fs: &mut SimFs, seed: u64| {
        let root = fs.open_dir("/")?;
        let mut expected = BTreeMap::new();
        expected.insert("k".to_owned(), format!("v-{seed}"));
        let fd = fs.open("/kv.tmp", OpenOpts::read_write_create())?;
        fs.pwrite(fd, 0, format!("v-{seed}").as_bytes())?;
        fs.sync_all(fd)?;
        fs.close(fd)?;
        fs.rename("/kv.tmp", "/kv.db")?;
        if seed != 11 && seed != 29 {
            fs.sync_dir(root)?;
        }
        Ok(expected)
    };
    let stateful_check =
        |expected: &BTreeMap<String, String>, crashed: &SimFs| -> Result<(), String> {
            let bytes = crashed.read_file("/kv.db").map_err(|e| e.to_string())?;
            if bytes == expected["k"].as_bytes() {
                Ok(())
            } else {
                Err("stale or lost /kv.db".into())
            }
        };

    let seq_st = runner
        .explore_stateful(48, stateful_workload, stateful_check)
        .expect_err("stateful must catch seed 11");
    assert_eq!(seq_st.failing_seed, 11);

    for workers in [1, 2, 4, 8] {
        let par_st = runner
            .explore_stateful_parallel(48, workers, stateful_workload, stateful_check)
            .expect_err("stateful parallel must catch seed 11");
        assert_eq!(par_st.failing_seed, seq_st.failing_seed);
        assert_eq!(par_st.seeds_tested, seq_st.seeds_tested);
        assert_eq!(par_st.minimized.ops, seq_st.minimized.ops);
        assert_eq!(par_st.minimized.mask, seq_st.minimized.mask);
        assert_eq!(
            par_st.minimized.trace.encode(),
            seq_st.minimized.trace.encode()
        );
    }
}

#[test]
fn deliberate_race_stress_slow_seed_7_always_beats_fast_seed_40() {
    let runner = SimRunner::new(SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 64,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    });

    let workload = |fs: &mut SimFs, seed: u64| {
        if seed == 7 {
            std::thread::sleep(Duration::from_millis(25));
        }
        let root = fs.open_dir("/")?;
        let fd = fs.open("/race.tmp", OpenOpts::read_write_create())?;
        fs.pwrite(fd, 0, format!("seed-{seed}").as_bytes())?;
        fs.sync_all(fd)?;
        fs.close(fd)?;
        fs.rename("/race.tmp", "/race.db")?;
        if seed != 7 && seed != 40 {
            fs.sync_dir(root)?;
        }
        Ok(seed)
    };
    let check = |seed: &u64, crashed: &SimFs| -> Result<(), String> {
        let want = format!("seed-{seed}");
        match crashed.read_file("/race.db") {
            Ok(b) if b == want.as_bytes() => Ok(()),
            _ => Err(format!("lost /race.db on seed {seed}")),
        }
    };

    let seq = runner
        .explore_stateful(64, workload, check)
        .expect_err("must fail at seed 7");
    assert_eq!(seq.failing_seed, 7);
    assert_eq!(seq.seeds_tested, 8);

    for workers in [2, 4, 8] {
        for chunk_size in [1, 3, 17] {
            let pcfg = ParallelConfig {
                workers,
                chunk_size,
            };
            let par = runner
                .explore_stateful_parallel_with_config(64, pcfg, workload, check)
                .expect_err("parallel race stress must deterministically pick lowest seed 7");
            assert_eq!(par.failing_seed, 7);
            assert_eq!(par.seeds_tested, 8);
            assert_eq!(par.minimized.ops, seq.minimized.ops);
            assert_eq!(par.minimized.mask, seq.minimized.mask);
            assert_eq!(par.minimized.trace.encode(), seq.minimized.trace.encode());
        }
    }
}

#[test]
fn sweep_power_cuts_parallel_matches_single_thread_and_edge_cases_including_f4() {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 128,
        torn_policy: TornPolicy::PartialSectorReorder,
        require_parent_dir_sync: true,
    };
    let mut pre = SimFs::new(cfg.clone(), 900);
    let root = pre.open_dir("/").unwrap();
    let fd = pre.open("/log.bin", OpenOpts::read_write_create()).unwrap();
    pre.pwrite(fd, 0, &[0x11; 1024]).unwrap();
    pre.sync_all(fd).unwrap();
    pre.sync_dir(root).unwrap();
    pre.pwrite(fd, 1024, &[0x22; 1024]).unwrap();

    let runner = SimRunner::new(cfg);

    // 1. Passing sweep: SweepStats must be 100% identical across workers = 1, 2, 4, 8.
    let seq_stats = runner
        .sweep_power_cuts(&pre, 256, |crashed, _| {
            let bytes = crashed.read_file("/log.bin").map_err(|e| e.to_string())?;
            if bytes.len() >= 1024 && bytes[..1024].iter().all(|&b| b == 0x11) {
                Ok(())
            } else {
                Err("committed prefix damaged".into())
            }
        })
        .expect("committed prefix must survive all 256 cuts");

    for workers in [1, 2, 4, 8] {
        let par_stats = runner
            .sweep_power_cuts_parallel(&pre, 256, workers, |crashed, _| {
                let bytes = crashed.read_file("/log.bin").map_err(|e| e.to_string())?;
                if bytes.len() >= 1024 && bytes[..1024].iter().all(|&b| b == 0x11) {
                    Ok(())
                } else {
                    Err("committed prefix damaged".into())
                }
            })
            .expect("parallel sweep must pass identically");
        assert_eq!(par_stats, seq_stats);
    }

    // 2. Failing sweep: lowest failing seed & minimized trace match single-thread exactly.
    let fail_check = |crashed: &SimFs, _seed: u64| -> Result<(), String> {
        let bytes = crashed.read_file("/log.bin").map_err(|e| e.to_string())?;
        if bytes.len() == 2048 && bytes[1024..].iter().all(|&b| b == 0x22) {
            Ok(())
        } else {
            Err("uncommitted tail did not fully land".into())
        }
    };
    let seq_fail = runner
        .sweep_power_cuts(&pre, 64, fail_check)
        .expect_err("must fail on uncommitted tail");
    for workers in [1, 2, 4, 8] {
        let par_fail = runner
            .sweep_power_cuts_parallel(&pre, 64, workers, fail_check)
            .expect_err("parallel sweep must find same lowest failing seed");
        assert_eq!(par_fail.failing_seed, seq_fail.failing_seed);
        assert_eq!(par_fail.seeds_tested, seq_fail.seeds_tested);
        assert_eq!(par_fail.minimized.ops, seq_fail.minimized.ops);
        assert_eq!(par_fail.minimized.mask, seq_fail.minimized.mask);
    }

    // 3. Edge cases: seeds = 0, workers = 0, workers > MAX_PARALLEL_WORKERS, workers > seeds, AND F4 chunk_size = 0!
    assert!(runner
        .explore_parallel(0, 4, |_, _| Ok(()), |_| Err("should not run".into()))
        .is_ok());
    assert!(runner
        .explore_stateful_parallel(0, 4, |_, _| Ok(()), |_, _| Err("should not run".into()))
        .is_ok());
    let zero_stats = runner
        .sweep_power_cuts_parallel(&pre, 0, 4, |_, _| Err("should not run".into()))
        .unwrap();
    assert_eq!(zero_stats.cuts, 0);

    // workers = 0 and workers > MAX_PARALLEL_WORKERS clamped safely with zero panics.
    let s_w0 = runner
        .sweep_power_cuts_parallel(&pre, 16, 0, |_, _| Ok(()))
        .unwrap();
    assert_eq!(s_w0.cuts, 16);
    let s_wbig = runner
        .sweep_power_cuts_parallel(&pre, 5, MAX_PARALLEL_WORKERS + 64, |_, _| Ok(()))
        .unwrap();
    assert_eq!(s_wbig.cuts, 5);

    // F4: chunk_size = 0 (struct literal!) must clamp to >= 1 and terminate cleanly (zero livelock!).
    let zero_chunk = ParallelConfig {
        workers: 4,
        chunk_size: 0,
    };
    runner
        .explore_parallel_with_config(12, zero_chunk, |_, _| Ok(()), |_| Ok(()))
        .expect("explore_parallel_with_config with chunk_size=0 must not livelock");
    runner
        .explore_stateful_parallel_with_config(12, zero_chunk, |_, _| Ok(1u32), |_, _| Ok(()))
        .expect("explore_stateful_parallel_with_config with chunk_size=0 must not livelock");
    let zc_stats = runner
        .sweep_power_cuts_parallel_with_config(&pre, 12, zero_chunk, |_, _| Ok(()))
        .expect("sweep_power_cuts_parallel_with_config with chunk_size=0 must not livelock");
    assert_eq!(zc_stats.cuts, 12);
}

fn is_faultvfs_helper_thread() -> bool {
    std::thread::current()
        .name()
        .is_some_and(|n| n.starts_with("faultvfs-"))
}

fn extract_panic_msg(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        String::from("<non-string panic>")
    }
}

#[test]
fn helper_thread_panics_propagate_across_parallel_explore_stateful_and_sweep() {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 64,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    };
    let runner = SimRunner::new(cfg.clone());

    let mut pre = SimFs::new(cfg, 777);
    let root = pre.open_dir("/").unwrap();
    let fd = pre.open("/p.bin", OpenOpts::read_write_create()).unwrap();
    pre.pwrite(fd, 0, &[0x11; 512]).unwrap();
    pre.sync_all(fd).unwrap();
    pre.sync_dir(root).unwrap();
    pre.pwrite(fd, 512, &[0x22; 512]).unwrap();

    for workers in [2, 4, 8] {
        // 1. explore_parallel with panicking check on helper thread.
        {
            let helper_hit = AtomicBool::new(false);
            let res = catch_unwind(AssertUnwindSafe(|| {
                let _ = runner.explore_parallel(
                    128,
                    workers,
                    |_, _| Ok(()),
                    |_| {
                        if is_faultvfs_helper_thread() {
                            helper_hit.store(true, Ordering::Release);
                            panic!("intentional helper panic: explore_parallel");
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
            let payload = res.expect_err("helper panic in explore_parallel must propagate");
            assert!(
                extract_panic_msg(payload).contains("intentional helper panic: explore_parallel")
            );
        }

        // 2. explore_parallel with panicking workload on helper thread.
        {
            let helper_hit = AtomicBool::new(false);
            let res = catch_unwind(AssertUnwindSafe(|| {
                let _ = runner.explore_parallel(
                    128,
                    workers,
                    |_, _| {
                        if is_faultvfs_helper_thread() {
                            helper_hit.store(true, Ordering::Release);
                            panic!("intentional helper panic: workload");
                        }
                        for _ in 0..500 {
                            if helper_hit.load(Ordering::Acquire) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Ok(())
                    },
                    |_| Ok(()),
                );
            }));
            let payload =
                res.expect_err("helper workload panic in explore_parallel must propagate");
            assert!(extract_panic_msg(payload).contains("intentional helper panic: workload"));
        }

        // 3. explore_stateful_parallel with panicking check on helper thread.
        {
            let helper_hit = AtomicBool::new(false);
            let res = catch_unwind(AssertUnwindSafe(|| {
                let _ = runner.explore_stateful_parallel(
                    128,
                    workers,
                    |_, seed| Ok(seed),
                    |_, _| {
                        if is_faultvfs_helper_thread() {
                            helper_hit.store(true, Ordering::Release);
                            panic!("intentional helper panic: explore_stateful_parallel");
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
            let payload =
                res.expect_err("helper panic in explore_stateful_parallel must propagate");
            assert!(extract_panic_msg(payload)
                .contains("intentional helper panic: explore_stateful_parallel"));
        }

        // 4. sweep_power_cuts_parallel with panicking check on helper thread.
        {
            let helper_hit = AtomicBool::new(false);
            let res = catch_unwind(AssertUnwindSafe(|| {
                let _ = runner.sweep_power_cuts_parallel(&pre, 128, workers, |_, _| {
                    if is_faultvfs_helper_thread() {
                        helper_hit.store(true, Ordering::Release);
                        panic!("intentional helper panic: sweep_power_cuts_parallel");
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
            let payload =
                res.expect_err("helper panic in sweep_power_cuts_parallel must propagate");
            assert!(extract_panic_msg(payload)
                .contains("intentional helper panic: sweep_power_cuts_parallel"));
        }
    }
}
