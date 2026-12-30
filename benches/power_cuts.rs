use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use faultvfs::{
    replay_ftrace_jsonl, shrink_failing_trace, FallocateMode, OpenOpts, ParallelConfig, SectorSize,
    SimConfig, SimFs, SimRunner, SplitMix64, TornPolicy,
};

fn build_pre_crash_wal() -> SimFs {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 512,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    };
    let mut fs = SimFs::new(cfg, 0xCAFE_F00D);
    let root = fs.open_dir("/").unwrap();
    let fd = fs.open("/wal.seg", OpenOpts::read_write_create()).unwrap();
    fs.pwrite(fd, 0, &[0x11; 2048]).unwrap();
    fs.sync_all(fd).unwrap();
    fs.sync_dir(root).unwrap();
    // Un-fsynced 4 KiB append spanning eight 512 B sectors.
    fs.pwrite(fd, 2048, &[0x7A; 4096]).unwrap();
    fs
}

fn build_partial_reorder_pre_crash() -> SimFs {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 512,
        torn_policy: TornPolicy::PartialSectorReorder,
        require_parent_dir_sync: true,
    };
    let mut fs = SimFs::new(cfg, 0xD00D_F00D);
    let root = fs.open_dir("/").unwrap();
    let f1 = fs.open("/wal.seg", OpenOpts::read_write_create()).unwrap();
    let f2 = fs.open("/meta.seg", OpenOpts::read_write_create()).unwrap();
    fs.fallocate(f1, FallocateMode::Allocate, 0, 4096).unwrap();
    fs.pwrite(f1, 0, &[0x11; 2048]).unwrap();
    fs.pwrite(f2, 0, &[0x22; 1024]).unwrap();
    fs.sync_all(f1).unwrap();
    fs.sync_all(f2).unwrap();
    fs.sync_dir(root).unwrap();
    fs.pwrite(f1, 2048, &[0xAA; 2048]).unwrap();
    fs.pwrite(f2, 0, &[0xBB; 1024]).unwrap();
    fs.link("/meta.seg", "/meta.bak").unwrap();
    fs
}

const DDMIN_BENCH_TRACE_OPS: usize = 571;

fn build_571_op_failing_trace() -> faultvfs::OpTrace {
    let cfg = SimConfig {
        sector_size: SectorSize::B4096,
        max_sectors: 2048,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    };
    let mut fs = SimFs::new(cfg, 2026);
    let mut rng = SplitMix64::new(777);
    let root = fs.open_dir("/").unwrap();

    for step in 0..98 {
        let key = format!("/k_{}.dat", rng.next_usize(16));
        let tmp = format!("/k_{}.tmp", rng.next_usize(16));
        let fd = fs.open(&tmp, OpenOpts::read_write_create()).unwrap();
        fs.pwrite(fd, 0, &rng.next_u64().to_le_bytes()).unwrap();
        fs.sync_all(fd).unwrap();
        fs.close(fd).unwrap();
        fs.rename(&tmp, &key).unwrap();
        if step < 75 {
            fs.sync_dir(root).unwrap();
        }
        if step == 75 {
            let bug = fs
                .open("/target.tmp", OpenOpts::read_write_create())
                .unwrap();
            fs.pwrite(bug, 0, b"durable-commit").unwrap();
            fs.sync_all(bug).unwrap();
            fs.close(bug).unwrap();
            fs.rename("/target.tmp", "/target.db").unwrap();
        }
    }
    let trace = fs.trace().with_crash_seed(13);
    assert_eq!(trace.records.len(), DDMIN_BENCH_TRACE_OPS);
    trace
}

fn bench_power_cuts_and_shrink(c: &mut Criterion) {
    let pre = build_pre_crash_wal();
    let mut g_cuts = c.benchmark_group("power_cuts");
    g_cuts.throughput(Throughput::Elements(1_000));
    g_cuts.bench_function("crash_fork_1000_seeds", |b| {
        let mut seed_base = 0u64;
        b.iter(|| {
            let mut landed = 0usize;
            for i in 0..1_000u64 {
                let (crashed, receipt) = pre.crash_fork(seed_base.wrapping_add(i));
                landed = landed.wrapping_add(receipt.landed_sector_ops);
                black_box(&crashed);
            }
            seed_base = seed_base.wrapping_add(1_000);
            black_box(landed)
        });
    });
    g_cuts.finish();

    let full_trace = build_571_op_failing_trace();
    let mut g_shrink = c.benchmark_group("ddmin_shrink");
    g_shrink.bench_function("shrink_571_op_trace", |b| {
        b.iter_batched(
            || full_trace.clone(),
            |trace| {
                let min = shrink_failing_trace(&trace, |cand| {
                    if cand.read_file("/target.db").ok().as_deref() == Some(b"durable-commit") {
                        Ok(())
                    } else {
                        Err("missing /target.db".into())
                    }
                });
                assert_eq!(min.ops.len(), 3);
                assert_eq!(min.mask.landed_count(), 0);
                black_box(min)
            },
            BatchSize::SmallInput,
        );
    });
    g_shrink.finish();

    // v0.2 parallel sweep comparison: 1 worker vs 4 workers over 4,096 cuts.
    let runner = SimRunner::new(pre.config().clone());
    let mut g_par = c.benchmark_group("parallel_sweep");
    g_par.throughput(Throughput::Elements(4_096));
    g_par.bench_function("sweep_4096_cuts_1_worker", |b| {
        let pcfg = ParallelConfig::default()
            .with_workers(1)
            .with_chunk_size(64);
        b.iter(|| {
            let stats = runner
                .sweep_power_cuts_parallel_with_config(&pre, 4_096, pcfg, |crashed, _| {
                    let len = crashed.file_len("/wal.seg").map_err(|e| e.to_string())?;
                    if len >= 2048 {
                        Ok(())
                    } else {
                        Err("committed WAL prefix lost".into())
                    }
                })
                .unwrap();
            black_box(stats)
        });
    });
    g_par.bench_function("sweep_4096_cuts_4_workers", |b| {
        let pcfg = ParallelConfig::default()
            .with_workers(4)
            .with_chunk_size(64);
        b.iter(|| {
            let stats = runner
                .sweep_power_cuts_parallel_with_config(&pre, 4_096, pcfg, |crashed, _| {
                    let len = crashed.file_len("/wal.seg").map_err(|e| e.to_string())?;
                    if len >= 2048 {
                        Ok(())
                    } else {
                        Err("committed WAL prefix lost".into())
                    }
                })
                .unwrap();
            black_box(stats)
        });
    });
    g_par.finish();

    // v0.2 .ftrace.jsonl encode + decode + exact replay of minimized failing trace.
    let min_failure = shrink_failing_trace(&full_trace, |cand| {
        if cand.read_file("/target.db").ok().as_deref() == Some(b"durable-commit") {
            Ok(())
        } else {
            Err("missing /target.db".into())
        }
    });
    let mut g_ftrace = c.benchmark_group("ftrace_jsonl");
    g_ftrace.bench_function("encode_decode_replay_minimized", |b| {
        b.iter(|| {
            let jsonl = min_failure.to_ftrace_jsonl().unwrap();
            let out = replay_ftrace_jsonl(&jsonl).unwrap();
            black_box(out.state_hash)
        });
    });
    g_ftrace.finish();

    // v0.2 extended POSIX + PartialSectorReorder 1,000-cut kernel.
    let pre_reorder = build_partial_reorder_pre_crash();
    let mut g_ext = c.benchmark_group("extended_posix");
    g_ext.throughput(Throughput::Elements(1_000));
    g_ext.bench_function("partial_sector_reorder_1000_cuts", |b| {
        let mut seed_base = 0u64;
        b.iter(|| {
            let mut landed = 0usize;
            for i in 0..1_000u64 {
                let (crashed, receipt) = pre_reorder.crash_fork(seed_base.wrapping_add(i));
                landed = landed.wrapping_add(receipt.landed_sector_ops);
                black_box(&crashed);
            }
            seed_base = seed_base.wrapping_add(1_000);
            black_box(landed)
        });
    });
    g_ext.finish();
}

criterion_group!(benches, bench_power_cuts_and_shrink);
criterion_main!(benches);
