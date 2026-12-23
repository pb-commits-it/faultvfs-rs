use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use faultvfs::{
    shrink_failing_trace, OpenOpts, SectorSize, SimConfig, SimFs, SplitMix64, TornPolicy,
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

fn build_500_op_failing_trace() -> faultvfs::OpTrace {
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
    while fs.trace().records.len() < 500 {
        let fd = fs.open("/pad.dat", OpenOpts::read_write_create()).unwrap();
        fs.pwrite(fd, 0, b"pad").unwrap();
        fs.close(fd).unwrap();
    }
    fs.trace().with_crash_seed(13)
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

    let full_trace = build_500_op_failing_trace();
    let mut g_shrink = c.benchmark_group("ddmin_shrink");
    g_shrink.bench_function("shrink_500_op_trace", |b| {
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
                assert!(min.ops.len() <= 5);
                black_box(min)
            },
            BatchSize::SmallInput,
        );
    });
    g_shrink.finish();
}

criterion_group!(benches, bench_power_cuts_and_shrink);
criterion_main!(benches);
