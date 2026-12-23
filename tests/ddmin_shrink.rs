use std::time::Instant;

use faultvfs::{
    shrink_failing_trace, OpTrace, OpenOpts, SectorSize, SimConfig, SimFs, SimRunner, SplitMix64,
    TornPolicy,
};

#[test]
fn ddmin_shrinks_500_op_workload_with_hidden_unsynced_rename_to_at_most_5_ops() {
    let cfg = SimConfig {
        sector_size: SectorSize::B4096,
        max_sectors: 2048,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    };
    let mut fs = SimFs::new(cfg, 2026);
    let mut rng = SplitMix64::new(777);
    let root = fs.open_dir("/").unwrap(); // op 1

    // Generate noise operations so total recorded ops == 500, with 1 hidden unsynced rename near op 380.
    for step in 0..98 {
        let key = format!("/noise_{}.dat", rng.next_usize(16));
        let tmp = format!("/noise_{}.tmp", rng.next_usize(16));
        let fd = fs.open(&tmp, OpenOpts::read_write_create()).unwrap();
        let payload = format!("step-{step}-{}", rng.next_u64());
        fs.pwrite(fd, 0, payload.as_bytes()).unwrap();
        fs.sync_all(fd).unwrap();
        fs.close(fd).unwrap();
        fs.rename(&tmp, &key).unwrap();
        if step < 75 {
            fs.sync_dir(root).unwrap();
        }
        if step == 75 {
            // Inject the hidden bug: write + sync_all + rename WITHOUT subsequent sync_dir!
            let bug_fd = fs
                .open("/critical.tmp", OpenOpts::read_write_create())
                .unwrap();
            fs.pwrite(bug_fd, 0, b"committed-epoch-99").unwrap();
            fs.sync_all(bug_fd).unwrap();
            fs.close(bug_fd).unwrap();
            fs.rename("/critical.tmp", "/critical.db").unwrap();
        }
    }
    while fs.trace().records.len() < 500 {
        let fd = fs.open("/pad.dat", OpenOpts::read_write_create()).unwrap();
        fs.pwrite(fd, 0, b"pad").unwrap();
        fs.close(fd).unwrap();
    }

    let full_trace = fs.trace().with_crash_seed(13);
    assert!(
        full_trace.records.len() >= 500,
        "expected >= 500 ops, got {}",
        full_trace.records.len()
    );

    let check = |candidate: &SimFs| -> Result<(), String> {
        match candidate.read_file("/critical.db") {
            Ok(bytes) if bytes == b"committed-epoch-99" => Ok(()),
            Ok(other) => Err(format!("corrupt critical.db: {other:?}")),
            Err(e) => Err(format!("lost committed /critical.db: {e}")),
        }
    };

    let t0 = Instant::now();
    let minimized = shrink_failing_trace(&full_trace, check);
    let elapsed = t0.elapsed();

    assert!(
        elapsed.as_millis() < 500,
        "ddmin took {} ms (budget < 500 ms)",
        elapsed.as_millis()
    );
    assert!(
        minimized.ops.len() <= 5,
        "expected <= 5 minimized ops, got {}: {:?}",
        minimized.ops.len(),
        minimized.ops
    );

    // Verify FVFS\x01 round-trip and replay validity of minimized trace.
    let wire = minimized.trace.encode();
    let decoded = OpTrace::decode(&wire).expect("decode minimized trace");
    let replayed_pre = decoded
        .replay()
        .expect("minimized trace must replay validly");
    assert!(check(&replayed_pre).is_ok());
    let (replayed_post, _) =
        replayed_pre.crash_fork_with_mask(minimized.crash_seed, minimized.mask.clone());
    assert!(check(&replayed_post).is_err());
}

#[test]
fn ddmin_minimizes_torn_sector_mask_bits_and_sim_runner_explores_seeds() {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 512,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: false,
    };
    let runner = SimRunner::new(cfg);

    // Multi-sector write without sync_all where landing sector 3 without sector 0 breaks framing.
    let err = runner
        .explore(
            64,
            |fs, _seed| {
                let fd = fs.open("/frame.wal", OpenOpts::read_write_create())?;
                fs.set_len(fd, 4096)?;
                fs.sync_all(fd)?;
                let mut batch = [0u8; 4096];
                for s in 0..8 {
                    batch[s * 512] = 0xEE;
                }
                fs.pwrite(fd, 0, &batch)?;
                Ok(())
            },
            |crashed| {
                let bytes = crashed.read_file("/frame.wal").map_err(|e| e.to_string())?;
                let n_secs = bytes.len() / 512;
                if n_secs == 0 {
                    return Ok(());
                }
                // Invariant broken if any tail sector (1..n_secs) landed while header sector 0 stayed 0.
                let head_landed = bytes[0] == 0xEE;
                let any_tail_landed = (1..n_secs).any(|s| bytes[s * 512] == 0xEE);
                if !head_landed && any_tail_landed {
                    Err("out-of-order tail sector without header sector".into())
                } else {
                    Ok(())
                }
            },
        )
        .expect_err("SimRunner::explore must find out-of-order sector anomaly");

    assert!(err.seeds_tested <= 64);
    assert!(err.minimized.ops.len() <= 5);
    // Out of 8 dirty sectors, minimal failing mask needs only 1 single out-of-order tail sector bit!
    assert_eq!(err.minimized.mask.landed_count(), 1);
}

#[test]
fn regression_post_crash_recovery_shrink_replays_without_zero_op_collapse() {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 128,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    };
    let mut fs = SimFs::new(cfg, 55);
    let root = fs.open_dir("/").unwrap();
    let fd = fs.open("/db", OpenOpts::read_write_create()).unwrap();
    fs.pwrite(fd, 0, b"durable-v1").unwrap();
    fs.sync_all(fd).unwrap();
    fs.sync_dir(root).unwrap();
    fs.close(fd).unwrap();

    // First power cut -> recovery opens existing /db WITHOUT create=true and writes v2 unsynced.
    let (mut rec, _) = fs.crash_fork(0);
    let rfd = rec
        .open("/db", OpenOpts::new().read(true).write(true))
        .unwrap();
    rec.pwrite(rfd, 0, b"volatile-v2").unwrap();

    // Find a second-crash seed that drops volatile-v2, then shrink `rec.trace()`.
    let seed2 = (0..64u64)
        .find(|&s| {
            rec.crash_fork(s).0.read_file("/db").ok().as_deref() != Some(&b"volatile-v2"[..])
        })
        .expect("must find second crash dropping unsynced recovery write");

    let min = shrink_failing_trace(&rec.trace().with_crash_seed(seed2), |crashed2| {
        let got = crashed2.read_file("/db").map_err(|e| e.to_string())?;
        if got == b"volatile-v2" {
            Ok(())
        } else {
            Err(format!("recovery write lost: {got:?}"))
        }
    });

    assert!(
        !min.ops.is_empty(),
        "ddmin must never collapse post-crash trace to 0 ops"
    );
    let decoded = OpTrace::decode(&min.trace.encode()).unwrap();
    let replayed = decoded
        .replay()
        .expect("minimized post-crash trace must replay");
    assert_eq!(replayed.read_file("/db").unwrap(), b"volatile-v2");
    let (post2, _) = replayed.crash_fork_with_mask(decoded.crash_seed, decoded.crash_mask.unwrap());
    assert_ne!(
        post2.read_file("/db").ok().as_deref(),
        Some(&b"volatile-v2"[..])
    );
}
