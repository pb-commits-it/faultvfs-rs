use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

use faultvfs::{
    replay_ftrace_file, replay_ftrace_jsonl, shrink_failing_trace, Error, FallocateMode, FaultRule,
    FaultSchedule, FtraceDocument, MinimizedMeta, OpKind, OpRecord, OpTrace, OpenOpts,
    ReplayLimits, SectorSize, SimConfig, SimFs, TornPolicy, TornSectorMask, MAX_FTRACE_FILE_BYTES,
    MAX_FTRACE_LINE_BYTES, MAX_TRACE_RECORDS,
};

fn temp_file(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("faultvfs-c2-{}-{name}", std::process::id()));
    p
}

#[test]
fn state_hash_canonical_invariance_and_hard_link_topology_non_collision() {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 64,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    };

    // Tree A: two hard links /a and /b pointing to ONE inode.
    let mut fs_linked = SimFs::new(cfg.clone(), 1);
    let r1 = fs_linked.open_dir("/").unwrap();
    let fd = fs_linked.open("/a", OpenOpts::read_write_create()).unwrap();
    fs_linked.pwrite(fd, 0, b"identical-bytes").unwrap();
    fs_linked.sync_all(fd).unwrap();
    fs_linked.link("/a", "/b").unwrap();
    fs_linked.sync_dir(r1).unwrap();
    let h_linked_pre = fs_linked.state_hash();
    let (linked_post, _) = fs_linked.crash_fork(99);
    assert_eq!(
        h_linked_pre,
        linked_post.state_hash(),
        "synced tree state_hash must match identically before and after crash"
    );

    // Tree B: two distinct inodes /a and /b holding identical bytes.
    let mut fs_separate = SimFs::new(cfg.clone(), 1);
    let r2 = fs_separate.open_dir("/").unwrap();
    let fa = fs_separate
        .open("/a", OpenOpts::read_write_create())
        .unwrap();
    fs_separate.pwrite(fa, 0, b"identical-bytes").unwrap();
    fs_separate.sync_all(fa).unwrap();
    let fb = fs_separate
        .open("/b", OpenOpts::read_write_create())
        .unwrap();
    fs_separate.pwrite(fb, 0, b"identical-bytes").unwrap();
    fs_separate.sync_all(fb).unwrap();
    fs_separate.sync_dir(r2).unwrap();
    assert_ne!(
        h_linked_pre,
        fs_separate.state_hash(),
        "hard-link topology must not collide with two separate identical files"
    );

    // Tree C: identical synced tree constructed via different raw InodeId allocation order must produce the same hash!
    let mut fs_reordered = SimFs::new(cfg, 2);
    let r3 = fs_reordered.open_dir("/").unwrap();
    let noise = fs_reordered
        .open("/ephem", OpenOpts::read_write_create())
        .unwrap();
    fs_reordered.close(noise).unwrap();
    fs_reordered.unlink("/ephem").unwrap();
    let fx = fs_reordered
        .open("/a", OpenOpts::read_write_create())
        .unwrap();
    fs_reordered.pwrite(fx, 0, b"identical-bytes").unwrap();
    fs_reordered.sync_all(fx).unwrap();
    fs_reordered.link("/a", "/b").unwrap();
    fs_reordered.sync_dir(r3).unwrap();
    assert_ne!(
        fs_linked.inode_number("/a").unwrap(),
        fs_reordered.inode_number("/a").unwrap()
    );
    assert_eq!(
        h_linked_pre,
        fs_reordered.state_hash(),
        "state_hash must be independent of raw InodeId numbering"
    );
}

#[test]
fn ftrace_jsonl_roundtrip_lossless_u64_seeds_replay_identity_and_minimized_meta() {
    let high_root_seed = (1u64 << 60) + 123_456_789_012_345;
    let high_crash_seed = u64::MAX - 42;
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 128,
        torn_policy: TornPolicy::PartialSectorReorder,
        require_parent_dir_sync: true,
    };
    let mut fs = SimFs::new(cfg, high_root_seed);
    fs.clock().advance_ns(12_345);
    let root = fs.open_dir("/").unwrap();
    fs.create_dir_all("/db/wal").unwrap();
    let wal_dir = fs.open_dir("/db/wal").unwrap();
    let fd = fs
        .open("/db/wal/seg1", OpenOpts::read_write_create())
        .unwrap();
    fs.fallocate(fd, FallocateMode::Allocate, 0, 1024).unwrap();
    fs.pwrite(fd, 0, b"frame-0001-payload").unwrap();
    fs.sync_all(fd).unwrap();
    fs.link("/db/wal/seg1", "/db/wal/seg1.bak").unwrap();
    fs.sync_dir(root).unwrap();
    fs.sync_dir(wal_dir).unwrap();
    fs.ftruncate(fd, 600).unwrap();
    fs.pwrite(fd, 0, &[0x5A; 512]).unwrap();
    fs.set_schedule(
        FaultSchedule::new()
            .with_rule(FaultRule::enospc_after(500))
            .with_rule(FaultRule::eio_on_sync("/other", (0, 512)))
            .with_rule(FaultRule::torn_sector("/other", 1, 128)),
    );

    let (post_orig, receipt_orig) = fs.crash_fork(high_crash_seed);
    let trace = fs
        .trace()
        .with_crash_mask(high_crash_seed, receipt_orig.mask.clone());

    let jsonl = trace.to_ftrace_jsonl().expect("encode ftrace.v1 JSONL");
    // Verify lossless decimal-string u64 seeds (no IEEE-754 2^53 truncation!).
    assert!(jsonl.contains(&format!("\"root_seed\":\"{high_root_seed}\"")));
    assert!(jsonl.contains(&format!("\"crash_seed\":\"{high_crash_seed}\"")));

    // Byte-for-byte deterministic re-serialization.
    let decoded = OpTrace::from_ftrace_jsonl(&jsonl).expect("decode ftrace.v1 JSONL");
    assert_eq!(decoded, trace);
    assert_eq!(decoded.to_ftrace_jsonl().unwrap(), jsonl);

    // Exact replay matches both original post-crash image and FVFS\x01 binary replay across 3 runs.
    let bin_pre = OpTrace::decode(&trace.encode()).unwrap().replay().unwrap();
    let (bin_post, _) = bin_pre.crash_fork_with_mask(high_crash_seed, receipt_orig.mask.clone());
    for _ in 0..3 {
        let out = replay_ftrace_jsonl(&jsonl).expect("replay_ftrace_jsonl");
        assert_eq!(out.state_hash, post_orig.state_hash());
        assert_eq!(out.state_hash, bin_post.state_hash());
        assert_eq!(
            out.post_crash.read_file("/db/wal/seg1").ok(),
            post_orig.read_file("/db/wal/seg1").ok()
        );
    }

    // MinimizedFailure::to_ftrace_jsonl preserves minimized_meta and replays identically.
    let mut mfs = SimFs::new(
        SimConfig {
            sector_size: SectorSize::B512,
            max_sectors: 64,
            torn_policy: TornPolicy::AtomicSectorSubset,
            require_parent_dir_sync: true,
        },
        77,
    );
    let tfd = mfs.open("/kv.tmp", OpenOpts::read_write_create()).unwrap();
    mfs.pwrite(tfd, 0, b"v2").unwrap();
    mfs.sync_all(tfd).unwrap();
    mfs.close(tfd).unwrap();
    mfs.rename("/kv.tmp", "/kv.db").unwrap(); // missing sync_dir
    let min = shrink_failing_trace(&mfs.trace().with_crash_seed(3), |cand| {
        if cand.exists("/kv.db") {
            Ok(())
        } else {
            Err("lost /kv.db".into())
        }
    });
    let min_jsonl = min.to_ftrace_jsonl().expect("MinimizedFailure to JSONL");
    assert!(min_jsonl.contains("\"type\":\"minimized_meta\""));
    let doc = FtraceDocument::from_jsonl(&min_jsonl).expect("parse MinimizedFailure JSONL");
    let meta = doc.minimized_meta.as_ref().expect("minimized_meta present");
    assert_eq!(meta.failure_message, min.failure_message);
    assert_eq!(meta.original_op_count, min.original_op_count);
    assert_eq!(meta.original_landed_bits, min.original_landed_bits);
    assert_eq!(meta.evaluations, min.evaluations);
    let min_out = doc.replay_exact().expect("replay minimized doc");
    assert!(!min_out.post_crash.exists("/kv.db"));
}

#[test]
fn ftrace_jsonl_rejects_every_single_byte_corruption_structural_tampering_and_dos_bounds() {
    let mut fs = SimFs::new(SimConfig::default(), 42);
    let fd = fs.open("/a.wal", OpenOpts::read_write_create()).unwrap();
    fs.pwrite(fd, 0, b"hello-ftrace-v1").unwrap();
    let (_, rec) = fs.crash_fork(9);
    let trace = fs.trace().with_crash_mask(9, rec.mask);
    let jsonl = trace.to_ftrace_jsonl().unwrap();

    // 1. Every single-byte mutation across the entire document must be rejected!
    let raw = jsonl.as_bytes();
    for i in 0..raw.len() {
        let mut mutated = raw.to_vec();
        mutated[i] = if mutated[i] == b'x' { b'y' } else { b'x' };
        let res = FtraceDocument::read_from(mutated.as_slice());
        assert!(
            res.is_err(),
            "mutation at byte {i} ({:?}) was not rejected",
            raw[i] as char
        );
    }

    // 2. Line drop, line duplication, missing footer, and trailing line after footer rejected.
    let lines: Vec<&str> = jsonl.lines().collect();
    assert!(lines.len() >= 4);
    let missing_footer = format!("{}\n", lines[..lines.len() - 1].join("\n"));
    assert_eq!(
        FtraceDocument::from_jsonl(&missing_footer),
        Err(Error::TraceCorrupt)
    );
    let extra_after_footer = format!("{jsonl}{}\n", lines[lines.len() - 1]);
    assert_eq!(
        FtraceDocument::from_jsonl(&extra_after_footer),
        Err(Error::TraceCorrupt)
    );

    // 3. Unknown schema version -> Err(Error::UnsupportedVersion(_)).
    let bad_schema = jsonl.replacen("\"ftrace.v1\"", "\"ftrace.v9\"", 1);
    assert!(matches!(
        FtraceDocument::from_jsonl(&bad_schema),
        Err(Error::UnsupportedVersion(_))
    ));

    // 4. record_count > MAX_TRACE_RECORDS -> Err(Error::RecordLimitExceeded(_)).
    let huge_cnt_header = format!(
        "{{\"type\":\"header\",\"schema\":\"ftrace.v1\",\"sector_size\":4096,\"max_sectors\":16384,\"torn_policy\":{{\"kind\":\"atomic_sector_subset\"}},\"require_parent_dir_sync\":true,\"root_seed\":\"0\",\"crash_seed\":\"0\",\"record_count\":{},\"payload_encoding\":\"hex\"}}\n",
        MAX_TRACE_RECORDS + 1
    );
    assert_eq!(
        FtraceDocument::from_jsonl(&huge_cnt_header),
        Err(Error::RecordLimitExceeded(MAX_TRACE_RECORDS + 1))
    );

    // 5. Duplicate JSON keys rejected cleanly (even if CRC were recomputed).
    let dup_key_line = "{\"type\":\"header\",\"type\":\"header\",\"schema\":\"ftrace.v1\"}\n";
    assert_eq!(
        FtraceDocument::from_jsonl(dup_key_line),
        Err(Error::TraceCorrupt)
    );

    // 6. Deeply nested JSON (> MAX_JSON_DEPTH = 16) rejected without stack overflow.
    let deep = format!("{}{}\n", "[".repeat(64), "]".repeat(64));
    assert_eq!(FtraceDocument::from_jsonl(&deep), Err(Error::TraceCorrupt));

    // 7. Fallible encode: Pwrite whose hex line exceeds MAX_FTRACE_LINE_BYTES (32 MiB) returns RecordLimitExceeded.
    let mut big_fs = SimFs::new(
        SimConfig {
            sector_size: SectorSize::B4096,
            max_sectors: 8192,
            torn_policy: TornPolicy::AtomicSectorSubset,
            require_parent_dir_sync: false,
        },
        1,
    );
    let bfd = big_fs.open("/big", OpenOpts::read_write_create()).unwrap();
    // 17 MiB payload -> 34 MiB hex string -> exceeds 32 MiB single-line cap!
    big_fs
        .pwrite(bfd, 0, &vec![0xABu8; 17 * 1024 * 1024])
        .unwrap();
    assert!(matches!(
        big_fs.trace().to_ftrace_jsonl(),
        Err(Error::RecordLimitExceeded(_))
    ));

    // 8. A5 bounded streaming read: > 32 MiB unterminated line rejected before unbounded allocation!
    struct RepeatingByteReader {
        remaining: u64,
        byte: u8,
    }
    impl std::io::Read for RepeatingByteReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.remaining == 0 {
                return Ok(0);
            }
            let n = (buf.len() as u64).min(self.remaining) as usize;
            buf[..n].fill(self.byte);
            self.remaining -= n as u64;
            Ok(n)
        }
    }
    let giant_line = RepeatingByteReader {
        remaining: (MAX_FTRACE_LINE_BYTES as u64) + 1024,
        byte: b'a',
    };
    assert_eq!(
        FtraceDocument::read_from(giant_line),
        Err(Error::TraceCorrupt)
    );

    // 9. A5 bounded file size cap: file metadata > MAX_FTRACE_FILE_BYTES (256 MiB) rejected immediately via sparse file!
    let huge_path = temp_file("oversized.ftrace.jsonl");
    {
        let f = File::create(&huge_path).unwrap();
        f.set_len(MAX_FTRACE_FILE_BYTES + 1).unwrap();
    }
    let huge_res = replay_ftrace_file(&huge_path);
    let _ = fs::remove_file(&huge_path);
    assert_eq!(huge_res.err(), Some(Error::TraceCorrupt));
}

#[test]
fn faultvfs_replay_cli_exit_codes_0_2_3_4_and_b1_large_fallocate_anti_dos() {
    let bin = env!("CARGO_BIN_EXE_faultvfs-replay");

    // 1. Exit 2 on invalid CLI arguments.
    let bad_arg = Command::new(bin).arg("--not-a-real-flag").output().unwrap();
    assert_eq!(bad_arg.status.code(), Some(2));
    let no_arg = Command::new(bin).output().unwrap();
    assert_eq!(no_arg.status.code(), Some(2));

    // 2. Exit 3 on missing file and on corrupt trace file.
    let missing = Command::new(bin)
        .arg("/nonexistent/path/trace.ftrace.jsonl")
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(3));

    let corrupt_path = temp_file("corrupt.ftrace.jsonl");
    fs::write(&corrupt_path, b"{\"type\":\"header\",\"broken\":true}\n").unwrap();
    let corrupt_out = Command::new(bin).arg(&corrupt_path).output().unwrap();
    let _ = fs::remove_file(&corrupt_path);
    assert_eq!(corrupt_out.status.code(), Some(3));

    // 3. Normal valid trace -> exit 0, --json, --verify-runs 3, --expect-hash match (0) & mismatch (4).
    let mut fs = SimFs::new(
        SimConfig {
            sector_size: SectorSize::B512,
            max_sectors: 64,
            torn_policy: TornPolicy::PartialSectorReorder,
            require_parent_dir_sync: true,
        },
        88,
    );
    let root = fs.open_dir("/").unwrap();
    let fd = fs.open("/cli.db", OpenOpts::read_write_create()).unwrap();
    fs.pwrite(fd, 0, b"cli-replay-payload").unwrap();
    fs.sync_all(fd).unwrap();
    fs.sync_dir(root).unwrap();
    fs.pwrite(fd, 0, &[0x99; 512]).unwrap();
    let mask = TornSectorMask::new(vec![true], None).with_partial_splits(BTreeMap::from([(0, 64)]));
    let trace = fs.trace().with_crash_mask(5, mask);
    let valid_path = temp_file("valid.ftrace.jsonl");
    trace.write_ftrace_file(&valid_path).unwrap();

    let expected_hash = replay_ftrace_file(&valid_path).unwrap().state_hash;
    let hex_hash = format!("0x{expected_hash:016x}");
    let ok_out = Command::new(bin)
        .args([
            valid_path.to_str().unwrap(),
            "--json",
            "--verify-runs",
            "3",
            "--expect-hash",
            &hex_hash,
        ])
        .output()
        .unwrap();
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let stdout = String::from_utf8(ok_out.stdout).unwrap();
    assert!(stdout.contains("\"status\":\"ok\""));
    assert!(stdout.contains(&hex_hash));

    // Wrong --expect-hash -> exit 4!
    let wrong_hash = format!("0x{:016x}", expected_hash ^ 1);
    let mismatch_out = Command::new(bin)
        .args([valid_path.to_str().unwrap(), "--expect-hash", &wrong_hash])
        .output()
        .unwrap();
    let _ = fs::remove_file(&valid_path);
    assert_eq!(mismatch_out.status.code(), Some(4));

    // 4. B1 anti-DoS large fallocate trace:
    //    - Default 64 GiB ReplayLimits rejects max_sectors = u32::MAX (16 TiB) with exit 4.
    //    - --max-virtual-bytes 0 (ReplayLimits::unlimited()) replays in O(1) memory with exit 0!
    let mut big = SimFs::new(
        SimConfig {
            sector_size: SectorSize::B4096,
            max_sectors: u32::MAX,
            torn_policy: TornPolicy::AtomicSectorSubset,
            require_parent_dir_sync: false,
        },
        99,
    );
    let bfd = big
        .open("/huge_extent.bin", OpenOpts::read_write_create())
        .unwrap();
    big.fallocate(bfd, FallocateMode::Allocate, 0, u64::from(u32::MAX) * 4096)
        .unwrap();
    big.sync_all(bfd).unwrap();
    let big_trace = big.trace().with_crash_seed(1);
    let big_path = temp_file("huge_fallocate.ftrace.jsonl");
    big_trace.write_ftrace_file(&big_path).unwrap();

    // Direct library check of ReplayLimits::untrusted_default vs unlimited:
    let big_doc = FtraceDocument::read_file(&big_path).unwrap();
    assert!(matches!(
        big_doc.replay_exact(),
        Err(Error::ReplayFailed(_))
    ));
    let unlimited_out = big_doc
        .replay_exact_with_limits(ReplayLimits::unlimited())
        .expect("unlimited replay of u32::MAX fallocate must succeed in O(1) memory");
    assert_eq!(
        unlimited_out
            .post_crash
            .file_len("/huge_extent.bin")
            .unwrap(),
        u64::from(u32::MAX) * 4096
    );

    // CLI default cap -> exit 4
    let cli_capped = Command::new(bin).arg(&big_path).output().unwrap();
    assert_eq!(cli_capped.status.code(), Some(4));

    // CLI --max-virtual-bytes 0 -> exit 0
    let cli_unlim = Command::new(bin)
        .args([big_path.to_str().unwrap(), "--max-virtual-bytes", "0"])
        .output()
        .unwrap();
    let _ = fs::remove_file(&big_path);
    assert_eq!(
        cli_unlim.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&cli_unlim.stderr)
    );

    // Verify ReplayFailed exit code 4 on bidirectional expected_ok divergence!
    let mut div_path = temp_file("diverge.ftrace.jsonl");
    let mut f = File::create(&div_path).unwrap();
    // Create a valid JSONL where expected_ok is flipped so replay diverges.
    let mut dfs = SimFs::new(SimConfig::default(), 1);
    let _ = dfs.open("/no_such", OpenOpts::read_only()); // expected_ok = false
    let mut dtrace = dfs.trace();
    dtrace.records[0].expected_ok = true; // tamper expected_ok before encoding valid CRC!
    let djsonl = dtrace.to_ftrace_jsonl().unwrap();
    f.write_all(djsonl.as_bytes()).unwrap();
    drop(f);
    let div_out = Command::new(bin).arg(&div_path).output().unwrap();
    let _ = fs::remove_file(&div_path);
    assert_eq!(div_out.status.code(), Some(4));
    div_path.clear();
}

#[test]
fn ftrace_jsonl_non_ascii_256kib_line_parses_in_linear_time() {
    // Mix 2-byte ('é'), 3-byte ('中'), and 4-byte ('🦀') UTF-8 characters (> 256 KiB total).
    let unit = "é中🦀";
    let repeat_count = (256 * 1024) / unit.len() + 1;
    let huge_non_ascii = unit.repeat(repeat_count);
    assert!(huge_non_ascii.len() > 256 * 1024);

    // 1. Valid 256 KiB non-ASCII minimized_meta round-trip must parse linearly in milliseconds.
    let fs = SimFs::new(SimConfig::default(), 7);
    let doc = FtraceDocument::new(fs.trace()).with_minimized_meta(MinimizedMeta {
        failure_message: huge_non_ascii.clone(),
        original_op_count: 10,
        original_landed_bits: 1,
        evaluations: 5,
    });
    let jsonl = doc.to_jsonl().expect("encode 256 KiB non-ASCII ftrace");

    let t0 = Instant::now();
    let decoded = FtraceDocument::from_jsonl(&jsonl).expect("decode 256 KiB non-ASCII ftrace");
    let elapsed_valid = t0.elapsed();
    assert_eq!(
        decoded.minimized_meta.as_ref().unwrap().failure_message,
        huge_non_ascii
    );
    assert!(
        elapsed_valid.as_millis() < 500,
        "256 KiB valid non-ASCII JSONL took {} ms (must be O(n), not quadratic)",
        elapsed_valid.as_millis()
    );

    // 2. Crafted untrusted 256 KiB non-ASCII JSONL line must be rejected linearly in milliseconds.
    let crafted = format!("{{\"type\":\"header\",\"msg\":\"{huge_non_ascii}\"}}\n");
    let t1 = Instant::now();
    let err = FtraceDocument::from_jsonl(&crafted);
    let elapsed_crafted = t1.elapsed();
    assert_eq!(err, Err(Error::TraceCorrupt));
    assert!(
        elapsed_crafted.as_millis() < 500,
        "256 KiB crafted non-ASCII JSONL took {} ms (must be O(n), not quadratic)",
        elapsed_crafted.as_millis()
    );
}

#[test]
fn public_api_non_canonical_masks_align_between_encoders_decoders_and_materialization() {
    // L3: Public-API masks carrying out-of-range partial splits or prefix_len > u32::MAX must
    // canonicalize identically across FVFS\x01 and .ftrace.jsonl encoders without panicking,
    // decode cleanly in both codecs, and replay to the identical post-crash state_hash.
    let cfg_512 = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 64,
        torn_policy: TornPolicy::PartialSectorReorder,
        require_parent_dir_sync: true,
    };
    let mut fs = SimFs::new(cfg_512.clone(), 42);
    let root = fs.open_dir("/").unwrap();
    let fd = fs.open("/data.bin", OpenOpts::read_write_create()).unwrap();
    fs.pwrite(fd, 0, &[0x11; 1024]).unwrap();
    fs.sync_all(fd).unwrap();
    fs.sync_dir(root).unwrap();
    fs.pwrite(fd, 0, &[0xAA; 1024]).unwrap();

    // Case 1: Mix of valid split (64 < 512), out-of-range split (512 == sector_size),
    // and huge prefix_len (> u32::MAX on 64-bit) plus valid dir prefix.
    let mut raw_dirs = BTreeMap::from([(1u64, 2usize)]);
    if usize::BITS > 32 {
        raw_dirs.insert(99u64, usize::MAX);
    }
    let mixed_mask = TornSectorMask::new(vec![true, true], None)
        .with_partial_splits(BTreeMap::from([(0, 64), (1, 512)]))
        .with_dir_dentry_prefixes(raw_dirs);
    if usize::BITS > 32 {
        assert!(
            !mixed_mask.dir_dentry_prefixes().contains_key(&99),
            "with_dir_dentry_prefixes must drop prefix_len > u32::MAX canonically"
        );
    }

    let (direct_post, _) = fs.crash_fork_with_mask(9, mixed_mask.clone());
    let trace = fs.trace().with_crash_mask(9, mixed_mask);

    // Binary FVFS\x01 encode must not panic and must decode cleanly.
    let bin = trace.encode();
    let dec_bin = OpTrace::decode(&bin).expect("FVFS\\x01 decode must succeed");
    assert_eq!(
        dec_bin.crash_mask.as_ref().unwrap().partial_splits().len(),
        1
    );
    assert_eq!(
        dec_bin.crash_mask.as_ref().unwrap().partial_split(0),
        Some(64)
    );
    assert_eq!(dec_bin.crash_mask.as_ref().unwrap().partial_split(1), None);

    // .ftrace.jsonl encode must decode cleanly to the exact same canonical OpTrace!
    let jsonl = trace.to_ftrace_jsonl().expect("ftrace encode must succeed");
    let dec_jsonl = OpTrace::from_ftrace_jsonl(&jsonl).expect("ftrace decode must succeed");
    assert_eq!(dec_bin, dec_jsonl);

    let replayed = replay_ftrace_jsonl(&jsonl).expect("replay canonicalized trace");
    assert_eq!(replayed.state_hash, direct_post.state_hash());

    // Case 2: Mask whose ONLY extension entries are out-of-range splits (all filtered out -> empty ext!).
    let only_oob_mask = TornSectorMask::new(vec![true, true], None)
        .with_partial_splits(BTreeMap::from([(0, 512), (1, u16::MAX)]));
    let trace_oob = fs.trace().with_crash_mask(10, only_oob_mask.clone());
    let dec_oob_bin = OpTrace::decode(&trace_oob.encode())
        .expect("all-OOB splits must omit empty 0x02 ext block and decode cleanly");
    let dec_oob_jsonl = OpTrace::from_ftrace_jsonl(&trace_oob.to_ftrace_jsonl().unwrap())
        .expect("all-OOB splits must decode cleanly in .ftrace.jsonl");
    assert_eq!(dec_oob_bin, dec_oob_jsonl);
    assert!(dec_oob_bin
        .crash_mask
        .as_ref()
        .unwrap()
        .partial_splits()
        .is_empty());

    // Case 3: Inline OpKind::Crash carrying out-of-range split also canonicalizes cleanly in both codecs.
    let inline_trace = OpTrace::new(
        cfg_512,
        7,
        vec![OpRecord {
            kind: OpKind::Crash {
                crash_seed: 3,
                mask: only_oob_mask,
            },
            expected_ok: true,
        }],
    );
    let dec_inline_bin =
        OpTrace::decode(&inline_trace.encode()).expect("inline Crash binary decode");
    let dec_inline_jsonl = OpTrace::from_ftrace_jsonl(&inline_trace.to_ftrace_jsonl().unwrap())
        .expect("inline Crash jsonl decode");
    assert_eq!(dec_inline_bin, dec_inline_jsonl);

    // Case 4: Same split value (512) IS valid and preserved when trace sector_size is 4096 B!
    let cfg_4096 = SimConfig {
        sector_size: SectorSize::B4096,
        max_sectors: 64,
        torn_policy: TornPolicy::PartialSectorReorder,
        require_parent_dir_sync: true,
    };
    let mask_4k =
        TornSectorMask::new(vec![true], None).with_partial_splits(BTreeMap::from([(0, 512)]));
    let trace_4k = OpTrace::new(cfg_4096, 1, Vec::new()).with_crash_mask(1, mask_4k);
    let dec_4k_bin = OpTrace::decode(&trace_4k.encode()).unwrap();
    let dec_4k_jsonl = OpTrace::from_ftrace_jsonl(&trace_4k.to_ftrace_jsonl().unwrap()).unwrap();
    assert_eq!(
        dec_4k_bin.crash_mask.as_ref().unwrap().partial_split(0),
        Some(512)
    );
    assert_eq!(dec_4k_bin, dec_4k_jsonl);
}
