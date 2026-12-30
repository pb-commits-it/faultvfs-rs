use std::collections::BTreeMap;
use std::io;

use faultvfs::{
    crc32c, crc32c_append, replay_ftrace_jsonl, FallocateMode, FileId, OpKind, OpTrace, OpenOpts,
    SectorSize, SimConfig, SimFs, SimRunner, SplitMix64, TornPolicy,
};

/// RocksDB/SQLite-style multi-file storage engine storing under `/`:
/// - `/wal_0001.log`, `/wal_0002.log`, ... (`512 B` sector-aligned CRC-32C-framed WAL segments)
/// - `/ckpt_0001.sst`, `/ckpt_0002.sst`, ... (immutable CRC-32C-guarded sorted KV checkpoints)
/// - `/MANIFEST.current` (atomic pointer swapped via `/MANIFEST.tmp` -> `sync_all` -> `rename` -> `sync_dir`)
struct WalCheckpointEngine;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Manifest {
    epoch: u64,
    ckpt_path: String,
    checkpoint_lsn: u64,
    active_wal_path: String,
}

#[derive(Clone, Debug)]
struct RecoveredState {
    lsn: u64,
    kv: BTreeMap<String, Vec<u8>>,
    manifest: Option<Manifest>,
}

impl WalCheckpointEngine {
    fn encode_wal_frame(lsn: u64, key: &str, val: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(25 + key.len() + val.len());
        frame.extend_from_slice(b"WLOG1");
        frame.extend_from_slice(&lsn.to_le_bytes());
        frame.extend_from_slice(&(key.len() as u32).to_le_bytes());
        frame.extend_from_slice(&(val.len() as u32).to_le_bytes());
        let crc = crc32c_append(crc32c_append(crc32c(&frame), key.as_bytes()), val);
        frame.extend_from_slice(&crc.to_le_bytes());
        frame.extend_from_slice(key.as_bytes());
        frame.extend_from_slice(val);
        frame
    }

    fn append_wal_record(
        fs: &mut SimFs,
        fd: FileId,
        off: &mut u64,
        lsn: u64,
        key: &str,
        val: &[u8],
        pad_sector: bool,
    ) -> io::Result<()> {
        let frame = Self::encode_wal_frame(lsn, key, val);
        fs.pwrite(fd, *off, &frame)?;
        *off += frame.len() as u64;
        if pad_sector {
            *off = off.next_multiple_of(512);
        }
        Ok(())
    }

    fn recover_wal(raw: &[u8], min_lsn_exclusive: u64, kv: &mut BTreeMap<String, Vec<u8>>) -> u64 {
        let mut cur = 0usize;
        let mut max_lsn = min_lsn_exclusive;
        let mut next_expected_lsn = min_lsn_exclusive + 1;
        while cur < raw.len() {
            if raw[cur] == 0 {
                let next_sec = (cur + 512) & !511;
                if next_sec <= raw.len()
                    && next_sec > cur
                    && raw[cur..next_sec].iter().all(|&b| b == 0)
                {
                    cur = next_sec;
                    continue;
                }
                break;
            }
            if cur + 25 > raw.len() || &raw[cur..cur + 5] != b"WLOG1" {
                break;
            }
            let lsn = u64::from_le_bytes(raw[cur + 5..cur + 13].try_into().unwrap());
            let klen = u32::from_le_bytes(raw[cur + 13..cur + 17].try_into().unwrap()) as usize;
            let vlen = u32::from_le_bytes(raw[cur + 17..cur + 21].try_into().unwrap()) as usize;
            let want_crc = u32::from_le_bytes(raw[cur + 21..cur + 25].try_into().unwrap());
            if klen > 65_536 || vlen > 1_048_576 || cur + 25 + klen + vlen > raw.len() {
                break;
            }
            let kbytes = &raw[cur + 25..cur + 25 + klen];
            let vbytes = &raw[cur + 25 + klen..cur + 25 + klen + vlen];
            let got_crc = crc32c_append(crc32c_append(crc32c(&raw[cur..cur + 21]), kbytes), vbytes);
            if got_crc != want_crc {
                break;
            }
            let Ok(kstr) = std::str::from_utf8(kbytes) else {
                break;
            };
            if lsn <= min_lsn_exclusive {
                cur += 25 + klen + vlen;
                continue;
            }
            if lsn != next_expected_lsn {
                break;
            }
            kv.insert(kstr.to_owned(), vbytes.to_vec());
            max_lsn = lsn;
            next_expected_lsn += 1;
            cur += 25 + klen + vlen;
        }
        max_lsn
    }

    fn encode_checkpoint(checkpoint_lsn: u64, kv: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
        let mut body = Vec::with_capacity(2048);
        body.extend_from_slice(b"CKPT1");
        body.extend_from_slice(&checkpoint_lsn.to_le_bytes());
        body.extend_from_slice(&(kv.len() as u32).to_le_bytes());
        for (k, v) in kv {
            body.extend_from_slice(&(k.len() as u32).to_le_bytes());
            body.extend_from_slice(&(v.len() as u32).to_le_bytes());
            body.extend_from_slice(k.as_bytes());
            body.extend_from_slice(v);
        }
        // Pad past 3 x 512 B sectors so unsynced checkpoints span multiple physical sectors.
        let min_body = 1532usize;
        let pad_len = min_body.saturating_sub(body.len());
        body.extend_from_slice(&(pad_len as u32).to_le_bytes());
        body.extend(std::iter::repeat_n(0x55u8, pad_len));
        let crc = crc32c(&body);
        body.extend_from_slice(&crc.to_le_bytes());
        body
    }

    fn decode_checkpoint(raw: &[u8]) -> Result<(u64, BTreeMap<String, Vec<u8>>), String> {
        if raw.len() < 25 || &raw[0..5] != b"CKPT1" {
            return Err("invalid or truncated CKPT1 header".into());
        }
        let body = &raw[..raw.len() - 4];
        let want_crc = u32::from_le_bytes(raw[raw.len() - 4..].try_into().unwrap());
        if crc32c(body) != want_crc {
            return Err("CKPT1 CRC-32C mismatch".into());
        }
        let ckpt_lsn = u64::from_le_bytes(body[5..13].try_into().unwrap());
        let count = u32::from_le_bytes(body[13..17].try_into().unwrap()) as usize;
        let mut cur = 17usize;
        let mut kv = BTreeMap::new();
        for _ in 0..count {
            if body.len().saturating_sub(cur) < 8 {
                return Err("truncated CKPT1 entry header".into());
            }
            let klen = u32::from_le_bytes(body[cur..cur + 4].try_into().unwrap()) as usize;
            let vlen = u32::from_le_bytes(body[cur + 4..cur + 8].try_into().unwrap()) as usize;
            cur += 8;
            if body.len().saturating_sub(cur) < klen + vlen {
                return Err("truncated CKPT1 entry body".into());
            }
            let k = String::from_utf8(body[cur..cur + klen].to_vec()).map_err(|e| e.to_string())?;
            let v = body[cur + klen..cur + klen + vlen].to_vec();
            cur += klen + vlen;
            kv.insert(k, v);
        }
        if body.len().saturating_sub(cur) < 4 {
            return Err("missing CKPT1 pad_len".into());
        }
        let pad_len = u32::from_le_bytes(body[cur..cur + 4].try_into().unwrap()) as usize;
        cur += 4;
        if cur + pad_len != body.len() {
            return Err("CKPT1 trailing length mismatch".into());
        }
        Ok((ckpt_lsn, kv))
    }

    fn encode_manifest(m: &Manifest) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(b"MANI1");
        body.extend_from_slice(&m.epoch.to_le_bytes());
        body.extend_from_slice(&m.checkpoint_lsn.to_le_bytes());
        body.extend_from_slice(&(m.ckpt_path.len() as u32).to_le_bytes());
        body.extend_from_slice(m.ckpt_path.as_bytes());
        body.extend_from_slice(&(m.active_wal_path.len() as u32).to_le_bytes());
        body.extend_from_slice(m.active_wal_path.as_bytes());
        let crc = crc32c(&body);
        body.extend_from_slice(&crc.to_le_bytes());
        body
    }

    fn decode_manifest(raw: &[u8]) -> Result<Manifest, String> {
        if raw.len() < 33 || &raw[0..5] != b"MANI1" {
            return Err("invalid MANI1 header".into());
        }
        let body = &raw[..raw.len() - 4];
        let want_crc = u32::from_le_bytes(raw[raw.len() - 4..].try_into().unwrap());
        if crc32c(body) != want_crc {
            return Err("MANI1 CRC-32C mismatch".into());
        }
        let epoch = u64::from_le_bytes(body[5..13].try_into().unwrap());
        let checkpoint_lsn = u64::from_le_bytes(body[13..21].try_into().unwrap());
        let ckpt_len = u32::from_le_bytes(body[21..25].try_into().unwrap()) as usize;
        if body.len().saturating_sub(25) < ckpt_len + 4 {
            return Err("truncated MANI1 ckpt_path".into());
        }
        let ckpt_path =
            String::from_utf8(body[25..25 + ckpt_len].to_vec()).map_err(|e| e.to_string())?;
        let pos = 25 + ckpt_len;
        let wal_len = u32::from_le_bytes(body[pos..pos + 4].try_into().unwrap()) as usize;
        if pos + 4 + wal_len != body.len() {
            return Err("truncated MANI1 active_wal_path".into());
        }
        let active_wal_path =
            String::from_utf8(body[pos + 4..].to_vec()).map_err(|e| e.to_string())?;
        Ok(Manifest {
            epoch,
            ckpt_path,
            checkpoint_lsn,
            active_wal_path,
        })
    }

    fn recover(fs: &SimFs) -> Result<RecoveredState, String> {
        let mut kv = BTreeMap::new();
        let mut lsn = 0u64;
        let mut manifest = None;
        if fs.exists("/MANIFEST.current") {
            let mraw = fs
                .read_file("/MANIFEST.current")
                .map_err(|e| e.to_string())?;
            let m = Self::decode_manifest(&mraw)?;
            let craw = fs
                .read_file(&m.ckpt_path)
                .map_err(|e| format!("missing checkpoint {}: {e}", m.ckpt_path))?;
            let (ckpt_lsn, ckpt_kv) = Self::decode_checkpoint(&craw)?;
            if ckpt_lsn != m.checkpoint_lsn {
                return Err(format!(
                    "manifest checkpoint_lsn {} != checkpoint file lsn {ckpt_lsn}",
                    m.checkpoint_lsn
                ));
            }
            kv = ckpt_kv;
            lsn = ckpt_lsn;
            if fs.exists(&m.active_wal_path) {
                let wraw = fs
                    .read_file(&m.active_wal_path)
                    .map_err(|e| e.to_string())?;
                lsn = Self::recover_wal(&wraw, ckpt_lsn, &mut kv);
            }
            manifest = Some(m);
        } else if fs.exists("/wal_0001.log") {
            let wraw = fs.read_file("/wal_0001.log").map_err(|e| e.to_string())?;
            lsn = Self::recover_wal(&wraw, 0, &mut kv);
        }
        Ok(RecoveredState { lsn, kv, manifest })
    }
}

#[derive(Clone, Copy, Debug)]
struct BarrierFlags {
    wal_sync_all: bool,
    ckpt_sync_all: bool,
    manifest_tmp_sync_all: bool,
    manifest_sync_dir: bool,
}

impl BarrierFlags {
    const HARDENED: Self = Self {
        wal_sync_all: true,
        ckpt_sync_all: true,
        manifest_tmp_sync_all: true,
        manifest_sync_dir: true,
    };
}

type KvMap = BTreeMap<String, Vec<u8>>;

/// Executes a full WAL + checkpoint + manifest-swap + GC protocol up to `stop_phase` (1..=5).
/// Returns `(acknowledged_lsn, expected_history_by_lsn)`.
fn run_protocol_phase(
    fs: &mut SimFs,
    seed: u64,
    barriers: BarrierFlags,
    stop_phase: u8,
) -> io::Result<(u64, Vec<KvMap>)> {
    let mut rng = SplitMix64::new(seed ^ 0x5EED_CAFE);
    let root = fs.open_dir("/")?;
    let mut history: Vec<BTreeMap<String, Vec<u8>>> = vec![BTreeMap::new()];
    let mut kv = BTreeMap::new();
    let mut ack_lsn = 0u64;

    // Phase 1: Durable WAL segment 1 (4 acknowledged commits + 1 in-flight commit if stop_phase == 1).
    let w1 = fs.open("/wal_0001.log", OpenOpts::read_write_create())?;
    fs.fallocate(w1, FallocateMode::Allocate, 0, 8192)?;
    fs.sync_all(w1)?;
    fs.sync_dir(root)?;
    let mut off1 = 0u64;
    for lsn in 1..=4u64 {
        let k = format!("k_{}", lsn);
        let v = format!("v_{}_{}", lsn, rng.next_u64() % 1000).into_bytes();
        WalCheckpointEngine::append_wal_record(fs, w1, &mut off1, lsn, &k, &v, true)?;
        if barriers.wal_sync_all {
            fs.sync_all(w1)?;
        }
        kv.insert(k, v);
        history.push(kv.clone());
        ack_lsn = lsn;
    }
    if stop_phase == 1 {
        // Uncommitted in-flight WAL write spanning 2 sectors.
        let big = vec![0x77u8; 700];
        WalCheckpointEngine::append_wal_record(fs, w1, &mut off1, 5, "inflight", &big, false)?;
        kv.insert("inflight".to_owned(), big);
        history.push(kv);
        return Ok((ack_lsn, history));
    }

    // Phase 2: Write immutable checkpoint `/ckpt_0001.sst` (in-flight if stop_phase == 2).
    let c1 = fs.open("/ckpt_0001.sst", OpenOpts::read_write_create())?;
    let c1_bytes = WalCheckpointEngine::encode_checkpoint(ack_lsn, &kv);
    fs.pwrite(c1, 0, &c1_bytes)?;
    if stop_phase == 2 {
        return Ok((ack_lsn, history));
    }
    if barriers.ckpt_sync_all {
        fs.sync_all(c1)?;
    }
    fs.close(c1)?;
    fs.sync_dir(root)?;

    // Phase 3: Prepare `/wal_0002.log` and write `/MANIFEST.tmp` (before swap if stop_phase == 3).
    let w2 = fs.open("/wal_0002.log", OpenOpts::read_write_create())?;
    fs.fallocate(w2, FallocateMode::Allocate, 0, 8192)?;
    fs.sync_all(w2)?;
    fs.sync_dir(root)?;

    let m1 = Manifest {
        epoch: 1,
        ckpt_path: "/ckpt_0001.sst".into(),
        checkpoint_lsn: ack_lsn,
        active_wal_path: "/wal_0002.log".into(),
    };
    let mfd = fs.open(
        "/MANIFEST.tmp",
        OpenOpts::read_write_create().truncate(true),
    )?;
    fs.pwrite(mfd, 0, &WalCheckpointEngine::encode_manifest(&m1))?;
    if stop_phase == 3 {
        return Ok((ack_lsn, history));
    }
    if barriers.manifest_tmp_sync_all {
        fs.sync_all(mfd)?;
    }
    fs.close(mfd)?;

    // Phase 4: Atomic manifest swap + sync_dir + new WAL writes on `/wal_0002.log`.
    fs.rename("/MANIFEST.tmp", "/MANIFEST.current")?;
    if barriers.manifest_sync_dir {
        fs.sync_dir(root)?;
    }
    let mut off2 = 0u64;
    for lsn in 5..=6u64 {
        let k = format!("k_{}", lsn);
        let v = format!("v2_{}_{}", lsn, rng.next_u64() % 1000).into_bytes();
        WalCheckpointEngine::append_wal_record(fs, w2, &mut off2, lsn, &k, &v, true)?;
        if barriers.wal_sync_all {
            fs.sync_all(w2)?;
        }
        kv.insert(k, v);
        history.push(kv.clone());
        ack_lsn = lsn;
    }
    if stop_phase == 4 {
        // Also leave an uncommitted record in wal_0002.log.
        let tail = vec![0x88u8; 640];
        WalCheckpointEngine::append_wal_record(fs, w2, &mut off2, 7, "tail", &tail, false)?;
        kv.insert("tail".to_owned(), tail);
        history.push(kv);
        return Ok((ack_lsn, history));
    }

    // Phase 5: GC old `/wal_0001.log` (safe only because `/MANIFEST.current` is durable!).
    fs.close(w1)?;
    fs.unlink("/wal_0001.log")?;
    // Leave unlink unsynced on phase 5 crash test to prove recovery is safe either before or after GC unlink!
    Ok((ack_lsn, history))
}

#[test]
fn buggy_manifest_swap_missing_dir_sync_caught_and_shrunk_le_5_ops() {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 512,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    };
    let runner = SimRunner::new(cfg);

    let workload = |fs: &mut SimFs, seed: u64| {
        let root = fs.open_dir("/")?;
        let wfd = fs.open("/wal_0001.log", OpenOpts::read_write_create())?;
        let mut off = 0u64;
        let mut kv = BTreeMap::new();
        // 15 WAL commits * 2 ops + setup + checkpoint + manifest swap + unlink >= 45 ops!
        for lsn in 1..=16u64 {
            let k = format!("key_{lsn:02}");
            let v = format!("val_{seed}_{lsn}").into_bytes();
            WalCheckpointEngine::append_wal_record(fs, wfd, &mut off, lsn, &k, &v, true)?;
            fs.sync_all(wfd)?;
            kv.insert(k, v);
        }
        fs.sync_dir(root)?;

        // Write & sync checkpoint `/ckpt_0001.sst`.
        let cfd = fs.open("/ckpt_0001.sst", OpenOpts::read_write_create())?;
        fs.pwrite(cfd, 0, &WalCheckpointEngine::encode_checkpoint(16, &kv))?;
        fs.sync_all(cfd)?;
        fs.close(cfd)?;

        // Swap `/MANIFEST.tmp` -> `/MANIFEST.current` WITHOUT `sync_dir("/")`, then unlink old WAL!
        let m = Manifest {
            epoch: 1,
            ckpt_path: "/ckpt_0001.sst".into(),
            checkpoint_lsn: 16,
            active_wal_path: "/wal_0002.log".into(),
        };
        let mfd = fs.open("/MANIFEST.tmp", OpenOpts::read_write_create())?;
        fs.pwrite(mfd, 0, &WalCheckpointEngine::encode_manifest(&m))?;
        fs.sync_all(mfd)?;
        fs.close(mfd)?;
        fs.rename("/MANIFEST.tmp", "/MANIFEST.current")?;
        // BUG: omitted fs.sync_dir(root)!
        fs.close(wfd)?;
        fs.unlink("/wal_0001.log")?;
        Ok((m, kv))
    };

    let check = |(want_m, want_kv): &(Manifest, BTreeMap<String, Vec<u8>>),
                 crashed: &SimFs|
     -> Result<(), String> {
        let rec = WalCheckpointEngine::recover(crashed)?;
        if rec.manifest.as_ref() != Some(want_m) || &rec.kv != want_kv {
            Err("manifest swap lost after power cut".into())
        } else {
            Ok(())
        }
    };

    let seq_err = runner
        .explore_stateful(32, workload, check)
        .expect_err("single-thread explore_stateful must catch missing sync_dir on manifest swap");
    let par_err = runner
        .explore_stateful_parallel(32, 4, workload, check)
        .expect_err("parallel explore_stateful_parallel(4) must catch missing sync_dir");

    assert_eq!(seq_err.failing_seed, par_err.failing_seed);
    assert_eq!(seq_err.minimized, par_err.minimized);
    assert!(
        seq_err.minimized.original_op_count >= 45,
        "expected >= 45 original ops, got {}",
        seq_err.minimized.original_op_count
    );
    assert!(
        seq_err.minimized.ops.len() <= 5,
        "expected minimized trace <= 5 ops, got {}: {:?}",
        seq_err.minimized.ops.len(),
        seq_err.minimized.ops
    );

    // Export to .ftrace.jsonl, decode back, and replay confirming identical failure and state_hash!
    let jsonl = seq_err
        .minimized
        .to_ftrace_jsonl()
        .expect("export minimized Scenario 1 to .ftrace.jsonl");
    let decoded = OpTrace::from_ftrace_jsonl(&jsonl).expect("decode Scenario 1 .ftrace.jsonl");
    assert_eq!(decoded, seq_err.minimized.trace);
    let replay1 = replay_ftrace_jsonl(&jsonl).expect("replay Scenario 1 .ftrace.jsonl");
    let replay2 = replay_ftrace_jsonl(&jsonl).expect("second replay must match bit-for-bit");
    assert_eq!(replay1.state_hash, replay2.state_hash);
    assert!(!replay1.post_crash.exists("/MANIFEST.current"));
}

#[test]
fn buggy_unsynced_checkpoint_before_durable_manifest_swap_caught_with_bug_class_fidelity() {
    for policy in [
        TornPolicy::AtomicSectorSubset,
        TornPolicy::PartialSectorReorder,
    ] {
        let cfg = SimConfig {
            sector_size: SectorSize::B512,
            max_sectors: 512,
            torn_policy: policy,
            require_parent_dir_sync: true,
        };
        let runner = SimRunner::new(cfg);

        let workload = |fs: &mut SimFs, seed: u64| {
            let root = fs.open_dir("/")?;
            // Baseline durable epoch 1 (`/ckpt_0001.sst` + `/MANIFEST.current`).
            let mut kv = BTreeMap::new();
            for i in 1..=4u64 {
                kv.insert(format!("base_{i}"), format!("b_{seed}_{i}").into_bytes());
            }
            let c1 = fs.open("/ckpt_0001.sst", OpenOpts::read_write_create())?;
            fs.pwrite(c1, 0, &WalCheckpointEngine::encode_checkpoint(4, &kv))?;
            fs.sync_all(c1)?;
            fs.close(c1)?;
            let m1 = Manifest {
                epoch: 1,
                ckpt_path: "/ckpt_0001.sst".into(),
                checkpoint_lsn: 4,
                active_wal_path: "/wal_0001.log".into(),
            };
            let mf1 = fs.open("/MANIFEST.tmp", OpenOpts::read_write_create())?;
            fs.pwrite(mf1, 0, &WalCheckpointEngine::encode_manifest(&m1))?;
            fs.sync_all(mf1)?;
            fs.close(mf1)?;
            fs.rename("/MANIFEST.tmp", "/MANIFEST.current")?;
            fs.sync_dir(root)?;

            // Noise WAL writes for epoch 2.
            let w2 = fs.open("/wal_0002.log", OpenOpts::read_write_create())?;
            let mut off = 0u64;
            for lsn in 5..=8u64 {
                let k = format!("e2_{lsn}");
                let v = format!("v_{seed}_{lsn}").into_bytes();
                WalCheckpointEngine::append_wal_record(fs, w2, &mut off, lsn, &k, &v, true)?;
                fs.sync_all(w2)?;
                kv.insert(k, v);
            }
            fs.close(w2)?;

            // BUG: Write multi-sector `/ckpt_0002.sst` WITHOUT calling `sync_all(c2)`!
            let c2 = fs.open("/ckpt_0002.sst", OpenOpts::read_write_create())?;
            fs.pwrite(c2, 0, &WalCheckpointEngine::encode_checkpoint(8, &kv))?;
            fs.close(c2)?;

            // Durably swap `/MANIFEST.current` to point at unsynced `/ckpt_0002.sst`!
            let m2 = Manifest {
                epoch: 2,
                ckpt_path: "/ckpt_0002.sst".into(),
                checkpoint_lsn: 8,
                active_wal_path: "/wal_0003.log".into(),
            };
            let mf2 = fs.open(
                "/MANIFEST.tmp",
                OpenOpts::read_write_create().truncate(true),
            )?;
            fs.pwrite(mf2, 0, &WalCheckpointEngine::encode_manifest(&m2))?;
            fs.sync_all(mf2)?;
            fs.close(mf2)?;
            fs.rename("/MANIFEST.tmp", "/MANIFEST.current")?;
            fs.sync_dir(root)?;
            Ok(())
        };

        // Bug-class-specific non-vacuous oracle (R2 + F6):
        // Returns Err ONLY when `/MANIFEST.current` survived pointing to `/ckpt_0002.sst`
        // AND `/ckpt_0002.sst` exists yet fails CRC-32C/completeness recovery!
        let oracle = |crashed: &SimFs| -> Result<(), String> {
            let Ok(mraw) = crashed.read_file("/MANIFEST.current") else {
                return Ok(());
            };
            let Ok(m) = WalCheckpointEngine::decode_manifest(&mraw) else {
                return Ok(());
            };
            if m.ckpt_path != "/ckpt_0002.sst" {
                return Ok(());
            }
            let Ok(craw) = crashed.read_file("/ckpt_0002.sst") else {
                // F6: missing checkpoint returns Ok so ddmin cannot degenerate to a missing-ckpt trace!
                return Ok(());
            };
            match WalCheckpointEngine::decode_checkpoint(&craw) {
                Ok((lsn, _)) if lsn == m.checkpoint_lsn => Ok(()),
                _ => Err("durable manifest references torn/corrupt checkpoint".into()),
            }
        };

        let err = runner
            .explore_parallel(64, 4, workload, oracle)
            .expect_err("must catch unsynced checkpoint before durable manifest swap");

        // R2 + F6 bug-class fidelity assertions on minimized trace:
        let ops = &err.minimized.ops;
        assert!(
            ops.len() <= 8,
            "policy={policy:?}: expected minimized <= 8 ops, got {}: {ops:?}",
            ops.len()
        );
        assert!(
            ops.iter().any(|r| matches!(r.kind, OpKind::SyncDir { .. })),
            "policy={policy:?}: minimized trace must retain SyncDir (durable manifest swap)"
        );
        // F6: Assert minimized trace explicitly retains Open AND Pwrite of `/ckpt_0002.sst`,
        // and does NOT contain SyncAll on that checkpoint FD!
        let ckpt_fd = ops
            .iter()
            .find_map(|r| match &r.kind {
                OpKind::Open { fd, path, .. } if path == "/ckpt_0002.sst" => Some(*fd),
                _ => None,
            })
            .expect("F6: minimized trace must retain Open(\"/ckpt_0002.sst\")");
        assert!(
            ops.iter()
                .any(|r| matches!(r.kind, OpKind::Pwrite { fd, .. } if fd == ckpt_fd)),
            "F6: minimized trace must retain Pwrite on /ckpt_0002.sst"
        );
        assert!(
            !ops.iter()
                .any(|r| matches!(r.kind, OpKind::SyncAll { fd } if fd == ckpt_fd)),
            "minimized trace must NOT contain SyncAll on checkpoint FD"
        );

        // Round-trip via .ftrace.jsonl and confirm exact replay reproduces the exact same bug class & state_hash!
        let jsonl = err.minimized.to_ftrace_jsonl().unwrap();
        let replay = replay_ftrace_jsonl(&jsonl).unwrap();
        assert!(oracle(&replay.pre_crash).is_ok());
        assert!(oracle(&replay.post_crash).is_err());
        let replay2 = replay_ftrace_jsonl(&jsonl).unwrap();
        assert_eq!(replay.state_hash, replay2.state_hash);
    }
}

#[test]
fn buggy_wal_ftruncate_recycle_without_sync_caught() {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 256,
        torn_policy: TornPolicy::PartialSectorReorder,
        require_parent_dir_sync: true,
    };
    let runner = SimRunner::new(cfg);

    // Exercises Commit 1's non-atomic `ftruncate` + hard-link archive (`link` + `unlink` without `sync_dir`)
    // during WAL segment rotation!
    let err = runner
        .explore_parallel(
            64,
            4,
            |fs, seed| {
                let root = fs.open_dir("/")?;
                let wfd = fs.open("/wal_0001.log", OpenOpts::read_write_create())?;
                let mut off = 0u64;
                for lsn in 1..=6u64 {
                    let v = format!("rec-{seed}-{lsn}").into_bytes();
                    WalCheckpointEngine::append_wal_record(
                        fs,
                        wfd,
                        &mut off,
                        lsn,
                        &format!("k{lsn}"),
                        &v,
                        true,
                    )?;
                    fs.sync_all(wfd)?;
                }
                fs.sync_dir(root)?;

                // Buggy WAL rotation: hard-link archive + non-atomic ftruncate shrink + unlink WITHOUT sync!
                fs.link("/wal_0001.log", "/wal_0001.arc")?;
                fs.ftruncate(wfd, 64)?;
                fs.pwrite(wfd, 0, b"RECYCLED_HDR")?;
                fs.unlink("/wal_0001.log")?;
                // BUG: omitted sync_all(wfd) and sync_dir("/")!
                Ok(())
            },
            |crashed| {
                // Recovery expects archived `/wal_0001.arc` to exist with intact 64-byte recycled WAL header.
                let raw = crashed
                    .read_file("/wal_0001.arc")
                    .map_err(|e| format!("missing archive /wal_0001.arc: {e}"))?;
                if raw.len() == 64 && raw.starts_with(b"RECYCLED_HDR") {
                    Ok(())
                } else {
                    Err(format!(
                        "corrupt or partially truncated archive len={}",
                        raw.len()
                    ))
                }
            },
        )
        .expect_err("must catch unsynced ftruncate + hard-link WAL rotation");

    assert!(err.minimized.ops.len() < err.minimized.original_op_count);
    let jsonl = err.minimized.to_ftrace_jsonl().unwrap();
    let replay = replay_ftrace_jsonl(&jsonl).unwrap();
    assert!(replay
        .post_crash
        .read_file("/wal_0001.arc")
        .map(|b| b.len() != 64 || !b.starts_with(b"RECYCLED_HDR"))
        .unwrap_or(true));
}

#[test]
fn hardened_wal_checkpoint_manifest_protocol_zero_violations_across_all_policies() {
    let check_recovered = |ack_lsn: u64,
                           history: &[BTreeMap<String, Vec<u8>>],
                           crashed: &SimFs|
     -> Result<(), String> {
        let rec = WalCheckpointEngine::recover(crashed)?;
        if rec.lsn < ack_lsn {
            return Err(format!(
                "lost acknowledged LSN: recovered {} < ack {}",
                rec.lsn, ack_lsn
            ));
        }
        let expected_kv = history.get(rec.lsn as usize).ok_or_else(|| {
            format!(
                "recovered LSN {} out of range (max {})",
                rec.lsn,
                history.len() - 1
            )
        })?;
        if &rec.kv != expected_kv {
            return Err(format!(
                "KV prefix mismatch at LSN {}: got {:?}, want {:?}",
                rec.lsn, rec.kv, expected_kv
            ));
        }
        Ok(())
    };

    // 1. Mutant self-checks: removing ANY single required durability barrier MUST cause failure!
    let mutants = [
        (
            "omit_wal_sync_all",
            BarrierFlags {
                wal_sync_all: false,
                ..BarrierFlags::HARDENED
            },
            1u8,
            TornPolicy::AtomicSectorSubset,
        ),
        (
            "omit_ckpt_sync_all",
            BarrierFlags {
                ckpt_sync_all: false,
                ..BarrierFlags::HARDENED
            },
            4u8,
            TornPolicy::AtomicSectorSubset,
        ),
        (
            "omit_manifest_tmp_sync_all",
            BarrierFlags {
                manifest_tmp_sync_all: false,
                ..BarrierFlags::HARDENED
            },
            4u8,
            TornPolicy::PartialSectorReorder,
        ),
        (
            "omit_manifest_sync_dir",
            BarrierFlags {
                manifest_sync_dir: false,
                ..BarrierFlags::HARDENED
            },
            5u8,
            TornPolicy::AtomicSectorSubset,
        ),
    ];
    for (name, flags, phase, policy) in mutants {
        let cfg = SimConfig {
            sector_size: SectorSize::B512,
            max_sectors: 512,
            torn_policy: policy,
            require_parent_dir_sync: true,
        };
        let mut pre = SimFs::new(cfg.clone(), 42);
        let (ack_lsn, history) = run_protocol_phase(&mut pre, 42, flags, phase).unwrap();
        let runner = SimRunner::new(cfg);
        let res = runner.sweep_power_cuts_parallel(&pre, 64, 4, |crashed, _| {
            check_recovered(ack_lsn, &history, crashed)
        });
        assert!(
            res.is_err(),
            "mutant `{name}` removing a required barrier must fail durability check!"
        );
    }

    // 2. Hardened protocol: sweep all 5 phases x all 4 TornPolicy variants = 2,000 cuts (>= 1,600) with 0 violations!
    let policies = [
        TornPolicy::AtomicSectorSubset,
        TornPolicy::PrefixSectorsOnly,
        TornPolicy::CorruptFinalTornSector(0xA5),
        TornPolicy::PartialSectorReorder,
    ];
    let cuts_per_phase: u64 = 100;
    let mut total_cuts = 0u64;

    for (p_idx, &policy) in policies.iter().enumerate() {
        for phase in 1..=5u8 {
            let cfg = SimConfig {
                sector_size: SectorSize::B512,
                max_sectors: 512,
                torn_policy: policy,
                require_parent_dir_sync: true,
            };
            let seed = 1000 + (p_idx as u64) * 10 + u64::from(phase);
            let mut pre = SimFs::new(cfg.clone(), seed);
            let (ack_lsn, history) =
                run_protocol_phase(&mut pre, seed, BarrierFlags::HARDENED, phase).unwrap();
            // Pre-crash live state must itself recover cleanly.
            check_recovered(ack_lsn, &history, &pre)
                .expect("pre-crash hardened state must recover cleanly");
            let runner = SimRunner::new(cfg);
            let stats = runner
                .sweep_power_cuts_parallel(&pre, cuts_per_phase, 4, |crashed, _| {
                    check_recovered(ack_lsn, &history, crashed)
                })
                .unwrap_or_else(|e| {
                    panic!(
                        "HardenedEngine failed at policy={policy:?} phase={phase}: {}",
                        e.minimized.failure_message
                    )
                });
            total_cuts += stats.cuts;
        }
    }
    assert!(total_cuts >= 1_600);
    assert_eq!(total_cuts, 2_000);
}
