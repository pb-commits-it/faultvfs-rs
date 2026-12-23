use std::collections::BTreeMap;
use std::io;
use std::time::Instant;

use faultvfs::{
    crc32c, crc32c_append, OpenOpts, SectorSize, SimConfig, SimFs, SimRunner, SplitMix64,
    TornPolicy,
};

// --- (a) NaiveRenameKv: write(tmp) + sync_all(tmp) + rename(tmp, db) WITHOUT sync_dir ---
struct NaiveRenameKv;

impl NaiveRenameKv {
    fn encode(map: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
        let mut buf = Vec::from(&b"NKV1"[..]);
        buf.extend_from_slice(&(map.len() as u32).to_le_bytes());
        for (k, v) in map {
            buf.extend_from_slice(&(k.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
            buf.extend_from_slice(k.as_bytes());
            buf.extend_from_slice(v);
        }
        let crc = crc32c(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());
        buf
    }

    fn decode(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
        if bytes.len() < 12 || &bytes[0..4] != b"NKV1" {
            return Err("missing NKV1 header".into());
        }
        let body = &bytes[..bytes.len() - 4];
        let want_crc = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
        if crc32c(body) != want_crc {
            return Err("NKV1 checksum mismatch".into());
        }
        let count = u32::from_le_bytes(body[4..8].try_into().unwrap()) as usize;
        let mut cur = 8usize;
        let mut out = BTreeMap::new();
        for _ in 0..count {
            if body.len().saturating_sub(cur) < 8 {
                return Err("truncated NKV1 entry".into());
            }
            let klen = u32::from_le_bytes(body[cur..cur + 4].try_into().unwrap()) as usize;
            let vlen = u32::from_le_bytes(body[cur + 4..cur + 8].try_into().unwrap()) as usize;
            cur += 8;
            if body.len().saturating_sub(cur) < klen + vlen {
                return Err("truncated NKV1 payload".into());
            }
            let k = String::from_utf8(body[cur..cur + klen].to_vec()).map_err(|e| e.to_string())?;
            let v = body[cur + klen..cur + klen + vlen].to_vec();
            cur += klen + vlen;
            out.insert(k, v);
        }
        Ok(out)
    }

    fn put_buggy(fs: &mut SimFs, map: &BTreeMap<String, Vec<u8>>) -> io::Result<()> {
        let bytes = Self::encode(map);
        let fd = fs.open("/kv.tmp", OpenOpts::read_write_create().truncate(true))?;
        fs.pwrite(fd, 0, &bytes)?;
        fs.sync_all(fd)?;
        fs.close(fd)?;
        // Classic bug: atomic rename without sync_dir("/")!
        fs.rename("/kv.tmp", "/kv.db")
    }
}

// --- (b) ZeroTerminatedWal: no frame checksum; fooled by out-of-order writeback after zero-ext ---
struct ZeroTerminatedWal;

impl ZeroTerminatedWal {
    fn append_frame_unsynced(
        fs: &mut SimFs,
        fd: faultvfs::FileId,
        off: u64,
        seq: u32,
        fill: u8,
        len: usize,
    ) -> io::Result<u64> {
        let mut frame = Vec::with_capacity(8 + len);
        frame.extend_from_slice(&(len as u32).to_le_bytes());
        frame.extend_from_slice(&seq.to_le_bytes());
        frame.extend(std::iter::repeat_n(fill, len));
        fs.pwrite(fd, off, &frame)?;
        Ok(off + frame.len() as u64)
    }

    fn recover_and_verify(fs: &SimFs) -> Result<usize, String> {
        if !fs.exists("/zero.wal") {
            return Ok(0);
        }
        let raw = fs.read_file("/zero.wal").map_err(|e| e.to_string())?;
        let mut cur = 0usize;
        let mut expected_seq = 1u32;
        let mut count = 0usize;
        while cur + 8 <= raw.len() {
            let plen = u32::from_le_bytes(raw[cur..cur + 4].try_into().unwrap()) as usize;
            if plen == 0 {
                break;
            }
            let seq = u32::from_le_bytes(raw[cur + 4..cur + 8].try_into().unwrap());
            cur += 8;
            if cur + plen > raw.len() {
                return Err("truncated zero-terminated WAL frame".into());
            }
            let payload = &raw[cur..cur + plen];
            cur += plen;
            if seq != expected_seq {
                return Err(format!(
                    "out-of-order WAL seq {seq}, expected {expected_seq}"
                ));
            }
            let tag = payload[0];
            if tag == 0 || payload.iter().any(|&b| b != tag) {
                return Err("silent payload corruption accepted by unchecksummed WAL".into());
            }
            expected_seq += 1;
            count += 1;
        }
        Ok(count)
    }
}

// --- (c) HardenedCrcWal: sector-aligned CRC32C + length prefix + file sync_all + parent sync_dir ---
struct HardenedCrcWal;

impl HardenedCrcWal {
    fn encode_frame(seq: u64, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(20 + payload.len());
        frame.extend_from_slice(b"HWAL");
        frame.extend_from_slice(&seq.to_le_bytes());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        let crc = crc32c_append(crc32c(&frame), payload);
        frame.extend_from_slice(&crc.to_le_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn recover_ranges(
        raw: &[u8],
        out: &mut Vec<(u64, std::ops::Range<usize>)>,
    ) -> Result<(), String> {
        out.clear();
        let mut cur = 0usize;
        let mut next_seq = 1u64;
        while cur < raw.len() {
            // Skip zero padding up to the next 512 B sector boundary when aligned commits pad sectors.
            if raw[cur] == 0 {
                let next_sec = (cur + 512) & !511;
                if next_sec <= raw.len()
                    && raw[cur..next_sec].iter().all(|&b| b == 0)
                    && next_sec > cur
                {
                    cur = next_sec;
                    continue;
                }
                break;
            }
            if cur + 20 > raw.len() || &raw[cur..cur + 4] != b"HWAL" {
                break;
            }
            let seq = u64::from_le_bytes(raw[cur + 4..cur + 12].try_into().unwrap());
            let plen = u32::from_le_bytes(raw[cur + 12..cur + 16].try_into().unwrap()) as usize;
            let want_crc = u32::from_le_bytes(raw[cur + 16..cur + 20].try_into().unwrap());
            if plen > 1_048_576 || cur + 20 + plen > raw.len() {
                break;
            }
            let pay_range = (cur + 20)..(cur + 20 + plen);
            let got_crc = crc32c_append(crc32c(&raw[cur..cur + 16]), &raw[pay_range.clone()]);
            if got_crc != want_crc || seq != next_seq {
                break;
            }
            out.push((seq, pay_range));
            next_seq += 1;
            cur += 20 + plen;
        }
        Ok(())
    }
}

#[test]
fn trophy_a_naive_rename_kv_caught_under_50_seeds_and_shrunk_under_6_ops() {
    let runner = SimRunner::new(SimConfig {
        sector_size: SectorSize::B4096,
        max_sectors: 512,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    });
    let err = runner
        .explore_stateful(
            50,
            |fs, seed| {
                let mut rng = SplitMix64::new(seed ^ 0xA11CE);
                let root = fs.open_dir("/")?;
                let mut map = BTreeMap::new();
                map.insert("baseline".to_owned(), b"v0".to_vec());
                NaiveRenameKv::put_buggy(fs, &map)?;
                fs.sync_dir(root)?;
                for i in 0..6 {
                    let fd = fs.open(&format!("/scratch_{i}"), OpenOpts::read_write_create())?;
                    fs.pwrite(fd, 0, format!("noise-{seed}-{i}").as_bytes())?;
                    fs.close(fd)?;
                }
                map.insert("committed".to_owned(), format!("tx-{seed}").into_bytes());
                NaiveRenameKv::put_buggy(fs, &map)?;
                // Realistic fast-path bug: 1-in-5 commits skip parent sync_dir("/") after sync_all(tmp) + rename.
                if rng.next_u64() % 5 != 3 {
                    fs.sync_dir(root)?;
                }
                Ok(map)
            },
            |expected, crashed| {
                let bytes = crashed.read_file("/kv.db").map_err(|e| e.to_string())?;
                let got = NaiveRenameKv::decode(&bytes)?;
                if &got != expected {
                    return Err(format!(
                        "lost committed key: expected {expected:?}, got {got:?}"
                    ));
                }
                Ok(())
            },
        )
        .expect_err("NaiveRenameKv must fail when fast-path omits sync_dir");
    println!(
        "[trophy_a] NaiveRenameKv caught in {} seed(s), shrunk {} -> {} ops",
        err.seeds_tested,
        err.minimized.original_op_count,
        err.minimized.ops.len()
    );
    assert!(err.seeds_tested > 1 && err.seeds_tested < 50);
    assert!(err.minimized.ops.len() < 6);
}

#[test]
fn trophy_b_zero_terminated_wal_caught_under_200_seeds_and_shrunk_under_6_ops() {
    let runner = SimRunner::new(SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 512,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    });
    let err = runner
        .explore(
            200,
            |fs, seed| {
                let root = fs.open_dir("/")?;
                let fd = fs.open("/zero.wal", OpenOpts::read_write_create())?;
                fs.set_len(fd, 8192)?;
                fs.sync_all(fd)?;
                fs.sync_dir(root)?;
                let mut rng = SplitMix64::new(seed ^ 0x55AA);
                for i in 0..4 {
                    let sfd = fs.open(&format!("/tmp_{i}"), OpenOpts::read_write_create())?;
                    fs.pwrite(sfd, 0, &rng.next_u64().to_le_bytes())?;
                    fs.close(sfd)?;
                }
                // Variable record sizes: small records (< 500 B) fit in 1 sector; multi-sector bursts span 3 sectors.
                let burst_len = if rng.next_usize(3) == 0 { 1200 } else { 200 };
                let off1 = ZeroTerminatedWal::append_frame_unsynced(fs, fd, 0, 1, 0xA5, burst_len)?;
                let _ = ZeroTerminatedWal::append_frame_unsynced(fs, fd, off1, 2, 0x5A, burst_len)?;
                Ok(())
            },
            |crashed| ZeroTerminatedWal::recover_and_verify(crashed).map(|_| ()),
        )
        .expect_err("ZeroTerminatedWal must fail on torn/out-of-order zero-extended sectors");
    println!(
        "[trophy_b] ZeroTerminatedWal caught in {} seed(s), shrunk {} -> {} ops, mask_bits={}",
        err.seeds_tested,
        err.minimized.original_op_count,
        err.minimized.ops.len(),
        err.minimized.mask.landed_count()
    );
    assert!(err.seeds_tested > 1 && err.seeds_tested < 200);
    assert!(err.minimized.ops.len() < 6);
    assert_eq!(err.minimized.mask.landed_count(), 1);
}

#[test]
fn trophy_c_hardened_crc_wal_survives_100k_seeded_power_cuts_under_2s() {
    // First confirm CorruptFinalTornSector catches an UNPADDED WAL sharing a 512 B sector across commits!
    {
        let cfg = SimConfig {
            sector_size: SectorSize::B512,
            max_sectors: 512,
            torn_policy: TornPolicy::CorruptFinalTornSector(0xA5),
            require_parent_dir_sync: true,
        };
        let mut ufs = SimFs::new(cfg.clone(), 1);
        let root = ufs.open_dir("/").unwrap();
        let ufd = ufs
            .open("/hardened.wal", OpenOpts::read_write_create())
            .unwrap();
        let c1 = HardenedCrcWal::encode_frame(1, &[0x11; 200]); // 220 B (< 512 B, unpadded!)
        ufs.pwrite(ufd, 0, &c1).unwrap();
        ufs.sync_all(ufd).unwrap();
        ufs.sync_dir(root).unwrap();
        let c2 = HardenedCrcWal::encode_frame(2, &[0x22; 200]); // Shares physical sector 0!
        ufs.pwrite(ufd, c1.len() as u64, &c2).unwrap();
        let caught_shared_tear = (0..32).any(|seed| {
            let (crashed, _) = ufs.crash_fork(seed);
            let Ok(raw) = crashed.read_file("/hardened.wal") else {
                return true;
            };
            let mut out = Vec::new();
            HardenedCrcWal::recover_ranges(&raw, &mut out)
                .map(|()| out.is_empty())
                .unwrap_or(true)
        });
        assert!(
            caught_shared_tear,
            "unpadded shared-sector WAL must be caught by CorruptFinalTornSector"
        );
    }

    // Now test sector-padded HardenedCrcWal across 100 diverse randomized multi-tx workloads x 1,000 cuts = 100,000 cuts!
    let policies = [
        TornPolicy::AtomicSectorSubset,
        TornPolicy::PrefixSectorsOnly,
        TornPolicy::CorruptFinalTornSector(0xA5),
    ];

    let cuts_per_workload: u64 = if cfg!(debug_assertions) { 50 } else { 1_000 };
    let cpu0 = linux_process_cpu_secs();
    let t0 = Instant::now();
    let mut total_cuts = 0u64;
    for workload_id in 0..100u64 {
        let policy = policies[(workload_id as usize) % policies.len()];
        let mut rng = SplitMix64::new(0xC0FFEE ^ workload_id.wrapping_mul(7919));
        let cfg = SimConfig {
            sector_size: SectorSize::B512,
            max_sectors: 512,
            torn_policy: policy,
            require_parent_dir_sync: true,
        };
        let mut fs = SimFs::new(cfg.clone(), 0x1000 + workload_id);
        let root = fs.open_dir("/").unwrap();
        let fd = fs
            .open("/hardened.wal", OpenOpts::read_write_create())
            .unwrap();
        fs.set_len(fd, 4_096).unwrap();
        fs.sync_all(fd).unwrap();
        fs.sync_dir(root).unwrap();

        let committed_n = 2 + rng.next_usize(2); // 2..=3 committed records
        let inflight_n = 1 + rng.next_usize(3); // 1..=3 multi-sector uncommitted records
        let mut expected_records: Vec<(u64, Vec<u8>)> =
            Vec::with_capacity(committed_n + inflight_n);
        let mut off = 0u64;
        let mut seq = 1u64;

        for _ in 0..committed_n {
            let plen = 96 + rng.next_usize(320);
            let payload = vec![(seq as u8).wrapping_mul(17); plen];
            let frame = HardenedCrcWal::encode_frame(seq, &payload);
            fs.pwrite(fd, off, &frame).unwrap();
            // Pad durable commit boundary to 512 B sector so future appends never tear committed sectors.
            off = (off + frame.len() as u64).next_multiple_of(512);
            fs.sync_all(fd).unwrap();
            expected_records.push((seq, payload));
            seq += 1;
        }
        for _ in 0..inflight_n {
            let plen = 256 + rng.next_usize(520);
            let payload = vec![(seq as u8).wrapping_mul(31); plen];
            let frame = HardenedCrcWal::encode_frame(seq, &payload);
            fs.pwrite(fd, off, &frame).unwrap();
            off += frame.len() as u64;
            expected_records.push((seq, payload));
            seq += 1;
        }

        let runner = SimRunner::new(cfg);
        let mut parsed = Vec::with_capacity(8);
        let stats = runner
            .sweep_power_cuts(&fs, cuts_per_workload, |crashed, _seed| {
                let raw = crashed
                    .read_file("/hardened.wal")
                    .map_err(|e| e.to_string())?;
                HardenedCrcWal::recover_ranges(&raw, &mut parsed)?;
                if parsed.len() < committed_n || parsed.len() > expected_records.len() {
                    return Err(format!(
                        "recovered {} records, expected in {}..={}",
                        parsed.len(),
                        committed_n,
                        expected_records.len()
                    ));
                }
                for ((got_seq, got_range), (want_seq, want_pay)) in
                    parsed.iter().zip(expected_records.iter())
                {
                    if got_seq != want_seq || &raw[got_range.clone()] != want_pay.as_slice() {
                        return Err(format!("record seq {} mismatch!", want_seq));
                    }
                }
                Ok(())
            })
            .expect("HardenedCrcWal must have 0 violations across all diverse cuts");
        total_cuts += stats.cuts;
    }
    let elapsed = t0.elapsed();
    let cpu_secs = match (cpu0, linux_process_cpu_secs()) {
        (Some(a), Some(b)) if b >= a => b - a,
        _ => elapsed.as_secs_f64(),
    };
    println!(
        "[trophy_c] HardenedCrcWal survived {} cuts (100 workloads x {} seeds) with 0 violations in {:.3} s cpu / {:.3} s wall ({:.0} cuts/cpu-s)",
        total_cuts,
        cuts_per_workload,
        cpu_secs,
        elapsed.as_secs_f64(),
        total_cuts as f64 / cpu_secs.max(1e-6)
    );
    assert_eq!(total_cuts, 100 * cuts_per_workload);
    if !cfg!(debug_assertions) {
        assert_eq!(total_cuts, 100_000);
        assert!(
            cpu_secs < 2.0,
            "100k power cuts took {:.3} s CPU ({:.3} s wall; budget < 2.0 s)",
            cpu_secs,
            elapsed.as_secs_f64()
        );
    }
}

fn linux_process_cpu_secs() -> Option<f64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let after_comm = stat.rsplit_once(") ")?.1;
    let mut fields = after_comm.split_whitespace();
    let utime: u64 = fields.nth(11)?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some((utime + stime) as f64 / 100.0)
}
