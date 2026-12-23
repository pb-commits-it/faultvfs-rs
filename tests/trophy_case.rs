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

// --- (c) HardenedCrcWal: CRC32C + length prefix + file sync_all + parent sync_dir ---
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

    fn recover(fs: &SimFs) -> Result<Vec<(u64, Vec<u8>)>, String> {
        let raw = fs.read_file("/hardened.wal").map_err(|e| e.to_string())?;
        let mut cur = 0usize;
        let mut next_seq = 1u64;
        let mut out = Vec::with_capacity(4);
        while cur + 20 <= raw.len() {
            if &raw[cur..cur + 4] != b"HWAL" {
                break;
            }
            let seq = u64::from_le_bytes(raw[cur + 4..cur + 12].try_into().unwrap());
            let plen = u32::from_le_bytes(raw[cur + 12..cur + 16].try_into().unwrap()) as usize;
            let want_crc = u32::from_le_bytes(raw[cur + 16..cur + 20].try_into().unwrap());
            if plen > 1_048_576 || cur + 20 + plen > raw.len() {
                break;
            }
            let payload = &raw[cur + 20..cur + 20 + plen];
            let got_crc = crc32c_append(crc32c(&raw[cur..cur + 16]), payload);
            if got_crc != want_crc || seq != next_seq {
                break;
            }
            out.push((seq, payload.to_vec()));
            next_seq += 1;
            cur += 20 + plen;
        }
        Ok(out)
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
                map.insert("committed".to_owned(), b"tx-42".to_vec());
                NaiveRenameKv::put_buggy(fs, &map)?;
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
        .expect_err("NaiveRenameKv must fail without sync_dir");
    println!(
        "[trophy_a] NaiveRenameKv caught in {} seed(s), shrunk {} -> {} ops",
        err.seeds_tested,
        err.minimized.original_op_count,
        err.minimized.ops.len()
    );
    assert!(err.seeds_tested < 50);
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
                let off1 = ZeroTerminatedWal::append_frame_unsynced(fs, fd, 0, 1, 0xA5, 1200)?;
                let _ = ZeroTerminatedWal::append_frame_unsynced(fs, fd, off1, 2, 0x5A, 1200)?;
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
    assert!(err.seeds_tested < 200);
    assert!(err.minimized.ops.len() < 6);
}

#[test]
fn trophy_c_hardened_crc_wal_survives_100k_seeded_power_cuts_under_2s() {
    let policies = [
        TornPolicy::AtomicSectorSubset,
        TornPolicy::PrefixSectorsOnly,
        TornPolicy::CorruptFinalTornSector(0xA5),
    ];
    let cuts_per_policy: [u64; 3] = [33_334, 33_333, 33_333]; // exact 100,000 cuts

    let t0 = Instant::now();
    let mut total_cuts = 0u64;
    for (policy, &cuts) in policies.iter().zip(&cuts_per_policy) {
        let cfg = SimConfig {
            sector_size: SectorSize::B512,
            max_sectors: 512,
            torn_policy: *policy,
            require_parent_dir_sync: true,
        };
        let mut fs = SimFs::new(cfg.clone(), 0xC0FFEE);
        let root = fs.open_dir("/").unwrap();
        let fd = fs
            .open("/hardened.wal", OpenOpts::read_write_create())
            .unwrap();
        fs.set_len(fd, 8192).unwrap();
        fs.sync_all(fd).unwrap();
        fs.sync_dir(root).unwrap();

        let f1 = HardenedCrcWal::encode_frame(1, &[0x11; 600]);
        let f2 = HardenedCrcWal::encode_frame(2, &[0x22; 600]);
        let mut off = 0u64;
        fs.pwrite(fd, off, &f1).unwrap();
        off += f1.len() as u64;
        fs.pwrite(fd, off, &f2).unwrap();
        off += f2.len() as u64;
        fs.sync_all(fd).unwrap(); // Seq 1 & 2 are durably acknowledged.

        // Append uncommitted multi-sector frames 3 & 4 right before power loss.
        let f3 = HardenedCrcWal::encode_frame(3, &[0x33; 1100]);
        let f4 = HardenedCrcWal::encode_frame(4, &[0x44; 1100]);
        fs.pwrite(fd, off, &f3).unwrap();
        off += f3.len() as u64;
        fs.pwrite(fd, off, &f4).unwrap();

        let runner = SimRunner::new(cfg);
        let stats = runner
            .sweep_power_cuts(&fs, cuts, |crashed, _seed| {
                let recs = HardenedCrcWal::recover(crashed)?;
                if recs.len() < 2 || recs.len() > 4 {
                    return Err(format!("unexpected recovered len {}", recs.len()));
                }
                if recs[0].0 != 1
                    || recs[0].1.as_slice() != [0x11; 600]
                    || recs[1].0 != 2
                    || recs[1].1.as_slice() != [0x22; 600]
                {
                    return Err("committed durable WAL record corrupted or lost!".into());
                }
                if recs.len() >= 3 && (recs[2].0 != 3 || recs[2].1.as_slice() != [0x33; 1100]) {
                    return Err("inflight seq 3 recovered with corrupt bytes!".into());
                }
                if recs.len() == 4 && (recs[3].0 != 4 || recs[3].1.as_slice() != [0x44; 1100]) {
                    return Err("inflight seq 4 recovered with corrupt bytes!".into());
                }
                Ok(())
            })
            .expect("HardenedCrcWal must have 0 violations across all 100k cuts");
        total_cuts += stats.cuts;
    }
    let elapsed = t0.elapsed();
    println!(
        "[trophy_c] HardenedCrcWal survived {} cuts with 0 violations in {:.3} s ({:.0} cuts/s)",
        total_cuts,
        elapsed.as_secs_f64(),
        total_cuts as f64 / elapsed.as_secs_f64()
    );
    assert_eq!(total_cuts, 100_000);
    let budget_secs = if cfg!(debug_assertions) { 6.0 } else { 2.0 };
    assert!(
        elapsed.as_secs_f64() < budget_secs,
        "100k power cuts took {:.3} s (budget < {:.1} s)",
        elapsed.as_secs_f64(),
        budget_secs
    );
}
