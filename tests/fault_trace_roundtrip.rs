use std::io::ErrorKind;

use faultvfs::{
    crc32c, Error, FaultRule, FaultSchedule, OpTrace, OpenOpts, SectorSize, SimConfig, SimFs,
    TornPolicy,
};

#[test]
fn castagnoli_crc32c_matches_rfc3720_test_vector() {
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c(b""), 0x0000_0000);
}

#[test]
fn deterministic_enospc_and_targeted_eio_schedules() {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 1024,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    };
    let mut fs = SimFs::new(cfg, 42);
    let sched = FaultSchedule::new()
        .with_rule(FaultRule::enospc_after(2))
        .with_rule(FaultRule::eio_on_sync("/wal.log", (512, 1024)));
    fs.set_schedule(sched);

    let fd = fs.open("/wal.log", OpenOpts::read_write_create()).unwrap();
    // Sector 0 and Sector 1 succeed (2 sector allocations); Sector 2 triggers counted ENOSPC.
    fs.pwrite(fd, 0, &[0xAB; 1024]).unwrap();
    let err = fs.pwrite(fd, 1024, &[0xCD; 512]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::StorageFull);
    assert_eq!(fs.file_len("/wal.log").unwrap(), 1024);

    // sync_all hits targeted EIO on /wal.log overlapping [512..1024], keeping blocks uncommitted!
    let sync_err = fs.sync_all(fd).unwrap_err();
    assert_eq!(sync_err.kind(), ErrorKind::Other);
    let root = fs.open_dir("/").unwrap();
    fs.sync_dir(root).unwrap();
    // Because sync_all failed with EIO, sectors 0..2 were NOT falsely marked durable.
    let saw_loss = (0..16).any(|seed| fs.crash_fork(seed).0.file_len("/wal.log").unwrap() == 0);
    assert!(
        saw_loss,
        "failed sync_all must not mark dirty blocks committed"
    );
}

#[test]
fn fvfs_v1_binary_trace_wire_layout_replay_identity_and_bitflip_rejection() {
    let cfg = SimConfig {
        sector_size: SectorSize::B4096,
        max_sectors: 512,
        torn_policy: TornPolicy::CorruptFinalTornSector(0x3C),
        require_parent_dir_sync: true,
    };
    let mut fs = SimFs::new(cfg, 0x0102_0304_0506_0708);
    let root = fs.open_dir("/").unwrap();
    fs.create_dir_all("/data").unwrap();
    let sub = fs.open_dir("/data").unwrap();

    let fd = fs
        .open("/data/seg.tmp", OpenOpts::read_write_create())
        .unwrap();
    fs.pwrite(fd, 0, b"header-frame-v1").unwrap();
    fs.sync_all(fd).unwrap();
    fs.rename("/data/seg.tmp", "/data/seg.committed").unwrap();
    fs.sync_dir(sub).unwrap();
    fs.sync_dir(root).unwrap();

    let fd2 = fs
        .open("/data/inflight.wal", OpenOpts::read_write_create())
        .unwrap();
    fs.pwrite(fd2, 0, &[0x7E; 8192]).unwrap();

    let wire = fs.export_trace_bytes();
    // Verify exact FVFS\x01 header byte layout per spec §1.2.
    assert_eq!(&wire[0..4], b"FVFS");
    assert_eq!(wire[4], 0x01);
    assert_eq!(wire[5], 12); // 4096 B -> shift 12
    let flags = u16::from_le_bytes([wire[6], wire[7]]);
    assert_eq!(flags & 1, 1); // require_parent_dir_sync = true
    assert_eq!((flags >> 1) & 0b11, 2); // CorruptFinalTornSector
    assert_eq!((flags >> 8) as u8, 0x3C);
    assert_eq!(
        u64::from_le_bytes(wire[8..16].try_into().unwrap()),
        0x0102_0304_0506_0708
    );

    let decoded = OpTrace::decode(&wire).expect("decode valid FVFS\\x01");
    assert_eq!(decoded.encode(), wire);
    let replayed = decoded.replay().expect("replay trace");
    assert_eq!(
        replayed.read_file("/data/seg.committed").unwrap(),
        fs.read_file("/data/seg.committed").unwrap()
    );
    assert_eq!(
        replayed.read_file("/data/inflight.wal").unwrap(),
        fs.read_file("/data/inflight.wal").unwrap()
    );
    for crash_seed in 0..16 {
        let (c1, r1) = fs.crash_fork(crash_seed);
        let (c2, r2) = replayed.crash_fork(crash_seed);
        assert_eq!(r1, r2);
        assert_eq!(
            c1.read_file("/data/seg.committed").unwrap(),
            c2.read_file("/data/seg.committed").unwrap()
        );
        assert_eq!(
            c1.read_file("/data/inflight.wal").ok(),
            c2.read_file("/data/inflight.wal").ok()
        );
    }

    // Every single-byte 1-bit flip across header, frames, and trailer must return Err(TraceCorrupt).
    for idx in 0..wire.len() {
        let mut flipped = wire.clone();
        flipped[idx] ^= 0x01;
        assert_eq!(
            OpTrace::decode(&flipped),
            Err(Error::TraceCorrupt),
            "bit flip at byte {idx} was not rejected with TraceCorrupt"
        );
    }

    // Crafted untrusted header with unknown major version or > 16,777,216 record count is rejected safely.
    let mut bad_ver = wire[..20].to_vec();
    bad_ver[4] = 0x02;
    bad_ver[16..20].copy_from_slice(&0u32.to_le_bytes());
    let crc = crc32c(&bad_ver);
    bad_ver.extend_from_slice(&crc.to_le_bytes());
    assert_eq!(OpTrace::decode(&bad_ver), Err(Error::UnsupportedVersion(2)));

    let mut huge_cnt = wire[..20].to_vec();
    huge_cnt[16..20].copy_from_slice(&(16_777_217u32).to_le_bytes());
    let crc2 = crc32c(&huge_cnt);
    huge_cnt.extend_from_slice(&crc2.to_le_bytes());
    assert_eq!(
        OpTrace::decode(&huge_cnt),
        Err(Error::RecordLimitExceeded(16_777_217))
    );
}
