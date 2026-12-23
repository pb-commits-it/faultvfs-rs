use std::io::ErrorKind;

use faultvfs::{OpenOpts, SectorSize, SimClock, SimConfig, SimFs, SplitMix64, TornPolicy};

fn base_cfg(sector_size: SectorSize) -> SimConfig {
    SimConfig {
        sector_size,
        max_sectors: 256,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    }
}

#[test]
fn splitmix64_and_simclock_are_deterministic() {
    let mut a = SplitMix64::new(0xDEAD_BEEF_CAFE_BABE);
    let mut b = SplitMix64::new(0xDEAD_BEEF_CAFE_BABE);
    for _ in 0..32 {
        assert_eq!(a.next_u64(), b.next_u64());
    }

    let clk = SimClock::new(1_000_000);
    assert_eq!(clk.now_ns(), 1_000_000);
    assert_eq!(clk.advance_ns(250), 1_000_250);
    assert_eq!(clk.now_ns(), 1_000_250);
    assert_eq!(clk.advance_ns(u64::MAX), u64::MAX);
}

#[test]
fn posix_read_your_own_writes_and_cross_sector_io() {
    for sector in [SectorSize::B512, SectorSize::B4096] {
        let mut fs = SimFs::new(base_cfg(sector), 7);
        let fd = fs
            .open("/wal.seg", OpenOpts::read_write_create())
            .expect("create wal.seg");

        let payload: Vec<u8> = (0..5000).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
        assert_eq!(fs.pwrite(fd, 300, &payload).unwrap(), payload.len());

        let mut head = [0xFFu8; 300];
        assert_eq!(fs.pread(fd, 0, &mut head).unwrap(), 300);
        assert!(head.iter().all(|&b| b == 0));

        let mut readback = vec![0u8; payload.len() + 128];
        let n = fs.pread(fd, 300, &mut readback).unwrap();
        assert_eq!(n, payload.len());
        assert_eq!(&readback[..n], &payload[..]);

        // Overwrite across a sector boundary and verify adjacent bytes stay intact.
        fs.pwrite(fd, 510, b"PATCHED!").unwrap();
        let mut window = [0u8; 12];
        fs.pread(fd, 508, &mut window).unwrap();
        assert_eq!(&window[..2], &payload[208..210]);
        assert_eq!(&window[2..10], b"PATCHED!");
        assert_eq!(&window[10..12], &payload[218..220]);
    }
}

#[test]
fn sparse_holes_and_truncate_zeroing_semantics() {
    let mut fs = SimFs::new(base_cfg(SectorSize::B4096), 19);
    // Sparse offset well past max_sectors * 4096 if holes allocated blocks, proving 0-sector holes.
    let fd = fs
        .open("/sparse.bin", OpenOpts::read_write_create())
        .expect("open sparse");
    let hole_off = 4 * 1024 * 1024;
    fs.pwrite(fd, hole_off, b"ISLAND").unwrap();
    assert_eq!(fs.file_len("/sparse.bin").unwrap(), hole_off + 6);

    let mut zero_probe = [1u8; 64];
    assert_eq!(fs.pread(fd, 8192, &mut zero_probe).unwrap(), 64);
    assert!(zero_probe.iter().all(|&b| b == 0));

    // Shrink into the written island, then re-extend: truncated tail bytes must be zeroed.
    fs.set_len(fd, hole_off + 2).unwrap();
    fs.set_len(fd, hole_off + 6).unwrap();
    let mut island = [0u8; 6];
    assert_eq!(fs.pread(fd, hole_off, &mut island).unwrap(), 6);
    assert_eq!(&island, b"IS\0\0\0\0");
}

#[test]
fn rename_unlink_open_unlinked_inode_and_open_dir() {
    let mut fs = SimFs::new(base_cfg(SectorSize::B512), 99);
    fs.create_dir_all("/db/sub").unwrap();
    let dir_id = fs.open_dir("/db/sub").unwrap();
    let _ = dir_id;

    let fd_old = fs
        .open("/db/current", OpenOpts::read_write_create())
        .unwrap();
    fs.pwrite(fd_old, 0, b"generation-1").unwrap();

    let fd_tmp = fs
        .open("/db/sub/../next.tmp", OpenOpts::read_write_create())
        .unwrap();
    fs.pwrite(fd_tmp, 0, b"generation-2").unwrap();

    // Atomic POSIX rename replaces /db/current, while fd_old still reads generation-1.
    fs.rename("/db/next.tmp", "/db/current").unwrap();
    assert!(!fs.exists("/db/next.tmp"));

    let mut old_buf = [0u8; 12];
    assert_eq!(fs.pread(fd_old, 0, &mut old_buf).unwrap(), 12);
    assert_eq!(&old_buf, b"generation-1");
    assert_eq!(fs.read_file("/db/current").unwrap(), b"generation-2");

    assert_eq!(
        fs.open_dir("/db/current").unwrap_err().kind(),
        ErrorKind::NotADirectory
    );
    fs.unlink("/db/current").unwrap();
    assert_eq!(
        fs.open("/db/current", OpenOpts::read_only())
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );
}

#[test]
fn rejects_root_escape_paths_and_enforces_open_modes() {
    let mut fs = SimFs::new(base_cfg(SectorSize::B512), 1);
    for bad in [
        "",
        "/..",
        "../escape",
        "/a/b/../../../etc/passwd",
        "/bad\0name",
    ] {
        assert!(
            fs.open(bad, OpenOpts::read_write_create()).is_err(),
            "expected error for {bad:?}"
        );
    }

    let wonly = fs
        .open("log.bin", OpenOpts::new().write(true).create_new(true))
        .unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(
        fs.pread(wonly, 0, &mut buf).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(
        fs.open("log.bin", OpenOpts::new().write(true).create_new(true))
            .unwrap_err()
            .kind(),
        ErrorKind::AlreadyExists
    );

    let ronly = fs.open("/log.bin", OpenOpts::read_only()).unwrap();
    assert_eq!(
        fs.pwrite(ronly, 0, b"nope").unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );

    // Regression: read_file rejects huge sparse files gracefully instead of OOM-aborting.
    let huge = fs
        .open("/huge.sparse", OpenOpts::read_write_create())
        .unwrap();
    fs.set_len(huge, 1024 * 1024 * 1024).unwrap();
    assert_eq!(
        fs.read_file("/huge.sparse").unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
}
