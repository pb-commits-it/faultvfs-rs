use faultvfs::{OpenOpts, SectorSize, SimConfig, SimFs, TornPolicy};

#[test]
fn unsynced_rename_and_create_revert_without_sync_dir_while_pre_crash_is_unchanged() {
    let cfg = SimConfig {
        sector_size: SectorSize::B4096,
        max_sectors: 256,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    };
    let mut fs = SimFs::new(cfg, 11);
    let root = fs.open_dir("/").unwrap();

    // Persist generation 1 durably with sync_all + sync_dir.
    let fd1 = fs.open("/kv.db", OpenOpts::read_write_create()).unwrap();
    fs.pwrite(fd1, 0, b"durable-v1").unwrap();
    fs.sync_all(fd1).unwrap();
    fs.sync_dir(root).unwrap();
    fs.close(fd1).unwrap();

    // Write generation 2 to temp file, sync_all temp file, rename over /kv.db WITHOUT sync_dir.
    let fd2 = fs.open("/kv.tmp", OpenOpts::read_write_create()).unwrap();
    fs.pwrite(fd2, 0, b"volatile-v2").unwrap();
    fs.sync_all(fd2).unwrap();
    fs.close(fd2).unwrap();
    fs.rename("/kv.tmp", "/kv.db").unwrap();

    // Live pre-crash namespace sees volatile-v2; post-crash reverts to durable-v1!
    assert_eq!(fs.read_file("/kv.db").unwrap(), b"volatile-v2");
    let (crashed, receipt) = fs.crash_fork(42);
    assert!(receipt.reverted_dentries > 0);
    assert_eq!(crashed.read_file("/kv.db").unwrap(), b"durable-v1");
    assert!(!crashed.exists("/kv.tmp"));
    // Pre-crash live state was NOT mutated by crash_fork.
    assert_eq!(fs.read_file("/kv.db").unwrap(), b"volatile-v2");

    // Once sync_dir(root) runs, every crash seed preserves volatile-v2 with 0 false loss.
    fs.sync_dir(root).unwrap();
    for seed in 0..64 {
        let (durable, r) = fs.crash_fork(seed);
        assert_eq!(r.reverted_dentries, 0);
        assert_eq!(durable.read_file("/kv.db").unwrap(), b"volatile-v2");
    }
}

#[test]
fn sub_page_512b_sector_tears_inside_4kb_write_and_non_prefix_subsets() {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 256,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    };
    let mut fs = SimFs::new(cfg, 9001);
    let root = fs.open_dir("/").unwrap();
    let fd = fs.open("/page.bin", OpenOpts::read_write_create()).unwrap();
    // Pre-allocate and sync 4 KiB of 0xAA so file existence and size are durable.
    fs.pwrite(fd, 0, &[0xAA; 4096]).unwrap();
    fs.sync_all(fd).unwrap();
    fs.sync_dir(root).unwrap();

    // Single 4 KiB un-fsynced write decomposes into eight 512 B sectors tagged 1..=8.
    let mut page = [0u8; 4096];
    for s in 0..8 {
        page[s * 512..(s + 1) * 512].fill((s + 1) as u8);
    }
    fs.pwrite(fd, 0, &page).unwrap();

    let mut saw_subpage_tear = false;
    let mut saw_non_prefix = false;
    for seed in 0..64 {
        let (crashed, receipt) = fs.crash_fork(seed);
        assert_eq!(receipt.total_dirty_sector_ops, 8);
        let img = crashed.read_file("/page.bin").unwrap();
        let mut landed = [false; 8];
        for s in 0..8 {
            let slice = &img[s * 512..(s + 1) * 512];
            let first = slice[0];
            // Each 512 B sector is atomic under AtomicSectorSubset: either all old 0xAA or all new (s+1).
            assert!(slice.iter().all(|&b| b == first));
            landed[s] = first == (s + 1) as u8;
        }
        let count = landed.iter().filter(|&&x| x).count();
        if (1..8).contains(&count) {
            saw_subpage_tear = true;
        }
        // Non-prefix: a later 512 B sector landed while an earlier 512 B sector stayed 0xAA.
        if landed.windows(2).any(|w| !w[0] && w[1]) {
            saw_non_prefix = true;
        }
    }
    assert!(saw_subpage_tear, "expected 512 B tear inside 4 KB write");
    assert!(
        saw_non_prefix,
        "expected out-of-order non-prefix sector subset"
    );
}

#[test]
fn prefix_only_corrupt_tail_and_sync_data_size_gating() {
    // 1. PrefixSectorsOnly never produces non-prefix gaps.
    let mut pfs = SimFs::new(
        SimConfig {
            sector_size: SectorSize::B512,
            max_sectors: 128,
            torn_policy: TornPolicy::PrefixSectorsOnly,
            require_parent_dir_sync: false,
        },
        3,
    );
    let fd = pfs.open("/p.bin", OpenOpts::read_write_create()).unwrap();
    pfs.pwrite(fd, 0, &[0x11; 4096]).unwrap();
    pfs.sync_all(fd).unwrap();
    pfs.pwrite(fd, 0, &[0x22; 4096]).unwrap();
    for seed in 0..32 {
        let (c, _) = pfs.crash_fork(seed);
        let img = c.read_file("/p.bin").unwrap();
        let flags: Vec<bool> = (0..8).map(|s| img[s * 512] == 0x22).collect();
        assert!(!flags.windows(2).any(|w| !w[0] && w[1]));
    }

    // 2. CorruptFinalTornSector XORs the torn sector with the non-zero byte mask.
    let mut cfs = SimFs::new(
        SimConfig {
            sector_size: SectorSize::B512,
            max_sectors: 128,
            torn_policy: TornPolicy::CorruptFinalTornSector(0x5A),
            require_parent_dir_sync: false,
        },
        5,
    );
    let cfd = cfs.open("/c.bin", OpenOpts::read_write_create()).unwrap();
    cfs.pwrite(cfd, 0, &[0x10; 2048]).unwrap();
    let (crashed, _) = cfs.crash_fork(1);
    let cimg = crashed.read_file("/c.bin").unwrap();
    assert!(cimg.contains(&(0x10 ^ 0x5A)));

    // 3. sync_data flushes preallocated overwrites, but gates size extension until sync_all.
    let mut dfs = SimFs::new(
        SimConfig {
            sector_size: SectorSize::B512,
            max_sectors: 128,
            torn_policy: TornPolicy::AtomicSectorSubset,
            require_parent_dir_sync: false,
        },
        77,
    );
    let dfd = dfs.open("/d.bin", OpenOpts::read_write_create()).unwrap();
    dfs.pwrite(dfd, 0, &[0x01; 512]).unwrap();
    dfs.sync_all(dfd).unwrap();
    // In-place overwrite + sync_data is 100% durable across all seeds.
    dfs.pwrite(dfd, 0, &[0x02; 512]).unwrap();
    dfs.sync_data(dfd).unwrap();
    for seed in 0..32 {
        let (c, _) = dfs.crash_fork(seed);
        assert_eq!(c.read_file("/d.bin").unwrap(), vec![0x02; 512]);
    }
    // Appending past committed_size + sync_data leaves size metadata gated until sync_all.
    dfs.pwrite(dfd, 512, &[0x03; 512]).unwrap();
    dfs.sync_data(dfd).unwrap();
    let saw_gated_size =
        (0..32).any(|seed| dfs.crash_fork(seed).0.file_len("/d.bin").unwrap() == 512);
    assert!(
        saw_gated_size,
        "expected sync_data to gate extended inode size"
    );
}
