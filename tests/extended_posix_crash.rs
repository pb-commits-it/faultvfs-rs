use std::collections::BTreeMap;
use std::io::ErrorKind;

use faultvfs::{
    crc32c, shrink_failing_trace, Error, FallocateMode, FaultRule, FaultSchedule, OpKind, OpRecord,
    OpTrace, OpenOpts, SectorSize, SimConfig, SimFs, TornPolicy, TornSectorMask,
};

#[test]
fn hard_link_multi_link_unlink_same_inode_rename_and_cross_dir_durability() {
    let cfg = SimConfig {
        sector_size: SectorSize::B4096,
        max_sectors: 256,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: true,
    };
    let mut fs = SimFs::new(cfg, 101);
    let root = fs.open_dir("/").unwrap();
    fs.create_dir("/a").unwrap();
    fs.create_dir("/a/sub").unwrap();
    fs.create_dir("/b").unwrap();
    let dir_a = fs.open_dir("/a").unwrap();
    let dir_b = fs.open_dir("/b").unwrap();

    // Directory nlink consistency (A4): root = 2 + 2 subdirs = 4, /a = 1 + 1 subdir = 2, /b = 1.
    assert_eq!(fs.nlink("/").unwrap(), 4);
    assert_eq!(fs.nlink("/a").unwrap(), 2);
    assert_eq!(fs.nlink("/a/sub").unwrap(), 1);
    assert_eq!(fs.nlink("/b").unwrap(), 1);

    // Reject hard-linking a directory.
    assert_eq!(
        fs.link("/a", "/a_link").unwrap_err().kind(),
        ErrorKind::IsADirectory
    );

    let fd_a = fs.open("/a/x", OpenOpts::read_write_create()).unwrap();
    fs.pwrite(fd_a, 0, b"shared-payload").unwrap();
    fs.sync_all(fd_a).unwrap();
    fs.sync_dir(root).unwrap();
    fs.sync_dir(dir_a).unwrap();
    fs.sync_dir(dir_b).unwrap();

    assert_eq!(fs.nlink("/a/x").unwrap(), 1);
    let ino_x = fs.inode_number("/a/x").unwrap();

    // Hard link /a/x -> /b/y shares inode and bumps nlink to 2.
    fs.link("/a/x", "/b/y").unwrap();
    assert_eq!(fs.inode_number("/b/y").unwrap(), ino_x);
    assert_eq!(fs.nlink("/a/x").unwrap(), 2);
    assert_eq!(fs.nlink("/b/y").unwrap(), 2);
    assert_eq!(fs.read_file("/b/y").unwrap(), b"shared-payload");

    // Reject linking onto an already-existing destination.
    assert_eq!(
        fs.link("/a/x", "/b/y").unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );

    // POSIX rename of two hard links to the same inode is a no-op: both names stay with nlink == 2.
    fs.rename("/a/x", "/b/y").unwrap();
    assert!(fs.exists("/a/x"));
    assert!(fs.exists("/b/y"));
    assert_eq!(fs.nlink("/a/x").unwrap(), 2);
    assert_eq!(fs.nlink("/b/y").unwrap(), 2);

    // Open a second handle via /b/y, then unlink /a/x (nlink drops 2 -> 1).
    let fd_b = fs.open("/b/y", OpenOpts::read_write_create()).unwrap();
    fs.unlink("/a/x").unwrap();
    assert!(!fs.exists("/a/x"));
    assert!(fs.exists("/b/y"));
    assert_eq!(fs.nlink("/b/y").unwrap(), 1);

    // FD opened via unlinked /a/x must no longer match path rules for /a/x even though nlink == 1.
    fs.pwrite(fd_a, 14, b"-v2").unwrap();
    fs.set_schedule(
        FaultSchedule::new()
            .with_rule(FaultRule::eio_on_sync("/a/x", (0, 4096)))
            .with_rule(FaultRule::eio_on_sync("/b/y", (0, 4096))),
    );
    fs.sync_all(fd_a)
        .expect("unlinked hard-link FD must not match old /a/x path rule");
    fs.pwrite(fd_b, 17, b"-v3").unwrap();
    assert_eq!(
        fs.sync_all(fd_b).unwrap_err().kind(),
        ErrorKind::Other,
        "live /b/y FD must still match /b/y EIO rule"
    );
    fs.set_schedule(FaultSchedule::new());
    fs.sync_all(fd_b).unwrap();
    fs.close(fd_a).unwrap();
    fs.close(fd_b).unwrap();

    // Cross-directory durability after link("/a/x", "/b/y") + unlink("/a/x") (neither dir synced yet):
    // 1. Only sync_dir("/a") -> crash loses /b/y and /a/x is gone (inode unreachable).
    {
        let mut only_a = fs.clone();
        only_a.sync_dir(dir_a).unwrap();
        let (crashed, _) = only_a.crash_fork(7);
        assert!(!crashed.exists("/a/x"));
        assert!(!crashed.exists("/b/y"));
        // Directory nlink still matches live tree after crash!
        assert_eq!(crashed.nlink("/").unwrap(), 4);
        assert_eq!(crashed.nlink("/a").unwrap(), 2);
        assert_eq!(crashed.nlink("/a/sub").unwrap(), 1);
        assert_eq!(crashed.nlink("/b").unwrap(), 1);
    }

    // 2. Only sync_dir("/b") -> crash restores /a/x AND keeps /b/y (nlink == 2, same inode).
    {
        let mut only_b = fs.clone();
        only_b.sync_dir(dir_b).unwrap();
        let (crashed, _) = only_b.crash_fork(7);
        assert!(crashed.exists("/a/x"));
        assert!(crashed.exists("/b/y"));
        assert_eq!(crashed.nlink("/a/x").unwrap(), 2);
        assert_eq!(crashed.nlink("/b/y").unwrap(), 2);
        assert_eq!(
            crashed.inode_number("/a/x").unwrap(),
            crashed.inode_number("/b/y").unwrap()
        );
        assert_eq!(crashed.read_file("/b/y").unwrap(), b"shared-payload-v2-v3");
    }

    // 3. Both sync_dir("/a") and sync_dir("/b") -> crash preserves /b/y (nlink == 1), /a/x absent.
    {
        let mut both = fs.clone();
        both.sync_dir(dir_a).unwrap();
        both.sync_dir(dir_b).unwrap();
        let (crashed, _) = both.crash_fork(7);
        assert!(!crashed.exists("/a/x"));
        assert!(crashed.exists("/b/y"));
        assert_eq!(crashed.nlink("/b/y").unwrap(), 1);
        assert_eq!(crashed.read_file("/b/y").unwrap(), b"shared-payload-v2-v3");
    }
}

#[test]
fn non_atomic_ftruncate_growth_shrink_midpoints_o1_bounds_and_eio() {
    // 1. Growth 100 -> 5000 at 4096 B produces mid = 4096 and zero-fills [100..post_size].
    let cfg = SimConfig {
        sector_size: SectorSize::B4096,
        max_sectors: 64,
        torn_policy: TornPolicy::AtomicSectorSubset,
        require_parent_dir_sync: false,
    };
    let mut fs = SimFs::new(cfg.clone(), 202);
    let fd = fs.open("/grow.bin", OpenOpts::read_write_create()).unwrap();
    fs.pwrite(fd, 0, &[0xAB; 100]).unwrap();
    fs.sync_all(fd).unwrap();

    // EIO { sync_only: false } on ftruncate blocks mutation (A14).
    fs.set_schedule(
        FaultSchedule::new().with_rule(FaultRule::eio_on_write("/grow.bin", (50, 200))),
    );
    assert_eq!(fs.ftruncate(fd, 5000).unwrap_err().kind(), ErrorKind::Other);
    assert_eq!(fs.file_len("/grow.bin").unwrap(), 100);
    fs.set_schedule(FaultSchedule::new());

    fs.ftruncate(fd, 5000).unwrap();
    assert_eq!(fs.file_len("/grow.bin").unwrap(), 5000);

    // Explicit masks confirm old_size (100), mid (4096), and new_size (5000), with zero tail.
    let (c_tail_only, r0) =
        fs.crash_fork_with_mask(0, TornSectorMask::new(vec![true, false, false], None));
    assert_eq!(r0.total_dirty_sector_ops, 3);
    assert_eq!(c_tail_only.file_len("/grow.bin").unwrap(), 100);
    assert_eq!(c_tail_only.read_file("/grow.bin").unwrap(), vec![0xAB; 100]);

    let (c_mid, _) = fs.crash_fork_with_mask(0, TornSectorMask::new(vec![true, true, false], None));
    let mid_bytes = c_mid.read_file("/grow.bin").unwrap();
    assert_eq!(mid_bytes.len(), 4096);
    assert_eq!(&mid_bytes[..100], &[0xAB; 100]);
    assert!(mid_bytes[100..].iter().all(|&b| b == 0));

    let (c_full, _) = fs.crash_fork_with_mask(0, TornSectorMask::new(vec![true, true, true], None));
    let full_bytes = c_full.read_file("/grow.bin").unwrap();
    assert_eq!(full_bytes.len(), 5000);
    assert_eq!(&full_bytes[..100], &[0xAB; 100]);
    assert!(full_bytes[100..].iter().all(|&b| b == 0));

    // 2. Shrink 10_000 -> 100 at 4096 B produces mid = 4096; dropped shrink barrier blocks post-shrink pwrite
    //    under BOTH AtomicSectorSubset and PartialSectorReorder (F5).
    for policy in [
        TornPolicy::AtomicSectorSubset,
        TornPolicy::PartialSectorReorder,
    ] {
        let mut sfs = SimFs::new(
            SimConfig {
                sector_size: SectorSize::B4096,
                max_sectors: 64,
                torn_policy: policy,
                require_parent_dir_sync: false,
            },
            203,
        );
        let sfd = sfs
            .open("/shrink.bin", OpenOpts::read_write_create())
            .unwrap();
        sfs.pwrite(sfd, 0, &[0xCC; 10_000]).unwrap();
        sfs.sync_all(sfd).unwrap();

        sfs.ftruncate(sfd, 100).unwrap();
        sfs.pwrite(sfd, 0, b"NEW").unwrap();

        // Slots: 0 = tail-zero SectorWrite(write_end=100), 1 = TruncateStep(4096), 2 = MetadataSize(100), 3 = pwrite("NEW").
        // Dropping slot 1 (TruncateStep) MUST block slot 2 and slot 3 (no stale tail splice!).
        let (c_drop1, r) =
            sfs.crash_fork_with_mask(0, TornSectorMask::new(vec![true, false, true, true], None));
        assert_eq!(r.total_dirty_sector_ops, 4);
        let b1 = c_drop1.read_file("/shrink.bin").unwrap();
        assert_eq!(b1.len(), 10_000);
        assert_eq!(
            &b1[..3],
            &[0xCC; 3],
            "dropped shrink step must block post-shrink pwrite"
        );
        assert!(b1[100..4096].iter().all(|&b| b == 0));

        // Landing slot 1 (mid=4096) and dropping slot 2 (MetadataSize=100) MUST block slot 3 too!
        let (c_drop2, _) =
            sfs.crash_fork_with_mask(0, TornSectorMask::new(vec![true, true, false, true], None));
        let b2 = c_drop2.read_file("/shrink.bin").unwrap();
        assert_eq!(b2.len(), 4096);
        assert_eq!(
            &b2[..3],
            &[0xCC; 3],
            "dropped final MetadataSize must block post-shrink pwrite"
        );

        // Landing all 4 yields size 100 starting with b"NEW".
        let (c_all, _) =
            sfs.crash_fork_with_mask(0, TornSectorMask::new(vec![true, true, true, true], None));
        let b3 = c_all.read_file("/shrink.bin").unwrap();
        assert_eq!(b3.len(), 100);
        assert_eq!(&b3[..3], b"NEW");
    }

    // 3. O(1) sparse bound: ftruncate on u64::MAX queues <= 3 dirty ops and 0 sector allocations.
    let mut sparse = SimFs::new(cfg, 204);
    let spfd = sparse
        .open("/huge.sparse", OpenOpts::read_write_create())
        .unwrap();
    sparse.ftruncate(spfd, u64::MAX).unwrap();
    let (_, sp_receipt) = sparse.crash_fork(0);
    assert!(sp_receipt.total_dirty_sector_ops <= 3);
    assert_eq!(sparse.allocated_sectors(), 0);
    sparse.sync_all(spfd).unwrap();
    sparse.ftruncate(spfd, 123).unwrap();
    let (_, sp_receipt2) = sparse.crash_fork(0);
    assert!(sp_receipt2.total_dirty_sector_ops <= 3);
    assert_eq!(sparse.allocated_sectors(), 0);

    // 4. CorruptFinalTornSector is never silenced by TruncateStep.
    let mut cfs = SimFs::new(
        SimConfig {
            sector_size: SectorSize::B512,
            max_sectors: 16,
            torn_policy: TornPolicy::CorruptFinalTornSector(0x5A),
            require_parent_dir_sync: false,
        },
        205,
    );
    let cfd = cfs
        .open("/ctear.bin", OpenOpts::read_write_create())
        .unwrap();
    cfs.pwrite(cfd, 0, &[0x11; 200]).unwrap();
    cfs.sync_all(cfd).unwrap();
    cfs.ftruncate(cfd, 2048).unwrap();
    for seed in 0..16 {
        let (cr, _) = cfs.crash_fork(seed);
        let bytes = cr.read_file("/ctear.bin").unwrap();
        assert_eq!(bytes[0], 0x11 ^ 0x5A);
    }
}

#[test]
fn extent_based_fallocate_anti_dos_quota_no_double_counting_and_edge_cases() {
    // 1. Anti-DoS B1: max_sectors = u32::MAX, fallocate(Allocate, 0, u32::MAX * 4096) in O(1) memory & <= 2 dirty ops.
    let mut huge_fs = SimFs::new(
        SimConfig {
            sector_size: SectorSize::B4096,
            max_sectors: u32::MAX,
            torn_policy: TornPolicy::AtomicSectorSubset,
            require_parent_dir_sync: false,
        },
        301,
    );
    let hfd = huge_fs
        .open("/huge.prealloc", OpenOpts::read_write_create())
        .unwrap();
    // F1: 2^32 sectors with max_sectors = u32::MAX MUST return StorageFull (never narrow with `as u32`).
    let err_2p32 = huge_fs
        .fallocate(hfd, FallocateMode::Allocate, 0, (1u64 << 32) * 4096)
        .unwrap_err();
    assert_eq!(err_2p32.kind(), ErrorKind::StorageFull);
    assert_eq!(huge_fs.allocated_sectors(), 0);

    // Exact u32::MAX sectors succeeds in O(1) memory and <= 2 dirty ops!
    huge_fs
        .fallocate(hfd, FallocateMode::Allocate, 0, u64::from(u32::MAX) * 4096)
        .unwrap();
    assert_eq!(huge_fs.allocated_sectors(), u64::from(u32::MAX));
    assert_eq!(
        huge_fs.file_len("/huge.prealloc").unwrap(),
        u64::from(u32::MAX) * 4096
    );
    let (_, hrec) = huge_fs.crash_fork(0);
    assert!(hrec.total_dirty_sector_ops <= 2);

    // One more sector beyond max_sectors fails with StorageFull.
    let err_plus1 = huge_fs
        .fallocate(
            hfd,
            FallocateMode::KeepSize,
            u64::from(u32::MAX) * 4096,
            4096,
        )
        .unwrap_err();
    assert_eq!(err_plus1.kind(), ErrorKind::StorageFull);

    // 2. F2: fallocate(u64::MAX - 1, 1) near 2^64 + sync_data + sync_all must never overflow/panic.
    let mut edge_fs = SimFs::new(
        SimConfig {
            sector_size: SectorSize::B4096,
            max_sectors: 16,
            torn_policy: TornPolicy::AtomicSectorSubset,
            require_parent_dir_sync: false,
        },
        302,
    );
    let efd = edge_fs
        .open("/edge.bin", OpenOpts::read_write_create())
        .unwrap();
    edge_fs
        .fallocate(efd, FallocateMode::KeepSize, u64::MAX - 1, 1)
        .unwrap();
    assert_eq!(edge_fs.allocated_sectors(), 1);
    assert_eq!(edge_fs.file_len("/edge.bin").unwrap(), 0);
    // Sync EIO on the top sector must match without overflow.
    edge_fs.set_schedule(FaultSchedule::new().with_rule(FaultRule::eio_on_sync(
        "/edge.bin",
        (u64::MAX - 1, u64::MAX),
    )));
    assert_eq!(edge_fs.sync_data(efd).unwrap_err().kind(), ErrorKind::Other);
    edge_fs.set_schedule(FaultSchedule::new());
    edge_fs.sync_data(efd).unwrap();
    edge_fs.sync_all(efd).unwrap();
    assert_eq!(edge_fs.allocated_sectors(), 1);

    // Overflow check on offset + len returns InvalidInput.
    assert_eq!(
        edge_fs
            .fallocate(efd, FallocateMode::Allocate, u64::MAX, 1)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );

    // 3. A14: KeepSize no double-counting + pwrite into preallocated extent cannot trigger ENOSPC
    //    + Eio { sync_only: false } + Enospc rule enforcement.
    let mut kfs = SimFs::new(
        SimConfig {
            sector_size: SectorSize::B4096,
            max_sectors: 2,
            torn_policy: TornPolicy::AtomicSectorSubset,
            require_parent_dir_sync: false,
        },
        303,
    );
    let kfd = kfs
        .open("/keep.bin", OpenOpts::read_write_create())
        .unwrap();
    kfs.set_schedule(
        FaultSchedule::new().with_rule(FaultRule::eio_on_write("/keep.bin", (0, 4096))),
    );
    assert_eq!(
        kfs.fallocate(kfd, FallocateMode::KeepSize, 0, 8192)
            .unwrap_err()
            .kind(),
        ErrorKind::Other
    );
    assert_eq!(kfs.allocated_sectors(), 0);

    kfs.set_schedule(FaultSchedule::new().with_rule(FaultRule::enospc_after(1)));
    assert_eq!(
        kfs.fallocate(kfd, FallocateMode::KeepSize, 0, 8192)
            .unwrap_err()
            .kind(),
        ErrorKind::StorageFull
    );
    assert_eq!(kfs.allocated_sectors(), 0);

    kfs.set_schedule(FaultSchedule::new());
    kfs.fallocate(kfd, FallocateMode::KeepSize, 0, 8192)
        .unwrap();
    assert_eq!(kfs.file_len("/keep.bin").unwrap(), 0);
    assert_eq!(kfs.allocated_sectors(), 2);
    // Writing all 8192 bytes into preallocated extent needs 0 new sectors -> no StorageFull, still 2 sectors!
    kfs.pwrite(kfd, 0, &[0xEE; 8192]).unwrap();
    assert_eq!(kfs.allocated_sectors(), 2);
    kfs.sync_all(kfd).unwrap();
    assert_eq!(kfs.allocated_sectors(), 2);

    // 4. fallocate(Allocate) + sync_all makes subsequent pwrite + sync_data 100% durable (no size rollback).
    let mut afs = SimFs::new(
        SimConfig {
            sector_size: SectorSize::B512,
            max_sectors: 16,
            torn_policy: TornPolicy::AtomicSectorSubset,
            require_parent_dir_sync: false,
        },
        304,
    );
    let afd = afs
        .open("/alloc.bin", OpenOpts::read_write_create())
        .unwrap();
    afs.fallocate(afd, FallocateMode::Allocate, 0, 1024)
        .unwrap();
    afs.sync_all(afd).unwrap();
    afs.pwrite(afd, 0, &[0x55; 1024]).unwrap();
    afs.sync_data(afd).unwrap();
    for seed in 0..32 {
        let (cr, _) = afs.crash_fork(seed);
        assert_eq!(cr.read_file("/alloc.bin").unwrap(), vec![0x55; 1024]);
    }
}

#[test]
fn partial_sector_reorder_mask_resident_cross_file_multi_dir_and_b4_retention() {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 128,
        torn_policy: TornPolicy::PartialSectorReorder,
        require_parent_dir_sync: true,
    };

    // 1. Cross-file non-prefix reorder + sub-sector partial tears + mask-resident exact replay.
    let mut fs = SimFs::new(cfg.clone(), 401);
    let root = fs.open_dir("/").unwrap();
    let f1 = fs.open("/f1.bin", OpenOpts::read_write_create()).unwrap();
    let f2 = fs.open("/f2.bin", OpenOpts::read_write_create()).unwrap();
    fs.pwrite(f1, 0, &[0x11; 512]).unwrap();
    fs.pwrite(f2, 0, &[0x22; 512]).unwrap();
    fs.sync_all(f1).unwrap();
    fs.sync_all(f2).unwrap();
    fs.sync_dir(root).unwrap();

    // Unsynced interleaved writes across f1 and f2.
    fs.pwrite(f1, 0, &[0xAA; 512]).unwrap();
    fs.pwrite(f2, 0, &[0xBB; 512]).unwrap();

    let mut saw_partial_tear = false;
    let mut saw_f2_without_f1 = false;
    for seed in 0..64 {
        let (c1, r1) = fs.crash_fork(seed);
        // Replaying with ONLY the mask (different crash_seed!) must produce bit-identical state!
        let (c2, r2) = fs.crash_fork_with_mask(seed ^ 0xFFFF, r1.mask.clone());
        assert_eq!(r1.landed_sector_ops, r2.landed_sector_ops);
        assert_eq!(r1.reverted_dentries, r2.reverted_dentries);
        assert_eq!(
            c1.read_file("/f1.bin").unwrap(),
            c2.read_file("/f1.bin").unwrap()
        );
        assert_eq!(
            c1.read_file("/f2.bin").unwrap(),
            c2.read_file("/f2.bin").unwrap()
        );

        let b1 = c1.read_file("/f1.bin").unwrap();
        let b2 = c1.read_file("/f2.bin").unwrap();
        if (b1.contains(&0xAA) && b1.contains(&0x11)) || (b2.contains(&0xBB) && b2.contains(&0x22))
        {
            saw_partial_tear = true;
        }
        if b1.iter().all(|&b| b == 0x11) && b2.contains(&0xBB) {
            saw_f2_without_f1 = true;
        }
    }
    assert!(
        saw_partial_tear,
        "expected sub-sector byte-prefix partial tear"
    );
    assert!(
        saw_f2_without_f1,
        "expected cross-file out-of-order writeback"
    );

    // F3: Out-of-range split passed through public API must be ignored cleanly (zero panic!).
    let bad_split_mask = TornSectorMask::new(vec![true, true], None)
        .with_partial_splits(BTreeMap::from([(0, 512), (1, u16::MAX)]));
    let (c_safe, _) = fs.crash_fork_with_mask(0, bad_split_mask);
    assert_eq!(c_safe.read_file("/f1.bin").unwrap(), vec![0xAA; 512]);
    assert_eq!(c_safe.read_file("/f2.bin").unwrap(), vec![0xBB; 512]);

    // After sync_all + sync_dir, 0 loss and 0 partial tears across all seeds.
    fs.sync_all(f1).unwrap();
    fs.sync_all(f2).unwrap();
    fs.sync_dir(root).unwrap();
    for seed in 0..32 {
        let (cr, rc) = fs.crash_fork(seed);
        assert_eq!(rc.reverted_dentries, 0);
        assert_eq!(cr.read_file("/f1.bin").unwrap(), vec![0xAA; 512]);
        assert_eq!(cr.read_file("/f2.bin").unwrap(), vec![0xBB; 512]);
    }

    // 2. Same-directory rename is atomic (never neither name); cross-directory rename explores all 4 outcomes.
    let mut rfs = SimFs::new(cfg.clone(), 402);
    let rroot = rfs.open_dir("/").unwrap();
    rfs.create_dir("/d1").unwrap();
    rfs.create_dir("/d2").unwrap();
    let d1 = rfs.open_dir("/d1").unwrap();
    let d2 = rfs.open_dir("/d2").unwrap();
    let sfd = rfs
        .open("/d1/same_a", OpenOpts::read_write_create())
        .unwrap();
    rfs.pwrite(sfd, 0, b"same").unwrap();
    rfs.sync_all(sfd).unwrap();
    let xfd = rfs
        .open("/d1/cross_a", OpenOpts::read_write_create())
        .unwrap();
    rfs.pwrite(xfd, 0, b"cross").unwrap();
    rfs.sync_all(xfd).unwrap();
    rfs.sync_dir(rroot).unwrap();
    rfs.sync_dir(d1).unwrap();
    rfs.sync_dir(d2).unwrap();

    rfs.rename("/d1/same_a", "/d1/same_b").unwrap();
    for seed in 0..64 {
        let (cr, _) = rfs.crash_fork(seed);
        assert!(
            cr.exists("/d1/same_a") ^ cr.exists("/d1/same_b"),
            "same-dir rename must be atomic (either old or new, never neither/both)"
        );
    }
    rfs.sync_dir(d1).unwrap();

    rfs.rename("/d1/cross_a", "/d2/cross_b").unwrap();
    let mut seen_states = [false; 4]; // [neither, old_only, new_only, both]
    for seed in 0..64 {
        let (cr, _) = rfs.crash_fork(seed);
        let old = cr.exists("/d1/cross_a");
        let new = cr.exists("/d2/cross_b");
        let idx = usize::from(old) + 2 * usize::from(new);
        seen_states[idx] = true;
        if old && new {
            assert_eq!(cr.nlink("/d1/cross_a").unwrap(), 2);
            assert_eq!(cr.nlink("/d2/cross_b").unwrap(), 2);
            assert_eq!(
                cr.inode_number("/d1/cross_a").unwrap(),
                cr.inode_number("/d2/cross_b").unwrap()
            );
        }
    }
    assert!(
        seen_states.iter().all(|&s| s),
        "expected all 4 cross-dir rename outcomes, got {seen_states:?}"
    );

    // 3. B4 Regression: create -> pwrite -> close -> unlink without sync_dir, crashed at dir prefix 1!
    let mut b4fs = SimFs::new(cfg.clone(), 403);
    let b4_root = b4fs.open_dir("/").unwrap();
    b4fs.create_dir("/d").unwrap();
    let b4_d = b4fs.open_dir("/d").unwrap();
    b4fs.sync_dir(b4_root).unwrap();
    b4fs.sync_dir(b4_d).unwrap();
    let d_ino = b4fs.inode_number("/d").unwrap();

    let tfd = b4fs.open("/d/t", OpenOpts::read_write_create()).unwrap();
    b4fs.pwrite(tfd, 0, b"resurrected-journal").unwrap();
    b4fs.close(tfd).unwrap();
    b4fs.unlink("/d/t").unwrap();
    assert!(!b4fs.exists("/d/t"));

    let b4_mask = TornSectorMask::new(vec![true], None)
        .with_dir_dentry_prefixes(BTreeMap::from([(d_ino, 1)]));
    let (mut b4_crashed, _) = b4fs.crash_fork_with_mask(0, b4_mask);
    assert!(b4_crashed.exists("/d/t"));
    assert_eq!(b4_crashed.file_len("/d/t").unwrap(), 19);
    assert_eq!(
        b4_crashed.read_file("/d/t").unwrap(),
        b"resurrected-journal"
    );
    let reopened = b4_crashed.open("/d/t", OpenOpts::read_only()).unwrap();
    let mut rbuf = [0u8; 19];
    assert_eq!(b4_crashed.pread(reopened, 0, &mut rbuf).unwrap(), 19);
    assert_eq!(&rbuf, b"resurrected-journal");

    // Once sync_dir("/d") runs, the unlinked inode IS reaped cleanly (quota freed!).
    b4fs.sync_dir(b4_d).unwrap();
    assert_eq!(b4fs.allocated_sectors(), 0);

    // Also test B4 rename-over unsynced destination crashed at prefix 1.
    let dfd = b4fs.open("/d/dst", OpenOpts::read_write_create()).unwrap();
    b4fs.pwrite(dfd, 0, b"old-unsynced").unwrap();
    b4fs.close(dfd).unwrap();
    let nfd = b4fs.open("/d/tmp", OpenOpts::read_write_create()).unwrap();
    b4fs.pwrite(nfd, 0, b"new-unsynced").unwrap();
    b4fs.close(nfd).unwrap();
    b4fs.rename("/d/tmp", "/d/dst").unwrap();
    let b4_ren_mask = TornSectorMask::new(vec![true, true], None)
        .with_dir_dentry_prefixes(BTreeMap::from([(d_ino, 1)]));
    let (b4_ren_cr, _) = b4fs.crash_fork_with_mask(0, b4_ren_mask);
    assert_eq!(b4_ren_cr.read_file("/d/dst").unwrap(), b"old-unsynced");

    // 4. ddmin shrinks a PartialSectorReorder failing trace (including partial_splits & dir_dentry_prefixes).
    let mut dfs = SimFs::new(cfg, 404);
    let droot = dfs.open_dir("/").unwrap();
    for i in 0..5 {
        let nfd = dfs
            .open(&format!("/noise_{i}"), OpenOpts::read_write_create())
            .unwrap();
        dfs.pwrite(nfd, 0, &[0x99; 512]).unwrap();
        dfs.sync_all(nfd).unwrap();
        dfs.close(nfd).unwrap();
    }
    dfs.sync_dir(droot).unwrap();
    let target_fd = dfs.open("/hdr.wal", OpenOpts::read_write_create()).unwrap();
    dfs.pwrite(target_fd, 0, &[0x01; 512]).unwrap();
    dfs.sync_all(target_fd).unwrap();
    dfs.sync_dir(droot).unwrap();
    dfs.pwrite(target_fd, 0, &[0x02; 512]).unwrap();

    // Find a seed with a genuine sub-sector partial tear on /hdr.wal and shrink it!
    let check_not_torn = |cand: &SimFs| -> Result<(), String> {
        let Ok(bytes) = cand.read_file("/hdr.wal") else {
            return Ok(());
        };
        if bytes.len() == 512 && bytes.contains(&0x01) && bytes.contains(&0x02) {
            Err("partial sector tear on /hdr.wal".into())
        } else {
            Ok(())
        }
    };
    let torn_seed = (0..64u64)
        .find(|&s| check_not_torn(&dfs.crash_fork(s).0).is_err())
        .expect("must find partial tear seed");
    let min = shrink_failing_trace(&dfs.trace().with_crash_seed(torn_seed), check_not_torn);
    assert!(min.ops.len() < dfs.trace().records.len());
    assert!(!min.mask.partial_splits().is_empty());
    let re = OpTrace::decode(&min.trace.encode())
        .unwrap()
        .replay()
        .unwrap();
    let (re_post, _) = re.crash_fork_with_mask(min.crash_seed, min.mask.clone());
    assert!(check_not_torn(&re_post).is_err());
}

#[test]
fn legacy_v01_multifile_interleaved_prefix_sectors_only_replay_regression() {
    // 1. Interleaved multi-file writes under PrefixSectorsOnly MUST preserve v0.1 (InodeId, queue) index order!
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 32,
        torn_policy: TornPolicy::PrefixSectorsOnly,
        require_parent_dir_sync: true,
    };
    let mut fs = SimFs::new(cfg, 501);
    let root = fs.open_dir("/").unwrap();
    let f1 = fs.open("/f1.bin", OpenOpts::read_write_create()).unwrap();
    let f2 = fs.open("/f2.bin", OpenOpts::read_write_create()).unwrap();
    fs.pwrite(f1, 0, &[0x10; 1024]).unwrap();
    fs.pwrite(f2, 0, &[0x20; 1024]).unwrap();
    fs.sync_all(f1).unwrap();
    fs.sync_all(f2).unwrap();
    fs.sync_dir(root).unwrap();

    // Interleave in global seq order: f1[0], f2[0], f1[1], f2[1].
    fs.pwrite(f1, 0, &[0xA1; 512]).unwrap();
    fs.pwrite(f2, 0, &[0xB1; 512]).unwrap();
    fs.pwrite(f1, 512, &[0xA2; 512]).unwrap();
    fs.pwrite(f2, 512, &[0xB2; 512]).unwrap();

    // Legacy index order is [f1[0], f1[1], f2[0], f2[1]]. Prefix k=2 lands ALL of f1 and NONE of f2!
    let mask = TornSectorMask::new(vec![true, true, false, false], None);
    let (crashed, receipt) = fs.crash_fork_with_mask(0, mask);
    assert_eq!(receipt.total_dirty_sector_ops, 4);
    let b1 = crashed.read_file("/f1.bin").unwrap();
    let b2 = crashed.read_file("/f2.bin").unwrap();
    assert_eq!(&b1[..512], &[0xA1; 512]);
    assert_eq!(&b1[512..], &[0xA2; 512]);
    assert_eq!(&b2[..512], &[0x20; 512]);
    assert_eq!(&b2[512..], &[0x20; 512]);

    // 2. Legacy v0.1 reaping unchanged: unlink of uncommitted file frees max_sectors capacity immediately!
    let mut rfs = SimFs::new(
        SimConfig {
            sector_size: SectorSize::B512,
            max_sectors: 2,
            torn_policy: TornPolicy::AtomicSectorSubset,
            require_parent_dir_sync: true,
        },
        502,
    );
    let fd1 = rfs.open("/ephem", OpenOpts::read_write_create()).unwrap();
    rfs.pwrite(fd1, 0, &[0xAA; 1024]).unwrap();
    rfs.close(fd1).unwrap();
    rfs.unlink("/ephem").unwrap();
    let fd2 = rfs.open("/next", OpenOpts::read_write_create()).unwrap();
    rfs.pwrite(fd2, 0, &[0xBB; 1024])
        .expect("v0.1 policy must preserve immediate reaping of uncommitted unlinked inode");
}

#[test]
fn fvfs_v1_extended_ops_and_mask_extension_roundtrip_and_f3_bounds() {
    let cfg = SimConfig {
        sector_size: SectorSize::B512,
        max_sectors: 64,
        torn_policy: TornPolicy::PartialSectorReorder,
        require_parent_dir_sync: true,
    };
    let mut fs = SimFs::new(cfg.clone(), 601);
    let root = fs.open_dir("/").unwrap();
    let fd = fs.open("/base", OpenOpts::read_write_create()).unwrap();
    fs.fallocate(fd, FallocateMode::Allocate, 0, 1024).unwrap();
    fs.pwrite(fd, 0, &[0x33; 1024]).unwrap();
    fs.sync_all(fd).unwrap();
    fs.link("/base", "/alias").unwrap();
    fs.sync_dir(root).unwrap();
    fs.ftruncate(fd, 256).unwrap();
    fs.pwrite(fd, 0, &[0x44; 256]).unwrap();

    let mask = TornSectorMask::new(vec![true, true, true, true], None)
        .with_partial_splits(BTreeMap::from([(0, 128), (3, 64)]))
        .with_dir_dentry_prefixes(BTreeMap::from([(1, 2)]));
    let trace = fs.trace().with_crash_mask(99, mask.clone());
    let wire = trace.encode();

    // Verify header policy bits == 3 for PartialSectorReorder.
    let flags = u16::from_le_bytes([wire[6], wire[7]]);
    assert_eq!((flags >> 1) & 0b11, 3);

    let decoded = OpTrace::decode(&wire).expect("decode v0.2 extended FVFS\\x01");
    assert_eq!(decoded, trace);
    assert_eq!(decoded.encode(), wire);
    let re = decoded.replay().expect("replay v0.2 extended trace");
    assert_eq!(re.nlink("/alias").unwrap(), 2);
    assert_eq!(re.read_file("/alias").unwrap(), vec![0x44; 256]);

    // 100% single-byte bit-flip rejection.
    for i in 0..wire.len() {
        let mut flipped = wire.clone();
        flipped[i] ^= 0x01;
        assert_eq!(
            OpTrace::decode(&flipped),
            Err(Error::TraceCorrupt),
            "bit flip at {i} not rejected"
        );
    }

    // Helper to wrap a raw 0x71 crash-mask payload into an otherwise-valid FVFS\x01 trace (512 B sector).
    let wrap_raw_mask = |raw_mask: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"FVFS");
        out.push(0x01);
        out.push(9); // 512 B
        out.extend_from_slice(&(1u16 | (3u16 << 1)).to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // 1 frame (0x71)
        out.push(0x71);
        out.extend_from_slice(&1u32.to_le_bytes()); // has mask
        out.extend_from_slice(&0u64.to_le_bytes()); // crash_seed
        out.extend_from_slice(&(raw_mask.len() as u32).to_le_bytes());
        out.extend_from_slice(&crc32c(raw_mask).to_le_bytes());
        out.extend_from_slice(raw_mask);
        let fcrc = crc32c(&out);
        out.extend_from_slice(&fcrc.to_le_bytes());
        out
    };

    // F3.1: tail_flag == 0x02 with both tables empty must be rejected.
    let mut empty_ext = Vec::new();
    empty_ext.extend_from_slice(&1u32.to_le_bytes()); // bit_len = 1
    empty_ext.push(0x02); // ext flag set, no corrupt_tail
    empty_ext.extend_from_slice(&0u32.to_le_bytes());
    empty_ext.push(0);
    empty_ext.push(0x01); // bit 0 = true
    empty_ext.extend_from_slice(&0u32.to_le_bytes()); // partial_count = 0
    empty_ext.extend_from_slice(&0u32.to_le_bytes()); // dir_count = 0
    assert_eq!(
        OpTrace::decode(&wrap_raw_mask(&empty_ext)),
        Err(Error::TraceCorrupt)
    );

    // F3.2: split == 0 and split == 512 (== sector_size) must be rejected on decode.
    for bad_split in [0u16, 512u16, 4096u16] {
        let mut bad = Vec::new();
        bad.extend_from_slice(&1u32.to_le_bytes());
        bad.push(0x02);
        bad.extend_from_slice(&0u32.to_le_bytes());
        bad.push(0);
        bad.push(0x01);
        bad.extend_from_slice(&1u32.to_le_bytes()); // partial_count = 1
        bad.extend_from_slice(&0u32.to_le_bytes()); // slot = 0
        bad.extend_from_slice(&bad_split.to_le_bytes());
        bad.extend_from_slice(&0u32.to_le_bytes()); // dir_count = 0
        assert_eq!(
            OpTrace::decode(&wrap_raw_mask(&bad)),
            Err(Error::TraceCorrupt),
            "bad split {bad_split} must be rejected"
        );
    }

    // F3.3: huge partial_count exceeding remaining payload must be rejected safely (no OOM).
    let mut huge_tbl = Vec::new();
    huge_tbl.extend_from_slice(&1u32.to_le_bytes());
    huge_tbl.push(0x02);
    huge_tbl.extend_from_slice(&0u32.to_le_bytes());
    huge_tbl.push(0);
    huge_tbl.push(0x01);
    huge_tbl.extend_from_slice(&u32::MAX.to_le_bytes()); // impossible partial_count
    assert_eq!(
        OpTrace::decode(&wrap_raw_mask(&huge_tbl)),
        Err(Error::TraceCorrupt)
    );

    // F3.4: non-ascending duplicate slot key rejected.
    let mut dup_key = Vec::new();
    dup_key.extend_from_slice(&2u32.to_le_bytes());
    dup_key.push(0x02);
    dup_key.extend_from_slice(&0u32.to_le_bytes());
    dup_key.push(0);
    dup_key.push(0x03);
    dup_key.extend_from_slice(&2u32.to_le_bytes());
    dup_key.extend_from_slice(&1u32.to_le_bytes());
    dup_key.extend_from_slice(&64u16.to_le_bytes());
    dup_key.extend_from_slice(&0u32.to_le_bytes()); // out-of-order!
    dup_key.extend_from_slice(&64u16.to_le_bytes());
    dup_key.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        OpTrace::decode(&wrap_raw_mask(&dup_key)),
        Err(Error::TraceCorrupt)
    );

    // Verify v0.1 trace without mask extensions has exact legacy OpRecord wire compatibility.
    let plain = OpTrace::new(
        SimConfig::default(),
        1,
        vec![OpRecord {
            kind: OpKind::CreateDir {
                path: "/p".into(),
                all: false,
            },
            expected_ok: true,
        }],
    )
    .with_crash_mask(5, TornSectorMask::new(vec![true, false], None));
    assert_eq!(OpTrace::decode(&plain.encode()).unwrap(), plain);
}
