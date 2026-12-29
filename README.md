# faultvfs-rs

**Deterministic power-cut virtual filesystem, monotonic clock, and Zeller `ddmin` crash-trace minimizer for Rust storage engines.**

`faultvfs` (`v0.1.0`, `#![forbid(unsafe_code)]`, `0` mandatory runtime dependencies, MSRV `1.85`) models the gap between a live POSIX page cache and a physical `512 B` / `4096 B` block device across sudden power loss. Storage writers run deterministic workloads in memory, fork post-crash disk images at **1.49M cuts/s** wall (**370.4k** full WAL recoveries/CPU-s) on one CPU thread without mutating live pre-crash state, serialize self-contained `FVFS\x01` traces with Castagnoli CRC-32C integrity, and minimize failing traces with Zeller's `ddmin`. In the timed Criterion benchmark, `ddmin` shrinks a `571`-op unsynced-rename trace to `3` ops (`0` dirty-sector mask bits) in **`1.25 ms`**. In the untimed `ZeroTerminatedWal` trophy workload, it shrinks a `19`-op torn-write trace to `5` ops and `1` dirty-sector mask bit (while `NaiveRenameKv` shrinks `30` ops to `3` ops).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/faultvfs-plate-dark.svg">
  <img src="assets/faultvfs-plate.svg" alt="faultvfs-rs architecture diagram and measured 100,000-power-cut benchmark plate" width="100%">
</picture>

---

## Why `SIGKILL` Tests Miss Power-Cut Corruption

Killing a test process with `SIGKILL` leaves the host kernel's page cache and dentry cache intact: the OS flushes dirty buffers cleanly in the background, hiding missing `fsync` and `sync_dir` calls. Real power loss drops volatile page cache, reorders un-flushed NVMe/block sectors across `512 B` sub-page boundaries inside `4 KiB` writes, corrupts shared sectors under the write head on voltage droop, and rolls back un-synced directory `rename`/`create` entries.

`faultvfs` separates every inode into two explicit layers:

1. **Volatile Live State (`SimFs`):** Serves POSIX `open`, `pread`, `pwrite`, `set_len`, `rename`, `unlink`, `open_dir`, and sparse zero-holes with read-your-own-writes semantics, while snapshotting full `512 B` or `4096 B` cached sectors into `DirtyWriteQueue` and namespace edits into `UnflushedDentries`.
2. **Committed Disk State (`BlockDisk`):** Advances only on explicit durability barriers:
   - `sync_data(fd)`: Flushes dirty file blocks while intentionally gating extended/shrunk inode size metadata until `sync_all` (modeling lazy-metadata filesystems; append-heavy logs that do not preallocate must either preallocate + checksum frames or call `sync_all`).
   - `sync_all(fd)`: Persists all dirty sectors and inode byte length (`0` false-positive loss across any subsequent crash seed; on scheduled `EIO`, returns `Err` and leaves pages uncommitted in the volatile queue).
   - `sync_dir(dir)`: Commits `create`, `rename`, and `unlink` directory entries and reaps unlinked inodes once unreachable from committed directories.

---

## Quick Start

```rust
use faultvfs::{
    shrink_failing_trace, OpenOpts, SectorSize, SimConfig, SimFs, TornPolicy,
};

let cfg = SimConfig {
    sector_size: SectorSize::B512,
    max_sectors: 512,
    torn_policy: TornPolicy::AtomicSectorSubset,
    require_parent_dir_sync: true,
};

let mut fs = SimFs::new(cfg, 0x2026);
let fd = fs.open("/kv.tmp", OpenOpts::read_write_create())?;
fs.pwrite(fd, 0, b"committed-v2")?;
fs.sync_all(fd)?;
fs.close(fd)?;
fs.rename("/kv.tmp", "/kv.db")?; // Bug: missing sync_dir("/")!

// Fork a post-power-cut filesystem without mutating live `fs`.
let (crashed, receipt) = fs.crash_fork(7);
assert!(receipt.reverted_dentries > 0);
assert!(!crashed.exists("/kv.db"));

// Minimize the recorded trace + crash mask with Zeller's ddmin.
let trace = fs.trace().with_crash_seed(7);
let min = shrink_failing_trace(&trace, |post| {
    if post.read_file("/kv.db").ok().as_deref() == Some(b"committed-v2") {
        Ok(())
    } else {
        Err("lost acknowledged rename".into())
    }
});
assert!(min.ops.len() <= 5);
# Ok::<(), std::io::Error>(())
```

---

## Storage Trophy Case & Measured Performance

Recorded on a single CPU thread (AMD Ryzen 7 9700X, 16-thread Linux host under load avg `7.38 -> 7.52`, `rustc 1.100.1`; GPU: not measured):

| Workload / Benchmark | Configuration | Seeds Tested | Minimized Trace | Measured Result |
|---|---|---:|---|---|
| **`NaiveRenameKv`** | Fast-path `sync_all(tmp) + rename` skipping `sync_dir` (`1`-in-`5` commits) | `2` (`< 50`) | `30 -> 3` ops (`Open`, `Pwrite`, `Rename`) | Caught missing parent `sync_dir` dentry rollback |
| **`ZeroTerminatedWal`** | Pre-allocated zero-extended WAL without frame checksum | `32` (`< 200`) | `19 -> 5` ops (`1` mask bit) | Caught silent zero-hole / out-of-order sector tear |
| **`HardenedCrcWal`** | Sector-aligned `CRC-32C` + length + `sync_all` + `sync_dir` (`100` workloads x `1,000` seeds) | `100,000` | `0` failures | **`0` violations in `0.270 s` CPU / `0.269 s` wall** (`370,370` cuts/CPU-s; `371,747` cuts/wall-s) |
| **`crash_fork` kernel** | Criterion `n = 100` samples (`10,000` iters, `512 B` sectors, wall-clock) | `1,000` / iter | — | **`672.63 us`** (`95% CI [663.13, 684.33] us`, **`1.487M` cuts/s** wall) |
| **`ddmin` trace shrink** | Criterion `n = 100` samples (`571` ops -> `3` ops, per-`Pwrite` rollback) | `571` ops | `3` ops (`0` mask bits, `100%` replay-valid) | **`1.2517 ms`** (`1.25 ms`, `95% CI [1.2125, 1.2999] ms`) |

## Verification

```bash
./scripts/verify.sh && ./scripts/security.sh
```

- `./scripts/verify.sh` runs `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features --locked -- -D warnings`, `cargo test --all-targets --all-features --locked`, doc tests, and the release `trophy_case` 100,000-power-cut suite.
- `./scripts/security.sh` installs SHA-256-pinned scanners and runs `gitleaks git`, `gitleaks dir`, `cargo-audit`, and `cargo-deny check advisories bans licenses sources`.

Reproduce the benchmarks from a clean checkout:

```bash
cargo test --test trophy_case --release --locked -- --nocapture
cargo bench --bench power_cuts --locked
```

---

## `FVFS\x01` Binary Crash-Trace Format

Every `SimFs` and `MinimizedFailure` exports deterministic little-endian `FVFS\x01` traces (`SimFs::export_trace_bytes` / `OpTrace::encode` / `OpTrace::decode`) guarded by per-frame and whole-file Castagnoli CRC-32C (`0x82F63B78` reflected polynomial):

| Byte Offset | Type | Field | Invariant |
|---|---|---|---|
| `0..4` | `[u8; 4]` | `magic` | ASCII `b"FVFS"` (`0x53465646` LE) |
| `4` | `u8` | `version` | `0x01` (unknown major versions return `Err(UnsupportedVersion)`) |
| `5` | `u8` | `sector_shift` | `9` (`512 B`) or `12` (`4096 B`) |
| `6..8` | `u16` | `flags` | Bit `0`: `require_parent_dir_sync`, Bits `1..3`: `TornPolicy` (`0..=2`), Bits `3..16`: `0` |
| `8..16` | `u64` | `root_seed` | Deterministic `SplitMix64` root seed |
| `16..20` | `u32` | `record_count` | Total frames, capped at `16,777,216` on encode and untrusted decode |
| `20..N` | `[OpFrame]` | `records` | `[op_tag: u8, fd_or_dir: u32, off: u64, len: u32, payload_crc32c: u32, payload]` (bit `7` of `op_tag` carries `expected_ok`; tags `0x70`/`0x71` preserve `max_sectors`, XOR tear mask, `crash_seed`, and `TornSectorMask`; tag `0x0F` records inline `crash_fork` recovery steps) |
| `N..N+4` | `u32` | `file_crc32c` | Castagnoli CRC-32C over bytes `0..N` |

Optional `serde` serialization on `OpTrace`, `MinimizedFailure`, and `FaultSchedule` is available behind `--features serde`.

---

## Scope & Limitations

- **Single-node block/dentry crash model:** Models POSIX page-cache volatility, `512 B`/`4096 B` full-sector atomicity and shared-sector tail tears, ordered metadata size barriers, `ENOSPC`/`EIO` schedules, and directory `fsync` barriers; it does not emulate kernel-internal ext4/XFS journal bugs, `mmap` page-fault writeback, or networked filesystems.
- **Open-FD path matching across `rename` and `unlink`:** Path-targeted `FaultRule` entries (`Eio`, `TornSector`) match the current live canonical path of an open `FileId`: renaming `from -> to` updates open descriptors on the moved inode to `to`, while open descriptors on a replaced destination inode or an `unlink`ed `nlink == 0` inode become anonymous handles that no longer match path rules.
- **Deterministic single-thread execution:** `SimFs` executes operations sequentially against an atomic `SimClock` (`0` host clock syscalls; manual `clock().advance_ns()` deltas are recorded in `OpTrace`) so every seed and `FVFS\x01` byte stream replays identically across Linux and macOS.

## License

The `faultvfs` Rust crate (`src/`, `tests/`, `benches/`, `scripts/`) is licensed under the **MIT License** — Copyright (c) 2026 Paul E. Bergeron (see [`LICENSE`](LICENSE)).

The architecture plates in `assets/faultvfs-plate.svg` and `assets/faultvfs-plate-dark.svg` embed WOFF2 fonts licensed under the **SIL Open Font License 1.1 (SIL OFL 1.1)**; full copyright notices, Reserved Font Name statements, and license text are included in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and inside each SVG's `<metadata id="font-license">` element.
