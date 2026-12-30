# faultvfs-rs

**Deterministic power-cut virtual filesystem, monotonic clock, and Zeller `ddmin` crash-trace minimizer for Rust storage engines.**

`faultvfs` (`v0.2.0`, `#![forbid(unsafe_code)]`, `0` mandatory runtime dependencies, MSRV `1.85`) models the gap between a live POSIX page cache and a physical `512 B` / `4096 B` block device across sudden power loss. Storage writers run deterministic workloads in memory, fork post-crash disk images at **1.28M cuts/s** wall (**322.6k** full WAL recoveries/CPU-s) on one CPU thread — and **3.351M cuts/s** across 4 workers via `std::thread::scope` — without mutating live pre-crash state, serialize self-contained `FVFS\x01` binary traces and `.ftrace.jsonl` (`ftrace.v1`) logs with Castagnoli CRC-32C integrity, and minimize failing traces with Zeller's `ddmin`. In the timed Criterion benchmark, `ddmin` shrinks a `571`-op unsynced-rename trace to `3` ops (`0` dirty-sector mask bits) in **`1.89 ms`**. In the untimed `ZeroTerminatedWal` trophy workload, it shrinks a `19`-op torn-write trace to `5` ops and `1` dirty-sector mask bit (while `NaiveRenameKv` shrinks `30` ops to `3` ops).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/faultvfs-plate-dark.svg">
  <img src="assets/faultvfs-plate.svg" alt="faultvfs-rs architecture diagram and measured 100,000-power-cut benchmark plate" width="100%">
</picture>

---

## Why `SIGKILL` Tests Miss Power-Cut Corruption

Killing a test process with `SIGKILL` leaves the host kernel's page cache and dentry cache intact: the OS flushes dirty buffers cleanly in the background, hiding missing `fsync` and `sync_dir` calls. Real power loss drops volatile page cache, reorders un-flushed NVMe/block sectors across `512 B` sub-page boundaries inside `4 KiB` writes, tears sub-sector byte prefixes under voltage droop, and rolls back or partially applies un-synced directory `create`/`link`/`rename`/`unlink` entries.

`faultvfs` separates every inode into two explicit layers:

1. **Volatile Live State (`SimFs`):** Serves POSIX `open`, `pread`, `pwrite`, `set_len`, `ftruncate`, `fallocate` (`FallocateMode::Allocate` and `KeepSize`), `link`, `rename`, `unlink`, `open_dir`, `nlink`, `inode_number`, and sparse zero-holes with read-your-own-writes semantics, while snapshotting full `512 B` or `4096 B` cached sectors, coalesced preallocation extents (`O(1)` dirty ops and `O(1)` memory), and ordered per-directory `DirtyDentryOp` queues.
2. **Committed Disk State (`BlockDisk`):** Advances only on explicit durability barriers:
   - `sync_data(fd)`: Flushes dirty file blocks and preallocated extents while intentionally gating extended/shrunk inode size metadata until `sync_all` (modeling lazy-metadata filesystems; append-heavy logs that do not preallocate must either call `fallocate(Allocate)` + `sync_all` or `sync_all` on append).
   - `sync_all(fd)`: Persists all dirty sectors, preallocated extents, and inode byte length (`0` false-positive loss across any subsequent crash seed; on scheduled `EIO`, returns `Err` and leaves pages uncommitted in the volatile queue).
   - `sync_dir(dir)`: Commits `create`, `link`, `rename`, and `unlink` directory entries and reaps unlinked inodes once unreachable from committed directories (and pending dentry queues under `PartialSectorReorder`).
3. **Four Deterministic Crash Policies (`TornPolicy`):**
   - `AtomicSectorSubset`, `PrefixSectorsOnly`, `CorruptFinalTornSector(u8)` — preserve exact legacy `(InodeId, per-file queue)` crash-mask index order and reaping for 100% backwards-compatible replay of existing `FVFS\x01` traces.
   - `PartialSectorReorder` — mask-resident cross-file out-of-order writeback over global `seq`-ordered slots, sub-sector byte-prefix partial tears (`1 <= split < sector_size`), per-directory partial dentry prefixes, per-inode metadata size barriers, and atomic same-directory `rename`.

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

### Parallel Campaigns, `.ftrace.jsonl` Replay, and Coverage Metrics (`v0.2.0`)

```rust
use faultvfs::{
    replay_ftrace_jsonl, FallocateMode, OpenOpts, ParallelConfig, SectorSize, SimConfig, SimFs,
    SimRunner, TornPolicy,
};

let cfg = SimConfig {
    sector_size: SectorSize::B512,
    max_sectors: 256,
    torn_policy: TornPolicy::PartialSectorReorder,
    require_parent_dir_sync: true,
};
let runner = SimRunner::new(cfg);
let pcfg = ParallelConfig::default().with_workers(2).with_chunk_size(4);

let (res, summary) = runner.run_campaign_with_config(
    16,
    pcfg,
    |fs: &mut SimFs, seed: u64| {
        let fd = fs.open("/seg.tmp", OpenOpts::read_write_create())?;
        fs.fallocate(fd, FallocateMode::Allocate, 0, 512)?;
        fs.pwrite(fd, 0, format!("tx-{seed}").as_bytes())?;
        fs.sync_all(fd)?;
        fs.close(fd)?;
        fs.rename("/seg.tmp", "/seg.db")?; // Bug: missing sync_dir("/")!
        Ok(())
    },
    |crashed: &SimFs| {
        if crashed.exists("/seg.db") {
            Ok(())
        } else {
            Err("lost /seg.db".into())
        }
    },
);

let failure = res.expect_err("campaign catches missing sync_dir");
assert!(summary.seeds_explored >= 1);
assert!(summary.to_deterministic_json().contains("\"missing_dir_sync\""));

// Export minimized failure to canonical ftrace.v1 JSONL and replay deterministically.
let jsonl = failure.minimized.to_ftrace_jsonl()?;
let outcome = replay_ftrace_jsonl(&jsonl)?;
assert!(!outcome.post_crash.exists("/seg.db"));
assert_eq!(outcome.state_hash, replay_ftrace_jsonl(&jsonl)?.state_hash);
# Ok::<(), faultvfs::Error>(())
```

---

## Storage Trophy Case & Measured Performance

Recorded on an **AMD Ryzen 7 9700X (16 hardware threads)**, `rustc 1.100.1`, Criterion `n = 100` samples, 95% CI; **GPU: not measured**:

| Workload / Benchmark | Configuration | Seeds / Ops | Minimized Trace | Measured Result |
|---|---|---:|---|---|
| **`NaiveRenameKv`** | Fast-path `sync_all(tmp) + rename` skipping `sync_dir` (`1`-in-`5` commits) | `2` (`< 50`) | `30 -> 3` ops (`Open`, `Pwrite`, `Rename`) | Caught missing parent `sync_dir` dentry rollback |
| **`ZeroTerminatedWal`** | Pre-allocated zero-extended WAL without frame checksum | `32` (`< 200`) | `19 -> 5` ops (`1` mask bit) | Caught silent zero-hole / out-of-order sector tear |
| **`WalCheckpointEngine`** | Multi-file WAL + CRC-32C checkpoint + atomic `MANIFEST` swap (`tests/wal_checkpoint_manifest.rs`) | `2,000` cuts | `<= 5` ops (missing `sync_dir`); `<= 8` ops (unsynced ckpt) | Caught both bugs + `0` violations across all `4` policies |
| **`HardenedCrcWal`** | Sector-aligned `CRC-32C` + length + `sync_all` + `sync_dir` (`100` workloads x `1,000` seeds, 1 thread) | `100,000` | `0` failures | **`0` violations in `0.310 s` CPU / `0.318 s` wall** (`322,581` cuts/CPU-s; `314,465` cuts/wall-s) |
| **`crash_fork` kernel** | Criterion `n = 100` samples (`512 B` sectors, 1 thread, wall-clock) | `1,000` / iter | — | **`781.21 us`** (`95% CI [757.64, 805.79] us`, **`1.280M` cuts/s** wall / **`1.28M/s`**) |
| **`ddmin` trace shrink** | Criterion `n = 100` samples (`571` ops -> `3` ops, per-`Pwrite` rollback) | `571` ops | `3` ops (`0` mask bits, `100%` replay-valid) | **`1.8872 ms`** (`1.89 ms`, `95% CI [1.8469, 1.9274] ms`) |
| **`parallel_sweep` (1 worker)** | Criterion `n = 100` samples (`4,096` read-only cuts, `chunk_size = 64`) | `4,096` / iter | — | **`2.5228 ms`** (`95% CI [2.4460, 2.5997] ms`, **`1.624M` cuts/s** wall) |
| **`parallel_sweep` (4 workers)** | Criterion `n = 100` samples (`4,096` read-only cuts, `std::thread::scope`) | `4,096` / iter | — | **`1.2224 ms`** (`95% CI [1.1884, 1.2601] ms`, **`3.351M` cuts/s** wall) |
| **`ftrace_jsonl` round-trip** | Criterion `n = 100` samples (encode + CRC-verify + exact replay of minimized trace) | `3` ops / iter | — | **`21.433 us`** (`95% CI [21.063, 21.854] us`) |
| **`PartialSectorReorder` kernel** | Criterion `n = 100` samples (cross-file + sub-sector tear + dentry prefix, 1 thread) | `1,000` / iter | — | **`2.2142 ms`** (`95% CI [2.1034, 2.3244] ms`, **`451.64k` cuts/s** wall) |

---

## Verification & Replay CLI

```bash
./scripts/verify.sh && ./scripts/security.sh
```

- `./scripts/verify.sh` runs strictly `--offline --locked`: `cargo fmt --all -- --check`, MSRV `1.85.0` checks (printing an explicit `SKIP` if `1.85.0` is not installed, or failing closed with `MSRV_CHECK=1`), `clippy -D warnings`, `cargo test --all-targets`, and `cargo test --doc` under **both** `--no-default-features` and `--all-features`, the release `trophy_case` 100,000-power-cut suite, `cargo build --bin faultvfs-replay --no-default-features`, and `cargo bench --no-run`.
- `./scripts/security.sh` runs SHA-256-pinned `gitleaks git`, `gitleaks dir`, `cargo-audit`, and `cargo-deny check advisories bans licenses sources`.

Reproduce the benchmarks from a clean checkout:

```bash
cargo test --test trophy_case --release --offline --locked -- --nocapture
cargo bench --bench power_cuts --offline --locked
```

### Standalone `faultvfs-replay` CLI (`#![forbid(unsafe_code)]`, zero third-party crates)

```bash
faultvfs-replay <path.ftrace.jsonl> [--json] [--expect-hash <hex>] [--verify-runs <N>] [--max-virtual-bytes <u64>]
```

- Exit `0`: Deterministic replay succeeded (matching `--expect-hash` and all `--verify-runs` runs).
- Exit `2`: Invalid CLI arguments.
- Exit `3`: File I/O error or corrupt/oversized trace (`Io`, `TraceCorrupt`, `UnsupportedVersion`, `RecordLimitExceeded`).
- Exit `4`: Replay divergence (`ReplayFailed`), virtual-byte limit exceeded (default `64 GiB`; pass `--max-virtual-bytes 0` for unlimited extent replay), nondeterministic hash across `--verify-runs`, or `--expect-hash` mismatch.

---

## Trace Formats (`FVFS\x01` Binary & `.ftrace.jsonl` `ftrace.v1`)

### 1. `FVFS\x01` Binary Crash-Trace Format

Every `SimFs` and `MinimizedFailure` exports deterministic little-endian `FVFS\x01` traces (`SimFs::export_trace_bytes` / `OpTrace::encode` / `OpTrace::decode`) guarded by per-frame and whole-file Castagnoli CRC-32C (`0x82F63B78` reflected polynomial):

| Byte Offset | Type | Field | Invariant |
|---|---|---|---|
| `0..4` | `[u8; 4]` | `magic` | ASCII `b"FVFS"` (`0x53465646` LE) |
| `4` | `u8` | `version` | `0x01` (unknown major versions return `Err(UnsupportedVersion)`) |
| `5` | `u8` | `sector_shift` | `9` (`512 B`) or `12` (`4096 B`) |
| `6..8` | `u16` | `flags` | Bit `0`: `require_parent_dir_sync`, Bits `1..3`: `TornPolicy` (`0..=3`), Bits `3..16`: `0` |
| `8..16` | `u64` | `root_seed` | Deterministic `SplitMix64` root seed |
| `16..20` | `u32` | `record_count` | Total frames, capped at `16,777,216` on encode and untrusted decode |
| `20..N` | `[OpFrame]` | `records` | `[op_tag: u8, fd_or_dir: u32, off: u64, len: u32, payload_crc32c: u32, payload]` (bit `7` carries `expected_ok`; tags `0x01..=0x0F` plus v0.2 tags `0x10` `Link`, `0x11` `Fallocate`, `0x12` `Ftruncate`; metadata tags `0x70`/`0x71` with optional `tail_flag` bit `0x02` for `partial_splits` and `dir_dentry_prefixes`) |
| `N..N+4` | `u32` | `file_crc32c` | Castagnoli CRC-32C over bytes `0..N` |

### 2. `.ftrace.jsonl` (`ftrace.v1`) Human-Readable Deterministic JSONL Format

- Canonical `\n`-terminated UTF-8 JSON lines with fixed key order, lossless decimal-string `u64` seeds/offsets/inodes, lowercase hex `Pwrite` payloads with per-op `data_crc32c`, optional `crash_mask` (carrying `partial_splits` and `dir_dentry_prefixes`) and `minimized_meta` lines, and a trailing `footer` line verifying `line_count` and `body_crc32c`.
- Bounded streaming I/O enforces `MAX_FTRACE_LINE_BYTES` (`32 MiB`) and `MAX_FTRACE_FILE_BYTES` (`256 MiB`) prior to heap allocation, plus replay-time `ReplayLimits` (`64 GiB` default virtual-capacity cap).
- Canonical `SimFs::state_hash()` computes a deterministic 64-bit digest over sorted paths and canonical inode ordinals (`0, 1, 2, ...`), invariant to raw `InodeId` numbering and collision-free across hard-link topologies.

Optional `serde` serialization on `OpTrace`, `MinimizedFailure`, `FaultSchedule`, `FtraceDocument`, `ParallelConfig`, and `CrashCampaignSummary` is available behind `--features serde`.

---

## Breaking Changes (0.1 -> 0.2)

- **Enum variant additions:** `TornPolicy` adds `PartialSectorReorder`; `OpKind` adds `Link`, `Fallocate`, and `Ftruncate`; `Error` adds `Io(String)`. Exhaustive `match` arms in downstream crates will need to handle these new variants.
- **Backwards compatibility preserved:** `SimConfig` struct literals are unchanged (`0` new fields); all three v0.1 `TornPolicy` variants retain exact legacy `(InodeId, queue)` crash-mask index order and reaping; v0.1 `FVFS\x01` traces and `serde` payloads deserialize and replay identically.

---

## Scope & Limitations

- **Single-node block/dentry crash model:** Models POSIX page-cache volatility, `512 B`/`4096 B` full-sector atomicity, sub-sector partial tears, ordered metadata size barriers, coalesced extent preallocation, `ENOSPC`/`EIO` schedules, and directory `fsync` barriers; it does not emulate kernel-internal ext4/XFS journal bugs, `mmap` page-fault writeback, or networked filesystems.
- **Cross-directory `rename` under `PartialSectorReorder`:** Same-directory `rename` executes as one atomic dentry op (either old or new name survives), whereas cross-directory `rename` decomposes into independent source-unlink and destination-create ops. A power cut where only the source directory flushes can yield a **model-only outcome** where neither name survives — stricter than journaling filesystems that commit cross-directory renames in one transaction.
- **Heuristic violation classification:** `WriteBarrierViolationClass::classify` is a deterministic receipt-based heuristic that tags write-barrier anomalies observable from `CrashReceipt` counters and mask shape; it does not claim formal causal root-cause proof.
- **Open-FD path matching across `rename` and `unlink`:** Path-targeted `FaultRule` entries (`Eio`, `TornSector`) match the current live canonical path of an open `FileId`: renaming `from -> to` updates open descriptors on the moved inode to `to`, while open descriptors on a replaced destination inode or an unlinked path (even when other hard links keep `nlink > 0`) become anonymous handles that no longer match the old path.
- **Deterministic execution & host-clock isolation:** `SimFs` and `SimClock` perform `0` host clock syscalls; parallel `SimRunner` explorers use `std::thread::scope` with CAS chunking and a lowest-failing-seed watermark so results and `CrashCampaignSummary::to_deterministic_json()` are identical across worker counts. `Instant::now()` is read strictly inside `SimRunner` campaign timing wrappers.

## License

The `faultvfs` Rust crate (`src/`, `tests/`, `benches/`, `scripts/`) is licensed under the **MIT License** — Copyright (c) 2026 Paul E. Bergeron (see [`LICENSE`](LICENSE)).

The architecture plates in `assets/faultvfs-plate.svg` and `assets/faultvfs-plate-dark.svg` embed WOFF2 fonts licensed under the **SIL Open Font License 1.1 (SIL OFL 1.1)**; full copyright notices, Reserved Font Name statements, and license text are included in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and inside each SVG's `<metadata id="font-license">` element.
