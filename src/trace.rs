use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use crate::fault::{FaultRule, FaultSchedule};
use crate::ftrace::FtraceDocument;
use crate::geometry::{SectorSize, TornPolicy, TornSectorMask};
use crate::{DirId, FallocateMode, FileId, OpenOpts, SimConfig, SimFs};

/// Maximum `record_count` accepted on untrusted `FVFS\x01` binary trace decode.
pub const MAX_TRACE_RECORDS: u32 = 16_777_216;

const FVFS_MAGIC: &[u8; 4] = b"FVFS";
const FVFS_VERSION: u8 = 0x01;
const DEFAULT_DECODE_MAX_SECTORS: u32 = 65_536;

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

/// Computes Castagnoli CRC-32C (`0x1EDC6F41` / reflected `0x82F63B78`) with zero external deps.
#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_append(0, data)
}

/// Incrementally updates a finalized Castagnoli CRC-32C digest with `data` (zero allocations).
#[inline]
pub fn crc32c_append(prev_crc: u32, data: &[u8]) -> u32 {
    let mut crc = !prev_crc;
    for &b in data {
        let idx = ((crc as u8) ^ b) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

/// Crate-level trace decode and replay error type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// CRC-32C mismatch, invalid `FVFS` magic, truncated frame, or malformed header/flags.
    TraceCorrupt,
    /// Unknown major `FVFS` wire format version.
    UnsupportedVersion(u8),
    /// `record_count` exceeds [`MAX_TRACE_RECORDS`] (`16,777,216`).
    RecordLimitExceeded(u32),
    /// Recorded operation violated expected outcome during replay.
    ReplayFailed(String),
    /// Host file I/O failure while reading or writing a trace file.
    Io(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TraceCorrupt => write!(f, "FVFS trace corrupt or failed CRC-32C check"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported FVFS version {v:#04x}"),
            Self::RecordLimitExceeded(n) => {
                write!(f, "FVFS record_count {n} exceeds limit {MAX_TRACE_RECORDS}")
            }
            Self::ReplayFailed(msg) => write!(f, "FVFS trace replay failed: {msg}"),
            Self::Io(msg) => write!(f, "FVFS trace I/O error: {msg}"),
        }
    }
}

impl std::error::Error for Error {}

/// Single deterministic VFS operation recorded in an [`OpTrace`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum OpKind {
    CreateDir {
        path: String,
        all: bool,
    },
    Open {
        fd: FileId,
        path: String,
        opts: OpenOpts,
    },
    OpenDir {
        dir: DirId,
        path: String,
    },
    Close {
        fd: FileId,
    },
    CloseDir {
        dir: DirId,
    },
    Pwrite {
        fd: FileId,
        offset: u64,
        data: Vec<u8>,
    },
    SetLen {
        fd: FileId,
        size: u64,
    },
    SyncData {
        fd: FileId,
    },
    SyncAll {
        fd: FileId,
    },
    SyncDir {
        dir: DirId,
    },
    Rename {
        from: String,
        to: String,
    },
    Unlink {
        path: String,
    },
    AdvanceClock {
        delta_ns: u64,
    },
    SetSchedule {
        schedule: FaultSchedule,
    },
    Crash {
        crash_seed: u64,
        mask: TornSectorMask,
    },
    Link {
        src: String,
        dst: String,
    },
    Fallocate {
        fd: FileId,
        mode: FallocateMode,
        offset: u64,
        len: u64,
    },
    Ftruncate {
        fd: FileId,
        size: u64,
    },
}

/// Recorded operation paired with whether it succeeded in the original execution.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OpRecord {
    pub kind: OpKind,
    pub expected_ok: bool,
}

/// Deterministic crash trace with `FVFS\x01` binary codec and replay support.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OpTrace {
    pub config: SimConfig,
    pub root_seed: u64,
    pub records: Vec<OpRecord>,
    pub crash_seed: u64,
    pub crash_mask: Option<TornSectorMask>,
}

impl OpTrace {
    pub fn new(config: SimConfig, root_seed: u64, records: Vec<OpRecord>) -> Self {
        Self {
            config,
            root_seed,
            records,
            crash_seed: 0,
            crash_mask: None,
        }
    }

    /// Attaches a deterministic `crash_seed` (for [`crate::shrink_failing_trace`]).
    pub fn with_crash_seed(mut self, crash_seed: u64) -> Self {
        self.crash_seed = crash_seed;
        self.crash_mask = None;
        self
    }

    /// Attaches an explicit [`TornSectorMask`] override.
    pub fn with_crash_mask(mut self, crash_seed: u64, mask: TornSectorMask) -> Self {
        self.crash_seed = crash_seed;
        self.crash_mask = Some(mask);
        self
    }

    /// Encodes this trace into the deterministic little-endian `FVFS\x01` binary wire format.
    pub fn encode(&self) -> Vec<u8> {
        self.try_encode()
            .expect("OpTrace exceeds FVFS\\x01 frame or payload u32 bounds")
    }

    /// Fallible `FVFS\x01` encoder enforcing `MAX_TRACE_RECORDS` and `u32` payload bounds.
    pub fn try_encode(&self) -> Result<Vec<u8>, Error> {
        let need_cfg_meta = self.config.max_sectors != DEFAULT_DECODE_MAX_SECTORS
            || matches!(
                self.config.torn_policy,
                TornPolicy::CorruptFinalTornSector(_)
            );
        let need_crash_meta = self.crash_seed != 0 || self.crash_mask.is_some();
        let total_frames = self
            .records
            .len()
            .saturating_add(usize::from(need_cfg_meta))
            .saturating_add(usize::from(need_crash_meta));
        if total_frames > MAX_TRACE_RECORDS as usize {
            return Err(Error::RecordLimitExceeded(
                total_frames.min(u32::MAX as usize) as u32,
            ));
        }

        let mut out = Vec::with_capacity(24 + total_frames * 32);
        out.extend_from_slice(FVFS_MAGIC);
        out.push(FVFS_VERSION);
        out.push(self.config.sector_size.shift());
        out.extend_from_slice(&encode_flags(&self.config).to_le_bytes());
        out.extend_from_slice(&self.root_seed.to_le_bytes());
        out.extend_from_slice(&(total_frames as u32).to_le_bytes());

        if need_cfg_meta {
            let xor = match self.config.torn_policy {
                TornPolicy::CorruptFinalTornSector(m) => m as u64,
                _ => 0,
            };
            write_raw_frame(&mut out, 0x70, self.config.max_sectors, xor, &[])?;
        }
        for rec in &self.records {
            encode_frame(&mut out, rec, self.config.sector_size)?;
        }
        if need_crash_meta {
            let pay = match &self.crash_mask {
                Some(m) => encode_mask(m, self.config.sector_size)?,
                None => Vec::new(),
            };
            write_raw_frame(
                &mut out,
                0x71,
                u32::from(self.crash_mask.is_some()),
                self.crash_seed,
                &pay,
            )?;
        }
        let file_crc = crc32c(&out);
        out.extend_from_slice(&file_crc.to_le_bytes());
        Ok(out)
    }

    /// Decodes and CRC-32C-verifies an untrusted `FVFS\x01` byte slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < 24 {
            return Err(Error::TraceCorrupt);
        }
        let body = &bytes[..bytes.len() - 4];
        let trailer_crc = u32::from_le_bytes(
            bytes[bytes.len() - 4..]
                .try_into()
                .map_err(|_| Error::TraceCorrupt)?,
        );
        if crc32c(body) != trailer_crc {
            return Err(Error::TraceCorrupt);
        }
        if &body[0..4] != FVFS_MAGIC {
            return Err(Error::TraceCorrupt);
        }
        let version = body[4];
        if version != FVFS_VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let sector_size = SectorSize::from_shift(body[5]).ok_or(Error::TraceCorrupt)?;
        let flags = u16::from_le_bytes([body[6], body[7]]);
        let (require_parent_dir_sync, mut torn_policy) = decode_flags(flags)?;
        let root_seed = u64::from_le_bytes(body[8..16].try_into().unwrap());
        let record_count = u32::from_le_bytes(body[16..20].try_into().unwrap());
        if record_count > MAX_TRACE_RECORDS {
            return Err(Error::RecordLimitExceeded(record_count));
        }

        let rem = body.len() - 20;
        let mut records = Vec::with_capacity((record_count as usize).min(rem / 21));
        let mut max_sectors = DEFAULT_DECODE_MAX_SECTORS;
        let mut crash_seed = 0u64;
        let mut crash_mask = None;
        let mut saw_cfg_meta = false;
        let mut saw_crash_meta = false;
        let mut cur = 20usize;
        for _ in 0..record_count {
            if body.len().saturating_sub(cur) < 21 {
                return Err(Error::TraceCorrupt);
            }
            let op_tag = body[cur];
            let raw_fd = u32::from_le_bytes(body[cur + 1..cur + 5].try_into().unwrap());
            let off = u64::from_le_bytes(body[cur + 5..cur + 13].try_into().unwrap());
            let len = u32::from_le_bytes(body[cur + 13..cur + 17].try_into().unwrap()) as usize;
            let pay_crc = u32::from_le_bytes(body[cur + 17..cur + 21].try_into().unwrap());
            cur += 21;
            if body.len().saturating_sub(cur) < len {
                return Err(Error::TraceCorrupt);
            }
            let payload = &body[cur..cur + len];
            cur += len;
            if crc32c(payload) != pay_crc {
                return Err(Error::TraceCorrupt);
            }
            match op_tag {
                0x70 => {
                    if saw_cfg_meta || !payload.is_empty() || off > u8::MAX as u64 {
                        return Err(Error::TraceCorrupt);
                    }
                    saw_cfg_meta = true;
                    max_sectors = raw_fd;
                    if let TornPolicy::CorruptFinalTornSector(_) = &mut torn_policy {
                        torn_policy = TornPolicy::CorruptFinalTornSector(off as u8);
                    } else if off != 0 {
                        return Err(Error::TraceCorrupt);
                    }
                }
                0x71 => {
                    if saw_crash_meta {
                        return Err(Error::TraceCorrupt);
                    }
                    saw_crash_meta = true;
                    crash_seed = off;
                    match raw_fd {
                        0 if payload.is_empty() => crash_mask = None,
                        1 => crash_mask = Some(decode_mask(payload, sector_size)?),
                        _ => return Err(Error::TraceCorrupt),
                    }
                }
                _ => records.push(decode_frame(op_tag, raw_fd, off, payload, sector_size)?),
            }
        }
        if cur != body.len() {
            return Err(Error::TraceCorrupt);
        }

        Ok(Self {
            config: SimConfig {
                sector_size,
                max_sectors,
                torn_policy,
                require_parent_dir_sync,
            },
            root_seed,
            records,
            crash_seed,
            crash_mask,
        })
    }

    /// Deterministically replays all `records` into a fresh [`SimFs`], enforcing bidirectional `expected_ok`.
    pub fn replay(&self) -> Result<SimFs, Error> {
        let mut fs = SimFs::new_untraced(self.config.clone(), self.root_seed);
        for (idx, rec) in self.records.iter().enumerate() {
            fs.set_current_op_idx(idx);
            let ok = fs.apply_replayed_op(&rec.kind, rec.expected_ok);
            if ok != rec.expected_ok {
                return Err(Error::ReplayFailed(format!(
                    "op #{idx} ({:?}) outcome {ok} diverged from expected_ok={}",
                    rec.kind, rec.expected_ok
                )));
            }
            fs.push_trace_record(rec.clone());
        }
        Ok(fs)
    }

    /// Encodes this trace into deterministic `ftrace.v1` JSONL with Castagnoli CRC-32C integrity.
    pub fn to_ftrace_jsonl(&self) -> Result<String, Error> {
        FtraceDocument::new(self.clone()).to_jsonl()
    }

    /// Decodes and CRC-32C-verifies a `ftrace.v1` JSONL string into an [`OpTrace`].
    pub fn from_ftrace_jsonl(jsonl: &str) -> Result<Self, Error> {
        Ok(FtraceDocument::from_jsonl(jsonl)?.trace)
    }

    /// Writes this trace to `path` as canonical `ftrace.v1` JSONL.
    pub fn write_ftrace_file(&self, path: impl AsRef<Path>) -> Result<(), Error> {
        FtraceDocument::new(self.clone()).write_file(path)
    }

    /// Reads and verifies a `ftrace.v1` JSONL file from `path` with bounded streaming I/O.
    pub fn read_ftrace_file(path: impl AsRef<Path>) -> Result<Self, Error> {
        Ok(FtraceDocument::read_file(path)?.trace)
    }
}

fn encode_flags(cfg: &SimConfig) -> u16 {
    let dir_bit = u16::from(cfg.require_parent_dir_sync);
    let policy_bits: u16 = match cfg.torn_policy {
        TornPolicy::AtomicSectorSubset => 0,
        TornPolicy::PrefixSectorsOnly => 1,
        TornPolicy::CorruptFinalTornSector(_) => 2,
        TornPolicy::PartialSectorReorder => 3,
    };
    dir_bit | (policy_bits << 1)
}

fn decode_flags(flags: u16) -> Result<(bool, TornPolicy), Error> {
    if (flags & !0b0111) != 0 {
        return Err(Error::TraceCorrupt);
    }
    let req_dir = (flags & 1) != 0;
    let policy = match (flags >> 1) & 0b11 {
        0 => TornPolicy::AtomicSectorSubset,
        1 => TornPolicy::PrefixSectorsOnly,
        2 => TornPolicy::CorruptFinalTornSector(0xFF),
        3 => TornPolicy::PartialSectorReorder,
        _ => return Err(Error::TraceCorrupt),
    };
    Ok((req_dir, policy))
}

fn pack_tag(base_tag: u8, expected_ok: bool) -> u8 {
    (base_tag & 0x7F) | (u8::from(expected_ok) << 7)
}

fn unpack_tag(wire_tag: u8) -> (u8, bool) {
    (wire_tag & 0x7F, (wire_tag & 0x80) != 0)
}

fn write_raw_frame(
    out: &mut Vec<u8>,
    tag: u8,
    fd_word: u32,
    off: u64,
    payload: &[u8],
) -> Result<(), Error> {
    let len_u32 = u32::try_from(payload.len()).map_err(|_| Error::RecordLimitExceeded(u32::MAX))?;
    out.push(tag);
    out.extend_from_slice(&fd_word.to_le_bytes());
    out.extend_from_slice(&off.to_le_bytes());
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(&crc32c(payload).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

fn encode_frame(out: &mut Vec<u8>, rec: &OpRecord, sector_size: SectorSize) -> Result<(), Error> {
    let ok = rec.expected_ok;
    match &rec.kind {
        OpKind::CreateDir { path, all } => {
            write_raw_frame(out, pack_tag(0x01, ok), u32::from(*all), 0, path.as_bytes())
        }
        OpKind::Open { fd, path, opts } => write_raw_frame(
            out,
            pack_tag(0x02, ok),
            fd.0,
            opts.to_bits(),
            path.as_bytes(),
        ),
        OpKind::OpenDir { dir, path } => {
            write_raw_frame(out, pack_tag(0x03, ok), dir.0, 0, path.as_bytes())
        }
        OpKind::Close { fd } => write_raw_frame(out, pack_tag(0x04, ok), fd.0, 0, &[]),
        OpKind::CloseDir { dir } => write_raw_frame(out, pack_tag(0x05, ok), dir.0, 0, &[]),
        OpKind::Pwrite { fd, offset, data } => {
            write_raw_frame(out, pack_tag(0x06, ok), fd.0, *offset, data)
        }
        OpKind::SetLen { fd, size } => write_raw_frame(out, pack_tag(0x07, ok), fd.0, *size, &[]),
        OpKind::SyncData { fd } => write_raw_frame(out, pack_tag(0x08, ok), fd.0, 0, &[]),
        OpKind::SyncAll { fd } => write_raw_frame(out, pack_tag(0x09, ok), fd.0, 0, &[]),
        OpKind::SyncDir { dir } => write_raw_frame(out, pack_tag(0x0A, ok), dir.0, 0, &[]),
        OpKind::Rename { from, to } => {
            let flen =
                u32::try_from(from.len()).map_err(|_| Error::RecordLimitExceeded(u32::MAX))?;
            let mut pay = Vec::with_capacity(4 + from.len() + to.len());
            pay.extend_from_slice(&flen.to_le_bytes());
            pay.extend_from_slice(from.as_bytes());
            pay.extend_from_slice(to.as_bytes());
            write_raw_frame(out, pack_tag(0x0B, ok), 0, 0, &pay)
        }
        OpKind::Unlink { path } => write_raw_frame(out, pack_tag(0x0C, ok), 0, 0, path.as_bytes()),
        OpKind::AdvanceClock { delta_ns } => {
            write_raw_frame(out, pack_tag(0x0D, ok), 0, *delta_ns, &[])
        }
        OpKind::SetSchedule { schedule } => {
            let pay = encode_schedule(schedule)?;
            write_raw_frame(out, pack_tag(0x0E, ok), 0, 0, &pay)
        }
        OpKind::Crash { crash_seed, mask } => {
            let pay = encode_mask(mask, sector_size)?;
            write_raw_frame(out, pack_tag(0x0F, ok), 0, *crash_seed, &pay)
        }
        OpKind::Link { src, dst } => {
            let slen =
                u32::try_from(src.len()).map_err(|_| Error::RecordLimitExceeded(u32::MAX))?;
            let mut pay = Vec::with_capacity(4 + src.len() + dst.len());
            pay.extend_from_slice(&slen.to_le_bytes());
            pay.extend_from_slice(src.as_bytes());
            pay.extend_from_slice(dst.as_bytes());
            write_raw_frame(out, pack_tag(0x10, ok), 0, 0, &pay)
        }
        OpKind::Fallocate {
            fd,
            mode,
            offset,
            len,
        } => {
            let mut pay = [0u8; 9];
            pay[0] = match mode {
                FallocateMode::Allocate => 0,
                FallocateMode::KeepSize => 1,
            };
            pay[1..9].copy_from_slice(&len.to_le_bytes());
            write_raw_frame(out, pack_tag(0x11, ok), fd.0, *offset, &pay)
        }
        OpKind::Ftruncate { fd, size } => {
            write_raw_frame(out, pack_tag(0x12, ok), fd.0, *size, &[])
        }
    }
}

fn decode_str(bytes: &[u8]) -> Result<String, Error> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| Error::TraceCorrupt)
}

fn decode_frame(
    wire_tag: u8,
    id: u32,
    off: u64,
    payload: &[u8],
    sector_size: SectorSize,
) -> Result<OpRecord, Error> {
    let (tag, expected_ok) = unpack_tag(wire_tag);
    let kind = match tag {
        0x01 => OpKind::CreateDir {
            path: decode_str(payload)?,
            all: match id {
                0 => false,
                1 => true,
                _ => return Err(Error::TraceCorrupt),
            },
        },
        0x02 => OpKind::Open {
            fd: FileId(id),
            path: decode_str(payload)?,
            opts: OpenOpts::from_bits(off).ok_or(Error::TraceCorrupt)?,
        },
        0x03 => OpKind::OpenDir {
            dir: DirId(id),
            path: decode_str(payload)?,
        },
        0x04 if payload.is_empty() => OpKind::Close { fd: FileId(id) },
        0x05 if payload.is_empty() => OpKind::CloseDir { dir: DirId(id) },
        0x06 => OpKind::Pwrite {
            fd: FileId(id),
            offset: off,
            data: payload.to_vec(),
        },
        0x07 if payload.is_empty() => OpKind::SetLen {
            fd: FileId(id),
            size: off,
        },
        0x08 if payload.is_empty() => OpKind::SyncData { fd: FileId(id) },
        0x09 if payload.is_empty() => OpKind::SyncAll { fd: FileId(id) },
        0x0A if payload.is_empty() => OpKind::SyncDir { dir: DirId(id) },
        0x0B => {
            if payload.len() < 4 {
                return Err(Error::TraceCorrupt);
            }
            let flen = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
            if payload.len() - 4 < flen {
                return Err(Error::TraceCorrupt);
            }
            OpKind::Rename {
                from: decode_str(&payload[4..4 + flen])?,
                to: decode_str(&payload[4 + flen..])?,
            }
        }
        0x0C => OpKind::Unlink {
            path: decode_str(payload)?,
        },
        0x0D if payload.is_empty() => OpKind::AdvanceClock { delta_ns: off },
        0x0E => OpKind::SetSchedule {
            schedule: decode_schedule(payload)?,
        },
        0x0F if id == 0 => OpKind::Crash {
            crash_seed: off,
            mask: decode_mask(payload, sector_size)?,
        },
        0x10 if id == 0 && off == 0 => {
            if payload.len() < 4 {
                return Err(Error::TraceCorrupt);
            }
            let slen = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
            if payload.len() - 4 < slen {
                return Err(Error::TraceCorrupt);
            }
            OpKind::Link {
                src: decode_str(&payload[4..4 + slen])?,
                dst: decode_str(&payload[4 + slen..])?,
            }
        }
        0x11 if payload.len() == 9 => {
            let mode = match payload[0] {
                0 => FallocateMode::Allocate,
                1 => FallocateMode::KeepSize,
                _ => return Err(Error::TraceCorrupt),
            };
            let len = u64::from_le_bytes(payload[1..9].try_into().unwrap());
            OpKind::Fallocate {
                fd: FileId(id),
                mode,
                offset: off,
                len,
            }
        }
        0x12 if payload.is_empty() => OpKind::Ftruncate {
            fd: FileId(id),
            size: off,
        },
        _ => return Err(Error::TraceCorrupt),
    };
    Ok(OpRecord { kind, expected_ok })
}

fn encode_mask(mask: &TornSectorMask, sector_size: SectorSize) -> Result<Vec<u8>, Error> {
    let bits = mask.bits();
    if bits.len() > MAX_TRACE_RECORDS as usize {
        return Err(Error::RecordLimitExceeded(
            bits.len().min(u32::MAX as usize) as u32,
        ));
    }
    let bit_len_u32 =
        u32::try_from(bits.len()).map_err(|_| Error::RecordLimitExceeded(u32::MAX))?;
    let byte_len = bits.len().div_ceil(8);
    let sec_bytes = sector_size.bytes();
    let partial_splits: Vec<(usize, u16)> = mask
        .partial_splits()
        .iter()
        .filter_map(|(&slot, &split)| {
            (bits.get(slot).copied().unwrap_or(false)
                && split > 0
                && usize::from(split) < sec_bytes)
                .then_some((slot, split))
        })
        .collect();
    let dir_prefixes: Vec<(u64, u32)> = mask
        .dir_dentry_prefixes()
        .iter()
        .filter_map(|(&dir_ino, &prefix_len)| {
            (dir_ino > 0 && prefix_len > 0)
                .then(|| u32::try_from(prefix_len).ok().map(|p| (dir_ino, p)))
                .flatten()
        })
        .collect();
    let has_ext = !partial_splits.is_empty() || !dir_prefixes.is_empty();
    let ext_bytes = if has_ext {
        4 + partial_splits.len() * 6 + 4 + dir_prefixes.len() * 12
    } else {
        0
    };
    let mut out = Vec::with_capacity(10 + byte_len + ext_bytes);
    out.extend_from_slice(&bit_len_u32.to_le_bytes());
    let ext_bit = if has_ext { 0x02u8 } else { 0x00u8 };
    let eff_tail = mask
        .corrupt_tail()
        .filter(|&(idx, xor)| xor != 0 && bits.get(idx).copied().unwrap_or(false));
    match eff_tail {
        Some((idx, xor)) => {
            let idx_u32 = u32::try_from(idx).map_err(|_| Error::RecordLimitExceeded(u32::MAX))?;
            out.push(0x01 | ext_bit);
            out.extend_from_slice(&idx_u32.to_le_bytes());
            out.push(xor);
        }
        None => {
            out.push(ext_bit);
            out.extend_from_slice(&0u32.to_le_bytes());
            out.push(0);
        }
    }
    let mut packed = vec![0u8; byte_len];
    for (i, &b) in bits.iter().enumerate() {
        if b {
            packed[i / 8] |= 1 << (i % 8);
        }
    }
    out.extend_from_slice(&packed);
    if has_ext {
        let p_cnt = u32::try_from(partial_splits.len())
            .map_err(|_| Error::RecordLimitExceeded(u32::MAX))?;
        out.extend_from_slice(&p_cnt.to_le_bytes());
        for (slot, split) in partial_splits {
            let slot_u32 = u32::try_from(slot).map_err(|_| Error::RecordLimitExceeded(u32::MAX))?;
            out.extend_from_slice(&slot_u32.to_le_bytes());
            out.extend_from_slice(&split.to_le_bytes());
        }
        let d_cnt =
            u32::try_from(dir_prefixes.len()).map_err(|_| Error::RecordLimitExceeded(u32::MAX))?;
        out.extend_from_slice(&d_cnt.to_le_bytes());
        for (dir_ino, pref_u32) in dir_prefixes {
            out.extend_from_slice(&dir_ino.to_le_bytes());
            out.extend_from_slice(&pref_u32.to_le_bytes());
        }
    }
    Ok(out)
}

fn decode_mask(bytes: &[u8], sector_size: SectorSize) -> Result<TornSectorMask, Error> {
    if bytes.len() < 10 {
        return Err(Error::TraceCorrupt);
    }
    let bit_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
    if bit_len > MAX_TRACE_RECORDS as usize {
        return Err(Error::TraceCorrupt);
    }
    let tail_flag = bytes[4];
    if (tail_flag & !0x03) != 0 {
        return Err(Error::TraceCorrupt);
    }
    let has_tail = (tail_flag & 0x01) != 0;
    let has_ext = (tail_flag & 0x02) != 0;
    let tail_idx = u32::from_le_bytes(bytes[5..9].try_into().unwrap()) as usize;
    let tail_xor = bytes[9];
    let want_bytes = bit_len.div_ceil(8);
    if bytes.len() < 10 + want_bytes {
        return Err(Error::TraceCorrupt);
    }
    if !has_ext && bytes.len() != 10 + want_bytes {
        return Err(Error::TraceCorrupt);
    }
    let mut bits = vec![false; bit_len];
    for (i, slot) in bits.iter_mut().enumerate() {
        *slot = ((bytes[10 + i / 8] >> (i % 8)) & 1) != 0;
    }
    let corrupt_tail = if has_tail {
        if tail_idx < bit_len && bits[tail_idx] && tail_xor != 0 {
            Some((tail_idx, tail_xor))
        } else {
            return Err(Error::TraceCorrupt);
        }
    } else if tail_idx == 0 && tail_xor == 0 {
        None
    } else {
        return Err(Error::TraceCorrupt);
    };

    let mut mask = TornSectorMask::new(bits, corrupt_tail);
    if !has_ext {
        return Ok(mask);
    }

    let sec_bytes = sector_size.bytes();
    let mut cur = 10 + want_bytes;
    if bytes.len().saturating_sub(cur) < 4 {
        return Err(Error::TraceCorrupt);
    }
    let partial_count = u32::from_le_bytes(bytes[cur..cur + 4].try_into().unwrap()) as usize;
    cur += 4;
    if partial_count > (bytes.len() - cur) / 6 {
        return Err(Error::TraceCorrupt);
    }
    let mut partial_splits = BTreeMap::new();
    let mut prev_slot: Option<usize> = None;
    for _ in 0..partial_count {
        let slot = u32::from_le_bytes(bytes[cur..cur + 4].try_into().unwrap()) as usize;
        let split = u16::from_le_bytes(bytes[cur + 4..cur + 6].try_into().unwrap());
        cur += 6;
        if slot >= bit_len || !mask.is_landed(slot) {
            return Err(Error::TraceCorrupt);
        }
        if split == 0 || usize::from(split) >= sec_bytes {
            return Err(Error::TraceCorrupt);
        }
        if let Some(prev) = prev_slot {
            if slot <= prev {
                return Err(Error::TraceCorrupt);
            }
        }
        prev_slot = Some(slot);
        partial_splits.insert(slot, split);
    }

    if bytes.len().saturating_sub(cur) < 4 {
        return Err(Error::TraceCorrupt);
    }
    let dir_count = u32::from_le_bytes(bytes[cur..cur + 4].try_into().unwrap()) as usize;
    cur += 4;
    if dir_count > (bytes.len() - cur) / 12 {
        return Err(Error::TraceCorrupt);
    }
    if partial_count == 0 && dir_count == 0 {
        return Err(Error::TraceCorrupt);
    }
    let mut dir_prefixes = BTreeMap::new();
    let mut prev_dir: Option<u64> = None;
    for _ in 0..dir_count {
        let dir_ino = u64::from_le_bytes(bytes[cur..cur + 8].try_into().unwrap());
        let prefix_len = u32::from_le_bytes(bytes[cur + 8..cur + 12].try_into().unwrap()) as usize;
        cur += 12;
        if dir_ino == 0 || prefix_len == 0 {
            return Err(Error::TraceCorrupt);
        }
        if let Some(prev) = prev_dir {
            if dir_ino <= prev {
                return Err(Error::TraceCorrupt);
            }
        }
        prev_dir = Some(dir_ino);
        dir_prefixes.insert(dir_ino, prefix_len);
    }
    if cur != bytes.len() {
        return Err(Error::TraceCorrupt);
    }
    mask = mask
        .with_partial_splits(partial_splits)
        .with_dir_dentry_prefixes(dir_prefixes);
    Ok(mask)
}

fn encode_schedule(sched: &FaultSchedule) -> Result<Vec<u8>, Error> {
    if sched.rules().len() > 65_536 {
        return Err(Error::RecordLimitExceeded(
            sched.rules().len().min(u32::MAX as usize) as u32,
        ));
    }
    let mut out = Vec::new();
    out.extend_from_slice(&(sched.rules().len() as u32).to_le_bytes());
    for r in sched.rules() {
        match r {
            FaultRule::Enospc {
                after_sector_allocs,
            } => {
                out.push(1);
                out.extend_from_slice(&after_sector_allocs.to_le_bytes());
            }
            FaultRule::Eio {
                path,
                byte_range,
                sync_only,
            } => {
                let plen =
                    u32::try_from(path.len()).map_err(|_| Error::RecordLimitExceeded(u32::MAX))?;
                out.push(2);
                out.push(u8::from(*sync_only));
                out.extend_from_slice(&byte_range.0.to_le_bytes());
                out.extend_from_slice(&byte_range.1.to_le_bytes());
                out.extend_from_slice(&plen.to_le_bytes());
                out.extend_from_slice(path.as_bytes());
            }
            FaultRule::TornSector {
                path,
                sector_idx,
                valid_prefix_bytes,
            } => {
                let plen =
                    u32::try_from(path.len()).map_err(|_| Error::RecordLimitExceeded(u32::MAX))?;
                out.push(3);
                out.extend_from_slice(&sector_idx.to_le_bytes());
                out.extend_from_slice(&valid_prefix_bytes.to_le_bytes());
                out.extend_from_slice(&plen.to_le_bytes());
                out.extend_from_slice(path.as_bytes());
            }
        }
    }
    Ok(out)
}

fn decode_schedule(bytes: &[u8]) -> Result<FaultSchedule, Error> {
    if bytes.len() < 4 {
        return Err(Error::TraceCorrupt);
    }
    let count = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
    if count > 65_536 {
        return Err(Error::TraceCorrupt);
    }
    let mut sched = FaultSchedule::new();
    let mut cur = 4usize;
    for _ in 0..count {
        if cur >= bytes.len() {
            return Err(Error::TraceCorrupt);
        }
        let tag = bytes[cur];
        cur += 1;
        match tag {
            1 => {
                if bytes.len().saturating_sub(cur) < 4 {
                    return Err(Error::TraceCorrupt);
                }
                let n = u32::from_le_bytes(bytes[cur..cur + 4].try_into().unwrap());
                cur += 4;
                sched.push(FaultRule::Enospc {
                    after_sector_allocs: n,
                });
            }
            2 => {
                if bytes.len().saturating_sub(cur) < 21 {
                    return Err(Error::TraceCorrupt);
                }
                let sync_only = match bytes[cur] {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::TraceCorrupt),
                };
                let lo = u64::from_le_bytes(bytes[cur + 1..cur + 9].try_into().unwrap());
                let hi = u64::from_le_bytes(bytes[cur + 9..cur + 17].try_into().unwrap());
                let plen =
                    u32::from_le_bytes(bytes[cur + 17..cur + 21].try_into().unwrap()) as usize;
                cur += 21;
                if bytes.len().saturating_sub(cur) < plen {
                    return Err(Error::TraceCorrupt);
                }
                let path = decode_str(&bytes[cur..cur + plen])?;
                cur += plen;
                sched.push(FaultRule::Eio {
                    path,
                    byte_range: (lo, hi),
                    sync_only,
                });
            }
            3 => {
                if bytes.len().saturating_sub(cur) < 14 {
                    return Err(Error::TraceCorrupt);
                }
                let sec = u64::from_le_bytes(bytes[cur..cur + 8].try_into().unwrap());
                let pref = u16::from_le_bytes(bytes[cur + 8..cur + 10].try_into().unwrap());
                let plen =
                    u32::from_le_bytes(bytes[cur + 10..cur + 14].try_into().unwrap()) as usize;
                cur += 14;
                if bytes.len().saturating_sub(cur) < plen {
                    return Err(Error::TraceCorrupt);
                }
                let path = decode_str(&bytes[cur..cur + plen])?;
                cur += plen;
                sched.push(FaultRule::TornSector {
                    path,
                    sector_idx: sec,
                    valid_prefix_bytes: pref,
                });
            }
            _ => return Err(Error::TraceCorrupt),
        }
    }
    if cur != bytes.len() {
        return Err(Error::TraceCorrupt);
    }
    Ok(sched)
}
