use std::fmt;

use crate::fault::{FaultRule, FaultSchedule};
use crate::geometry::{SectorSize, TornPolicy, TornSectorMask};
use crate::{DirId, FileId, OpenOpts, SimConfig, SimFs};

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
        let mut out = Vec::with_capacity(24 + self.records.len() * 32);
        out.extend_from_slice(FVFS_MAGIC);
        out.push(FVFS_VERSION);
        out.push(self.config.sector_size.shift());
        out.extend_from_slice(&encode_flags(&self.config).to_le_bytes());
        out.extend_from_slice(&self.root_seed.to_le_bytes());
        out.extend_from_slice(&(self.records.len() as u32).to_le_bytes());

        for rec in &self.records {
            encode_frame(&mut out, rec);
        }
        let file_crc = crc32c(&out);
        out.extend_from_slice(&file_crc.to_le_bytes());
        out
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
        let (require_parent_dir_sync, torn_policy) = decode_flags(flags)?;
        let root_seed = u64::from_le_bytes(body[8..16].try_into().unwrap());
        let record_count = u32::from_le_bytes(body[16..20].try_into().unwrap());
        if record_count > MAX_TRACE_RECORDS {
            return Err(Error::RecordLimitExceeded(record_count));
        }

        let rem = body.len() - 20;
        let mut records = Vec::with_capacity((record_count as usize).min(rem / 21));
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
            records.push(decode_frame(op_tag, raw_fd, off, payload)?);
        }
        if cur != body.len() {
            return Err(Error::TraceCorrupt);
        }

        Ok(Self {
            config: SimConfig {
                sector_size,
                max_sectors: DEFAULT_DECODE_MAX_SECTORS,
                torn_policy,
                require_parent_dir_sync,
            },
            root_seed,
            records,
            crash_seed: 0,
            crash_mask: None,
        })
    }

    /// Deterministically replays all `records` into a fresh [`SimFs`], enforcing `expected_ok`.
    pub fn replay(&self) -> Result<SimFs, Error> {
        let mut fs = SimFs::new_untraced(self.config.clone(), self.root_seed);
        for (idx, rec) in self.records.iter().enumerate() {
            let ok = fs.apply_replayed_op(&rec.kind);
            if rec.expected_ok && !ok {
                return Err(Error::ReplayFailed(format!(
                    "op #{idx} ({:?}) unexpectedly failed during replay",
                    rec.kind
                )));
            }
            fs.push_trace_record(rec.clone());
        }
        Ok(fs)
    }
}

fn encode_flags(cfg: &SimConfig) -> u16 {
    let dir_bit = u16::from(cfg.require_parent_dir_sync);
    let (policy_bits, hi_mask): (u16, u16) = match cfg.torn_policy {
        TornPolicy::AtomicSectorSubset => (0, 0),
        TornPolicy::PrefixSectorsOnly => (1, 0),
        TornPolicy::CorruptFinalTornSector(m) => (2, m as u16),
    };
    dir_bit | (policy_bits << 1) | (hi_mask << 8)
}

fn decode_flags(flags: u16) -> Result<(bool, TornPolicy), Error> {
    if (flags & 0b1111_1000) != 0 {
        return Err(Error::TraceCorrupt);
    }
    let req_dir = (flags & 1) != 0;
    let hi = (flags >> 8) as u8;
    let policy = match (flags >> 1) & 0b11 {
        0 if hi == 0 => TornPolicy::AtomicSectorSubset,
        1 if hi == 0 => TornPolicy::PrefixSectorsOnly,
        2 => TornPolicy::CorruptFinalTornSector(hi),
        _ => return Err(Error::TraceCorrupt),
    };
    Ok((req_dir, policy))
}

fn pack_fd(raw_id: u32, expected_ok: bool) -> u32 {
    (raw_id & 0x7FFF_FFFF) | (u32::from(expected_ok) << 31)
}

fn unpack_fd(word: u32) -> (u32, bool) {
    (word & 0x7FFF_FFFF, (word >> 31) != 0)
}

fn write_raw_frame(out: &mut Vec<u8>, tag: u8, fd_word: u32, off: u64, payload: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&fd_word.to_le_bytes());
    out.extend_from_slice(&off.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc32c(payload).to_le_bytes());
    out.extend_from_slice(payload);
}

fn encode_frame(out: &mut Vec<u8>, rec: &OpRecord) {
    let ok = rec.expected_ok;
    match &rec.kind {
        OpKind::CreateDir { path, all } => {
            write_raw_frame(out, 0x01, pack_fd(u32::from(*all), ok), 0, path.as_bytes());
        }
        OpKind::Open { fd, path, opts } => {
            write_raw_frame(
                out,
                0x02,
                pack_fd(fd.0, ok),
                opts.to_bits(),
                path.as_bytes(),
            );
        }
        OpKind::OpenDir { dir, path } => {
            write_raw_frame(out, 0x03, pack_fd(dir.0, ok), 0, path.as_bytes());
        }
        OpKind::Close { fd } => write_raw_frame(out, 0x04, pack_fd(fd.0, ok), 0, &[]),
        OpKind::CloseDir { dir } => write_raw_frame(out, 0x05, pack_fd(dir.0, ok), 0, &[]),
        OpKind::Pwrite { fd, offset, data } => {
            write_raw_frame(out, 0x06, pack_fd(fd.0, ok), *offset, data);
        }
        OpKind::SetLen { fd, size } => write_raw_frame(out, 0x07, pack_fd(fd.0, ok), *size, &[]),
        OpKind::SyncData { fd } => write_raw_frame(out, 0x08, pack_fd(fd.0, ok), 0, &[]),
        OpKind::SyncAll { fd } => write_raw_frame(out, 0x09, pack_fd(fd.0, ok), 0, &[]),
        OpKind::SyncDir { dir } => write_raw_frame(out, 0x0A, pack_fd(dir.0, ok), 0, &[]),
        OpKind::Rename { from, to } => {
            let mut pay = Vec::with_capacity(4 + from.len() + to.len());
            pay.extend_from_slice(&(from.len() as u32).to_le_bytes());
            pay.extend_from_slice(from.as_bytes());
            pay.extend_from_slice(to.as_bytes());
            write_raw_frame(out, 0x0B, pack_fd(0, ok), 0, &pay);
        }
        OpKind::Unlink { path } => write_raw_frame(out, 0x0C, pack_fd(0, ok), 0, path.as_bytes()),
        OpKind::AdvanceClock { delta_ns } => {
            write_raw_frame(out, 0x0D, pack_fd(0, ok), *delta_ns, &[]);
        }
        OpKind::SetSchedule { schedule } => {
            let pay = encode_schedule(schedule);
            write_raw_frame(out, 0x0E, pack_fd(0, ok), 0, &pay);
        }
    }
}

fn decode_str(bytes: &[u8]) -> Result<String, Error> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| Error::TraceCorrupt)
}

fn decode_frame(tag: u8, raw_fd: u32, off: u64, payload: &[u8]) -> Result<OpRecord, Error> {
    let (id, expected_ok) = unpack_fd(raw_fd);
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
            if payload.len() < 4 + flen {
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
        _ => return Err(Error::TraceCorrupt),
    };
    Ok(OpRecord { kind, expected_ok })
}

fn encode_schedule(sched: &FaultSchedule) -> Vec<u8> {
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
                out.push(2);
                out.push(u8::from(*sync_only));
                out.extend_from_slice(&byte_range.0.to_le_bytes());
                out.extend_from_slice(&byte_range.1.to_le_bytes());
                out.extend_from_slice(&(path.len() as u32).to_le_bytes());
                out.extend_from_slice(path.as_bytes());
            }
            FaultRule::TornSector {
                path,
                sector_idx,
                valid_prefix_bytes,
            } => {
                out.push(3);
                out.extend_from_slice(&sector_idx.to_le_bytes());
                out.extend_from_slice(&valid_prefix_bytes.to_le_bytes());
                out.extend_from_slice(&(path.len() as u32).to_le_bytes());
                out.extend_from_slice(path.as_bytes());
            }
        }
    }
    out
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
