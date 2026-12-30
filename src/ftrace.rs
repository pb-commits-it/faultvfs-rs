use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use crate::fault::{FaultRule, FaultSchedule};
use crate::geometry::{SectorSize, TornPolicy, TornSectorMask};
use crate::json_util::{
    check_exact_keys, decode_hex, parse_crc32c_hex, parse_json, req_field, write_crc32c_hex,
    write_hex, write_json_str, JsonValue,
};
use crate::trace::{crc32c, crc32c_append, Error, OpKind, OpRecord, OpTrace, MAX_TRACE_RECORDS};
use crate::{CrashReceipt, DirId, FallocateMode, FileId, OpenOpts, SimConfig, SimFs};

/// Maximum UTF-8 byte length of a single `.ftrace.jsonl` line (`32 MiB`, including trailing `\n`).
pub const MAX_FTRACE_LINE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum UTF-8 byte length of a `.ftrace.jsonl` file (`256 MiB`).
pub const MAX_FTRACE_FILE_BYTES: u64 = 256 * 1024 * 1024;

const DEFAULT_MAX_VIRTUAL_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const FTRACE_SCHEMA_V1: &str = "ftrace.v1";

/// Metadata recorded alongside a minimized trace exported from [`crate::MinimizedFailure`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MinimizedMeta {
    pub failure_message: String,
    pub original_op_count: usize,
    pub original_landed_bits: usize,
    pub evaluations: usize,
}

/// Replay-time defense-in-depth resource limits for untrusted `.ftrace.jsonl` files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ReplayLimits {
    /// Maximum virtual disk capacity (`max_sectors * sector_size`) allowed on replay (`None` = unlimited).
    pub max_virtual_bytes: Option<u64>,
}

impl ReplayLimits {
    /// Default untrusted replay cap (`64 GiB` virtual capacity).
    pub const fn untrusted_default() -> Self {
        Self {
            max_virtual_bytes: Some(DEFAULT_MAX_VIRTUAL_BYTES),
        }
    }

    /// Disables the virtual-capacity replay cap (e.g. for explicit multi-terabyte extent traces).
    pub const fn unlimited() -> Self {
        Self {
            max_virtual_bytes: None,
        }
    }
}

impl Default for ReplayLimits {
    fn default() -> Self {
        Self::untrusted_default()
    }
}

/// Full outcome returned by exact `.ftrace.jsonl` replay.
#[derive(Clone, Debug)]
pub struct ReplayOutcome {
    pub pre_crash: SimFs,
    pub post_crash: SimFs,
    pub receipt: CrashReceipt,
    pub pre_state_hash: u64,
    pub state_hash: u64,
    pub op_count: usize,
}

/// Structured `.ftrace.jsonl` (`ftrace.v1`) document carrying an [`OpTrace`] and optional [`MinimizedMeta`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FtraceDocument {
    pub trace: OpTrace,
    pub minimized_meta: Option<MinimizedMeta>,
}

impl FtraceDocument {
    pub fn new(trace: OpTrace) -> Self {
        Self {
            trace,
            minimized_meta: None,
        }
    }

    pub fn with_minimized_meta(mut self, meta: MinimizedMeta) -> Self {
        self.minimized_meta = Some(meta);
        self
    }

    /// Encodes this document into canonical `\n`-terminated `ftrace.v1` JSONL with trailing `body_crc32c` footer.
    pub fn to_jsonl(&self) -> Result<String, Error> {
        let rec_count = self.trace.records.len();
        if rec_count > MAX_TRACE_RECORDS as usize {
            return Err(Error::RecordLimitExceeded(
                rec_count.min(u32::MAX as usize) as u32
            ));
        }

        let mut out = String::new();
        let mut line = String::new();
        let mut body_crc = 0u32;
        let mut line_count = 0usize;

        // Line 1: header
        line.clear();
        encode_header_line(&mut line, &self.trace)?;
        push_checked_line(&mut out, &line, &mut body_crc, &mut line_count)?;

        // Lines 2..=record_count+1: ops
        let sector_size = self.trace.config.sector_size;
        for (seq, rec) in self.trace.records.iter().enumerate() {
            line.clear();
            encode_op_line(&mut line, seq as u32, rec, sector_size)?;
            push_checked_line(&mut out, &line, &mut body_crc, &mut line_count)?;
        }

        // Optional crash_mask line
        if let Some(mask) = &self.trace.crash_mask {
            line.clear();
            encode_crash_mask_line(&mut line, self.trace.crash_seed, mask, sector_size)?;
            push_checked_line(&mut out, &line, &mut body_crc, &mut line_count)?;
        }

        // Optional minimized_meta line
        if let Some(meta) = &self.minimized_meta {
            line.clear();
            encode_minimized_meta_line(&mut line, meta);
            push_checked_line(&mut out, &line, &mut body_crc, &mut line_count)?;
        }

        // Final line: footer (line_count includes footer itself)
        let total_lines = line_count + 1;
        line.clear();
        let _ = write!(
            line,
            "{{\"type\":\"footer\",\"line_count\":{total_lines},\"body_crc32c\":"
        );
        write_crc32c_hex(&mut line, body_crc);
        line.push('}');
        if line.len() + 1 > MAX_FTRACE_LINE_BYTES
            || (out.len() + line.len() + 1) as u64 > MAX_FTRACE_FILE_BYTES
        {
            return Err(Error::RecordLimitExceeded(u32::MAX));
        }
        out.push_str(&line);
        out.push('\n');
        Ok(out)
    }

    /// Parses and CRC-32C-verifies a `ftrace.v1` JSONL string.
    pub fn from_jsonl(input: &str) -> Result<Self, Error> {
        if input.len() as u64 > MAX_FTRACE_FILE_BYTES {
            return Err(Error::TraceCorrupt);
        }
        Self::read_from(input.as_bytes())
    }

    /// Bounded streaming decoder enforcing [`MAX_FTRACE_LINE_BYTES`] and [`MAX_FTRACE_FILE_BYTES`]
    /// prior to unbounded heap allocation.
    pub fn read_from<R: Read>(reader: R) -> Result<Self, Error> {
        let mut buf_reader = BufReader::new(reader.take(MAX_FTRACE_FILE_BYTES + 1));
        let mut total_bytes_read = 0u64;
        let mut running_body_crc = 0u32;
        let mut line_count = 0usize;

        let mut header: Option<(SimConfig, u64, u64, u32)> = None;
        let mut records: Vec<OpRecord> = Vec::new();
        let mut crash_mask: Option<TornSectorMask> = None;
        let mut minimized_meta: Option<MinimizedMeta> = None;
        let mut saw_footer = false;
        let mut line_buf: Vec<u8> = Vec::new();

        loop {
            line_buf.clear();
            let n = (&mut buf_reader)
                .take((MAX_FTRACE_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut line_buf)
                .map_err(|e| Error::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            total_bytes_read = total_bytes_read.saturating_add(n as u64);
            if total_bytes_read > MAX_FTRACE_FILE_BYTES || line_buf.len() > MAX_FTRACE_LINE_BYTES {
                return Err(Error::TraceCorrupt);
            }
            if saw_footer || !line_buf.ends_with(b"\n") {
                return Err(Error::TraceCorrupt);
            }
            line_count += 1;

            let line_str = std::str::from_utf8(&line_buf[..line_buf.len() - 1])
                .map_err(|_| Error::TraceCorrupt)?;
            if line_str.ends_with('\r') {
                return Err(Error::TraceCorrupt);
            }
            let val = parse_json(line_str).map_err(|_| Error::TraceCorrupt)?;
            let obj = val.as_object().map_err(|_| Error::TraceCorrupt)?;
            let line_type = req_field(obj, "type")
                .and_then(JsonValue::as_str)
                .map_err(|_| Error::TraceCorrupt)?;

            if line_type == "footer" {
                let Some((_, _, _, want_recs)) = &header else {
                    return Err(Error::TraceCorrupt);
                };
                if records.len() != *want_recs as usize {
                    return Err(Error::TraceCorrupt);
                }
                check_exact_keys(obj, &["type", "line_count", "body_crc32c"])
                    .map_err(|_| Error::TraceCorrupt)?;
                let want_lines = req_field(obj, "line_count")
                    .and_then(JsonValue::as_usize)
                    .map_err(|_| Error::TraceCorrupt)?;
                let want_crc = req_field(obj, "body_crc32c")
                    .and_then(JsonValue::as_str)
                    .and_then(parse_crc32c_hex)
                    .map_err(|_| Error::TraceCorrupt)?;
                if want_lines != line_count || want_crc != running_body_crc {
                    return Err(Error::TraceCorrupt);
                }
                saw_footer = true;
                continue;
            }

            running_body_crc = crc32c_append(running_body_crc, &line_buf);

            match line_type {
                "header" => {
                    if header.is_some() || line_count != 1 {
                        return Err(Error::TraceCorrupt);
                    }
                    let parsed = decode_header_line(obj)?;
                    let want_recs = parsed.3;
                    records = Vec::with_capacity((want_recs as usize).min(1024));
                    header = Some(parsed);
                }
                "op" => {
                    let Some((cfg, _, _, want_recs)) = &header else {
                        return Err(Error::TraceCorrupt);
                    };
                    if crash_mask.is_some()
                        || minimized_meta.is_some()
                        || records.len() >= *want_recs as usize
                    {
                        return Err(Error::TraceCorrupt);
                    }
                    let expected_seq = records.len() as u32;
                    let rec = decode_op_line(obj, expected_seq, cfg.sector_size)?;
                    records.push(rec);
                }
                "crash_mask" => {
                    let Some((cfg, _, hdr_crash_seed, want_recs)) = &header else {
                        return Err(Error::TraceCorrupt);
                    };
                    if records.len() != *want_recs as usize
                        || crash_mask.is_some()
                        || minimized_meta.is_some()
                    {
                        return Err(Error::TraceCorrupt);
                    }
                    let (mask_seed, mask) = decode_crash_mask_line(obj, cfg.sector_size)?;
                    if mask_seed != *hdr_crash_seed {
                        return Err(Error::TraceCorrupt);
                    }
                    crash_mask = Some(mask);
                }
                "minimized_meta" => {
                    let Some((_, _, _, want_recs)) = &header else {
                        return Err(Error::TraceCorrupt);
                    };
                    if records.len() != *want_recs as usize || minimized_meta.is_some() {
                        return Err(Error::TraceCorrupt);
                    }
                    minimized_meta = Some(decode_minimized_meta_line(obj)?);
                }
                _ => return Err(Error::TraceCorrupt),
            }
        }

        if !saw_footer {
            return Err(Error::TraceCorrupt);
        }
        let Some((config, root_seed, crash_seed, _)) = header else {
            return Err(Error::TraceCorrupt);
        };
        Ok(Self {
            trace: OpTrace {
                config,
                root_seed,
                records,
                crash_seed,
                crash_mask,
            },
            minimized_meta,
        })
    }

    /// Writes this document atomically to `path`.
    pub fn write_file(&self, path: impl AsRef<Path>) -> Result<(), Error> {
        let content = self.to_jsonl()?;
        fs::write(path, content.as_bytes()).map_err(|e| Error::Io(e.to_string()))
    }

    /// Reads and verifies a `.ftrace.jsonl` file from `path` with pre-allocation size caps.
    pub fn read_file(path: impl AsRef<Path>) -> Result<Self, Error> {
        let file = File::open(path).map_err(|e| Error::Io(e.to_string()))?;
        let meta = file.metadata().map_err(|e| Error::Io(e.to_string()))?;
        if meta.len() > MAX_FTRACE_FILE_BYTES {
            return Err(Error::TraceCorrupt);
        }
        Self::read_from(file)
    }

    /// Replays this trace under [`ReplayLimits::untrusted_default`] (`64 GiB` virtual capacity cap).
    pub fn replay_exact(&self) -> Result<ReplayOutcome, Error> {
        self.replay_exact_with_limits(ReplayLimits::untrusted_default())
    }

    /// Replays this trace under explicit [`ReplayLimits`], returning pre/post crash images and state hashes.
    pub fn replay_exact_with_limits(&self, limits: ReplayLimits) -> Result<ReplayOutcome, Error> {
        if let Some(cap) = limits.max_virtual_bytes {
            let virtual_bytes = u64::from(self.trace.config.max_sectors)
                .saturating_mul(self.trace.config.sector_size.bytes() as u64);
            if virtual_bytes > cap {
                return Err(Error::ReplayFailed(format!(
                    "trace virtual capacity {virtual_bytes} B exceeds ReplayLimits max_virtual_bytes {cap} B"
                )));
            }
        }
        let pre_crash = self.trace.replay()?;
        let pre_state_hash = pre_crash.state_hash();
        let (post_crash, receipt) = match &self.trace.crash_mask {
            Some(mask) => pre_crash.crash_fork_with_mask(self.trace.crash_seed, mask.clone()),
            None => pre_crash.crash_fork(self.trace.crash_seed),
        };
        let state_hash = post_crash.state_hash();
        Ok(ReplayOutcome {
            pre_crash,
            post_crash,
            receipt,
            pre_state_hash,
            state_hash,
            op_count: self.trace.records.len(),
        })
    }
}

/// Parses and replays a `.ftrace.jsonl` string under [`ReplayLimits::untrusted_default`].
pub fn replay_ftrace_jsonl(jsonl: &str) -> Result<ReplayOutcome, Error> {
    FtraceDocument::from_jsonl(jsonl)?.replay_exact()
}

/// Reads and replays a `.ftrace.jsonl` file under [`ReplayLimits::untrusted_default`].
pub fn replay_ftrace_file(path: impl AsRef<Path>) -> Result<ReplayOutcome, Error> {
    FtraceDocument::read_file(path)?.replay_exact()
}

fn push_checked_line(
    out: &mut String,
    line: &str,
    body_crc: &mut u32,
    line_count: &mut usize,
) -> Result<(), Error> {
    let line_bytes_with_nl = line.len().saturating_add(1);
    if line_bytes_with_nl > MAX_FTRACE_LINE_BYTES {
        return Err(Error::RecordLimitExceeded(
            line_bytes_with_nl.min(u32::MAX as usize) as u32,
        ));
    }
    let next_total = (out.len() as u64).saturating_add(line_bytes_with_nl as u64);
    if next_total > MAX_FTRACE_FILE_BYTES {
        return Err(Error::RecordLimitExceeded(u32::MAX));
    }
    *body_crc = crc32c_append(*body_crc, line.as_bytes());
    *body_crc = crc32c_append(*body_crc, b"\n");
    out.push_str(line);
    out.push('\n');
    *line_count += 1;
    Ok(())
}

fn encode_torn_policy(out: &mut String, policy: TornPolicy) {
    match policy {
        TornPolicy::AtomicSectorSubset => out.push_str("{\"kind\":\"atomic_sector_subset\"}"),
        TornPolicy::PrefixSectorsOnly => out.push_str("{\"kind\":\"prefix_sectors_only\"}"),
        TornPolicy::CorruptFinalTornSector(xor_mask) => {
            let _ = write!(
                out,
                "{{\"kind\":\"corrupt_final_torn_sector\",\"xor_mask\":{xor_mask}}}"
            );
        }
        TornPolicy::PartialSectorReorder => out.push_str("{\"kind\":\"partial_sector_reorder\"}"),
    }
}

fn decode_torn_policy(val: &JsonValue) -> Result<TornPolicy, Error> {
    let obj = val.as_object().map_err(|_| Error::TraceCorrupt)?;
    let kind = req_field(obj, "kind")
        .and_then(JsonValue::as_str)
        .map_err(|_| Error::TraceCorrupt)?;
    match kind {
        "atomic_sector_subset" => {
            check_exact_keys(obj, &["kind"]).map_err(|_| Error::TraceCorrupt)?;
            Ok(TornPolicy::AtomicSectorSubset)
        }
        "prefix_sectors_only" => {
            check_exact_keys(obj, &["kind"]).map_err(|_| Error::TraceCorrupt)?;
            Ok(TornPolicy::PrefixSectorsOnly)
        }
        "corrupt_final_torn_sector" => {
            check_exact_keys(obj, &["kind", "xor_mask"]).map_err(|_| Error::TraceCorrupt)?;
            let xor_mask = req_field(obj, "xor_mask")
                .and_then(JsonValue::as_u8)
                .map_err(|_| Error::TraceCorrupt)?;
            Ok(TornPolicy::CorruptFinalTornSector(xor_mask))
        }
        "partial_sector_reorder" => {
            check_exact_keys(obj, &["kind"]).map_err(|_| Error::TraceCorrupt)?;
            Ok(TornPolicy::PartialSectorReorder)
        }
        _ => Err(Error::TraceCorrupt),
    }
}

fn encode_header_line(out: &mut String, trace: &OpTrace) -> Result<(), Error> {
    let rec_count =
        u32::try_from(trace.records.len()).map_err(|_| Error::RecordLimitExceeded(u32::MAX))?;
    let _ = write!(
        out,
        "{{\"type\":\"header\",\"schema\":\"{FTRACE_SCHEMA_V1}\",\"sector_size\":{},\"max_sectors\":{},\"torn_policy\":",
        trace.config.sector_size.bytes(),
        trace.config.max_sectors
    );
    encode_torn_policy(out, trace.config.torn_policy);
    let _ = write!(
        out,
        ",\"require_parent_dir_sync\":{},\"root_seed\":\"{}\",\"crash_seed\":\"{}\",\"record_count\":{},\"payload_encoding\":\"hex\"}}",
        trace.config.require_parent_dir_sync,
        trace.root_seed,
        trace.crash_seed,
        rec_count
    );
    Ok(())
}

fn decode_header_line(
    obj: &BTreeMap<String, JsonValue>,
) -> Result<(SimConfig, u64, u64, u32), Error> {
    let schema = req_field(obj, "schema")
        .and_then(JsonValue::as_str)
        .map_err(|_| Error::TraceCorrupt)?;
    if schema != FTRACE_SCHEMA_V1 {
        let ver = schema
            .strip_prefix("ftrace.v")
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(0);
        return Err(Error::UnsupportedVersion(ver));
    }
    check_exact_keys(
        obj,
        &[
            "type",
            "schema",
            "sector_size",
            "max_sectors",
            "torn_policy",
            "require_parent_dir_sync",
            "root_seed",
            "crash_seed",
            "record_count",
            "payload_encoding",
        ],
    )
    .map_err(|_| Error::TraceCorrupt)?;

    let sec_bytes = req_field(obj, "sector_size")
        .and_then(JsonValue::as_u64)
        .map_err(|_| Error::TraceCorrupt)?;
    let sector_size = match sec_bytes {
        512 => SectorSize::B512,
        4096 => SectorSize::B4096,
        _ => return Err(Error::TraceCorrupt),
    };
    let max_sectors = req_field(obj, "max_sectors")
        .and_then(JsonValue::as_u32)
        .map_err(|_| Error::TraceCorrupt)?;
    let torn_policy =
        decode_torn_policy(req_field(obj, "torn_policy").map_err(|_| Error::TraceCorrupt)?)?;
    let require_parent_dir_sync = req_field(obj, "require_parent_dir_sync")
        .and_then(JsonValue::as_bool)
        .map_err(|_| Error::TraceCorrupt)?;
    let root_seed = req_field(obj, "root_seed")
        .and_then(JsonValue::as_u64_decimal_str)
        .map_err(|_| Error::TraceCorrupt)?;
    let crash_seed = req_field(obj, "crash_seed")
        .and_then(JsonValue::as_u64_decimal_str)
        .map_err(|_| Error::TraceCorrupt)?;
    let record_count = req_field(obj, "record_count")
        .and_then(JsonValue::as_u32)
        .map_err(|_| Error::TraceCorrupt)?;
    if record_count > MAX_TRACE_RECORDS {
        return Err(Error::RecordLimitExceeded(record_count));
    }
    let payload_encoding = req_field(obj, "payload_encoding")
        .and_then(JsonValue::as_str)
        .map_err(|_| Error::TraceCorrupt)?;
    if payload_encoding != "hex" {
        return Err(Error::TraceCorrupt);
    }

    Ok((
        SimConfig {
            sector_size,
            max_sectors,
            torn_policy,
            require_parent_dir_sync,
        },
        root_seed,
        crash_seed,
        record_count,
    ))
}

fn encode_mask_fields(
    out: &mut String,
    mask: &TornSectorMask,
    sector_size: SectorSize,
) -> Result<(), Error> {
    let bits = mask.bits();
    if bits.len() > MAX_TRACE_RECORDS as usize {
        return Err(Error::RecordLimitExceeded(
            bits.len().min(u32::MAX as usize) as u32,
        ));
    }
    let sec_bytes = sector_size.bytes();
    let _ = write!(out, "\"bit_len\":{},\"set_bits\":[", bits.len());
    let mut first = true;
    for (idx, &b) in bits.iter().enumerate() {
        if b {
            if !first {
                out.push(',');
            }
            first = false;
            let _ = write!(out, "{idx}");
        }
    }
    out.push_str("],\"corrupt_tail\":");
    let eff_tail = mask
        .corrupt_tail()
        .filter(|&(idx, xor)| xor != 0 && bits.get(idx).copied().unwrap_or(false));
    match eff_tail {
        Some((slot, xor_mask)) => {
            let _ = write!(out, "{{\"slot\":{slot},\"xor_mask\":{xor_mask}}}");
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"partial_splits\":[");
    let mut first_split = true;
    for (&slot, &prefix_bytes) in mask.partial_splits() {
        if bits.get(slot).copied().unwrap_or(false)
            && prefix_bytes > 0
            && usize::from(prefix_bytes) < sec_bytes
        {
            if !first_split {
                out.push(',');
            }
            first_split = false;
            let _ = write!(out, "{{\"slot\":{slot},\"prefix_bytes\":{prefix_bytes}}}");
        }
    }
    out.push_str("],\"dir_dentry_prefixes\":[");
    let mut first_dir = true;
    for (&dir_inode, &prefix_len) in mask.dir_dentry_prefixes() {
        if dir_inode > 0 && prefix_len > 0 {
            if let Ok(pref_u32) = u32::try_from(prefix_len) {
                if !first_dir {
                    out.push(',');
                }
                first_dir = false;
                let _ = write!(
                    out,
                    "{{\"dir_inode\":\"{dir_inode}\",\"prefix_len\":{pref_u32}}}"
                );
            }
        }
    }
    out.push(']');
    Ok(())
}

fn decode_mask_fields(
    obj: &BTreeMap<String, JsonValue>,
    sector_size: SectorSize,
) -> Result<TornSectorMask, Error> {
    let bit_len = req_field(obj, "bit_len")
        .and_then(JsonValue::as_u32)
        .map_err(|_| Error::TraceCorrupt)? as usize;
    if bit_len > MAX_TRACE_RECORDS as usize {
        return Err(Error::TraceCorrupt);
    }
    let set_bits_arr = req_field(obj, "set_bits")
        .and_then(JsonValue::as_array)
        .map_err(|_| Error::TraceCorrupt)?;
    let mut bits = vec![false; bit_len];
    let mut prev_bit: Option<usize> = None;
    for item in set_bits_arr {
        let idx = item.as_u32().map_err(|_| Error::TraceCorrupt)? as usize;
        if idx >= bit_len {
            return Err(Error::TraceCorrupt);
        }
        if let Some(prev) = prev_bit {
            if idx <= prev {
                return Err(Error::TraceCorrupt);
            }
        }
        prev_bit = Some(idx);
        bits[idx] = true;
    }

    let corrupt_tail = match req_field(obj, "corrupt_tail").map_err(|_| Error::TraceCorrupt)? {
        JsonValue::Null => None,
        JsonValue::Object(ct) => {
            check_exact_keys(ct, &["slot", "xor_mask"]).map_err(|_| Error::TraceCorrupt)?;
            let slot = req_field(ct, "slot")
                .and_then(JsonValue::as_u32)
                .map_err(|_| Error::TraceCorrupt)? as usize;
            let xor_mask = req_field(ct, "xor_mask")
                .and_then(JsonValue::as_u8)
                .map_err(|_| Error::TraceCorrupt)?;
            if slot >= bit_len || !bits[slot] || xor_mask == 0 {
                return Err(Error::TraceCorrupt);
            }
            Some((slot, xor_mask))
        }
        _ => return Err(Error::TraceCorrupt),
    };

    let sec_bytes = sector_size.bytes();
    let splits_arr = req_field(obj, "partial_splits")
        .and_then(JsonValue::as_array)
        .map_err(|_| Error::TraceCorrupt)?;
    let mut partial_splits = BTreeMap::new();
    let mut prev_slot: Option<usize> = None;
    for item in splits_arr {
        let so = item.as_object().map_err(|_| Error::TraceCorrupt)?;
        check_exact_keys(so, &["slot", "prefix_bytes"]).map_err(|_| Error::TraceCorrupt)?;
        let slot = req_field(so, "slot")
            .and_then(JsonValue::as_u32)
            .map_err(|_| Error::TraceCorrupt)? as usize;
        let prefix_bytes = req_field(so, "prefix_bytes")
            .and_then(JsonValue::as_u16)
            .map_err(|_| Error::TraceCorrupt)?;
        if slot >= bit_len
            || !bits[slot]
            || prefix_bytes == 0
            || usize::from(prefix_bytes) >= sec_bytes
        {
            return Err(Error::TraceCorrupt);
        }
        if let Some(prev) = prev_slot {
            if slot <= prev {
                return Err(Error::TraceCorrupt);
            }
        }
        prev_slot = Some(slot);
        partial_splits.insert(slot, prefix_bytes);
    }

    let dirs_arr = req_field(obj, "dir_dentry_prefixes")
        .and_then(JsonValue::as_array)
        .map_err(|_| Error::TraceCorrupt)?;
    let mut dir_prefixes = BTreeMap::new();
    let mut prev_dir: Option<u64> = None;
    for item in dirs_arr {
        let do_obj = item.as_object().map_err(|_| Error::TraceCorrupt)?;
        check_exact_keys(do_obj, &["dir_inode", "prefix_len"]).map_err(|_| Error::TraceCorrupt)?;
        let dir_ino = req_field(do_obj, "dir_inode")
            .and_then(JsonValue::as_u64_decimal_str)
            .map_err(|_| Error::TraceCorrupt)?;
        let prefix_len = req_field(do_obj, "prefix_len")
            .and_then(JsonValue::as_u32)
            .map_err(|_| Error::TraceCorrupt)? as usize;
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

    Ok(TornSectorMask::new(bits, corrupt_tail)
        .with_partial_splits(partial_splits)
        .with_dir_dentry_prefixes(dir_prefixes))
}

fn encode_crash_mask_line(
    out: &mut String,
    crash_seed: u64,
    mask: &TornSectorMask,
    sector_size: SectorSize,
) -> Result<(), Error> {
    let _ = write!(
        out,
        "{{\"type\":\"crash_mask\",\"crash_seed\":\"{crash_seed}\","
    );
    encode_mask_fields(out, mask, sector_size)?;
    out.push('}');
    Ok(())
}

fn decode_crash_mask_line(
    obj: &BTreeMap<String, JsonValue>,
    sector_size: SectorSize,
) -> Result<(u64, TornSectorMask), Error> {
    check_exact_keys(
        obj,
        &[
            "type",
            "crash_seed",
            "bit_len",
            "set_bits",
            "corrupt_tail",
            "partial_splits",
            "dir_dentry_prefixes",
        ],
    )
    .map_err(|_| Error::TraceCorrupt)?;
    let crash_seed = req_field(obj, "crash_seed")
        .and_then(JsonValue::as_u64_decimal_str)
        .map_err(|_| Error::TraceCorrupt)?;
    let mask = decode_mask_fields(obj, sector_size)?;
    Ok((crash_seed, mask))
}

fn encode_minimized_meta_line(out: &mut String, meta: &MinimizedMeta) {
    out.push_str("{\"type\":\"minimized_meta\",\"failure_message\":");
    write_json_str(out, &meta.failure_message);
    let _ = write!(
        out,
        ",\"original_op_count\":{},\"original_landed_bits\":{},\"evaluations\":{}}}",
        meta.original_op_count, meta.original_landed_bits, meta.evaluations
    );
}

fn decode_minimized_meta_line(obj: &BTreeMap<String, JsonValue>) -> Result<MinimizedMeta, Error> {
    check_exact_keys(
        obj,
        &[
            "type",
            "failure_message",
            "original_op_count",
            "original_landed_bits",
            "evaluations",
        ],
    )
    .map_err(|_| Error::TraceCorrupt)?;
    Ok(MinimizedMeta {
        failure_message: req_field(obj, "failure_message")
            .and_then(JsonValue::as_str)
            .map(str::to_owned)
            .map_err(|_| Error::TraceCorrupt)?,
        original_op_count: req_field(obj, "original_op_count")
            .and_then(JsonValue::as_usize)
            .map_err(|_| Error::TraceCorrupt)?,
        original_landed_bits: req_field(obj, "original_landed_bits")
            .and_then(JsonValue::as_usize)
            .map_err(|_| Error::TraceCorrupt)?,
        evaluations: req_field(obj, "evaluations")
            .and_then(JsonValue::as_usize)
            .map_err(|_| Error::TraceCorrupt)?,
    })
}

fn encode_op_line(
    out: &mut String,
    seq: u32,
    rec: &OpRecord,
    sector_size: SectorSize,
) -> Result<(), Error> {
    let _ = write!(
        out,
        "{{\"type\":\"op\",\"seq\":{seq},\"expected_ok\":{},\"op\":",
        rec.expected_ok
    );
    match &rec.kind {
        OpKind::CreateDir { path, all } => {
            out.push_str("\"create_dir\",\"path\":");
            write_json_str(out, path);
            let _ = write!(out, ",\"all\":{all}}}");
        }
        OpKind::Open { fd, path, opts } => {
            let _ = write!(out, "\"open\",\"fd\":{},\"path\":", fd.0);
            write_json_str(out, path);
            let _ = write!(
                out,
                ",\"opts\":{{\"read\":{},\"write\":{},\"create\":{},\"create_new\":{},\"truncate\":{},\"append\":{}}}}}",
                opts.read, opts.write, opts.create, opts.create_new, opts.truncate, opts.append
            );
        }
        OpKind::OpenDir { dir, path } => {
            let _ = write!(out, "\"open_dir\",\"dir\":{},\"path\":", dir.0);
            write_json_str(out, path);
            out.push('}');
        }
        OpKind::Close { fd } => {
            let _ = write!(out, "\"close\",\"fd\":{}}}", fd.0);
        }
        OpKind::CloseDir { dir } => {
            let _ = write!(out, "\"close_dir\",\"dir\":{}}}", dir.0);
        }
        OpKind::Pwrite { fd, offset, data } => {
            let dlen =
                u32::try_from(data.len()).map_err(|_| Error::RecordLimitExceeded(u32::MAX))?;
            // Reject oversized Pwrite hex before allocating the hex buffer!
            if data.len().saturating_mul(2).saturating_add(160) > MAX_FTRACE_LINE_BYTES {
                return Err(Error::RecordLimitExceeded(dlen));
            }
            let _ = write!(
                out,
                "\"pwrite\",\"fd\":{},\"offset\":\"{offset}\",\"data_len\":{dlen},\"data_crc32c\":",
                fd.0
            );
            write_crc32c_hex(out, crc32c(data));
            out.push_str(",\"data_hex\":\"");
            write_hex(out, data);
            out.push_str("\"}");
        }
        OpKind::SetLen { fd, size } => {
            let _ = write!(out, "\"set_len\",\"fd\":{},\"size\":\"{size}\"}}", fd.0);
        }
        OpKind::SyncData { fd } => {
            let _ = write!(out, "\"sync_data\",\"fd\":{}}}", fd.0);
        }
        OpKind::SyncAll { fd } => {
            let _ = write!(out, "\"sync_all\",\"fd\":{}}}", fd.0);
        }
        OpKind::SyncDir { dir } => {
            let _ = write!(out, "\"sync_dir\",\"dir\":{}}}", dir.0);
        }
        OpKind::Rename { from, to } => {
            out.push_str("\"rename\",\"from\":");
            write_json_str(out, from);
            out.push_str(",\"to\":");
            write_json_str(out, to);
            out.push('}');
        }
        OpKind::Unlink { path } => {
            out.push_str("\"unlink\",\"path\":");
            write_json_str(out, path);
            out.push('}');
        }
        OpKind::AdvanceClock { delta_ns } => {
            let _ = write!(out, "\"advance_clock\",\"delta_ns\":\"{delta_ns}\"}}");
        }
        OpKind::SetSchedule { schedule } => {
            if schedule.rules().len() > 65_536 {
                return Err(Error::RecordLimitExceeded(
                    schedule.rules().len().min(u32::MAX as usize) as u32,
                ));
            }
            out.push_str("\"set_schedule\",\"rules\":[");
            for (i, r) in schedule.rules().iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                match r {
                    FaultRule::Enospc {
                        after_sector_allocs,
                    } => {
                        let _ = write!(
                            out,
                            "{{\"kind\":\"enospc\",\"after_sector_allocs\":{after_sector_allocs}}}"
                        );
                    }
                    FaultRule::Eio {
                        path,
                        byte_range,
                        sync_only,
                    } => {
                        out.push_str("{\"kind\":\"eio\",\"path\":");
                        write_json_str(out, path);
                        let _ = write!(
                            out,
                            ",\"start\":\"{}\",\"end\":\"{}\",\"sync_only\":{sync_only}}}",
                            byte_range.0, byte_range.1
                        );
                    }
                    FaultRule::TornSector {
                        path,
                        sector_idx,
                        valid_prefix_bytes,
                    } => {
                        out.push_str("{\"kind\":\"torn_sector\",\"path\":");
                        write_json_str(out, path);
                        let _ = write!(
                            out,
                            ",\"sector_idx\":\"{sector_idx}\",\"valid_prefix_bytes\":{valid_prefix_bytes}}}"
                        );
                    }
                }
            }
            out.push_str("]}");
        }
        OpKind::Crash { crash_seed, mask } => {
            let _ = write!(out, "\"crash\",\"crash_seed\":\"{crash_seed}\",\"mask\":{{");
            encode_mask_fields(out, mask, sector_size)?;
            out.push_str("}}");
        }
        OpKind::Link { src, dst } => {
            out.push_str("\"link\",\"src\":");
            write_json_str(out, src);
            out.push_str(",\"dst\":");
            write_json_str(out, dst);
            out.push('}');
        }
        OpKind::Fallocate {
            fd,
            mode,
            offset,
            len,
        } => {
            let mode_s = match mode {
                FallocateMode::Allocate => "allocate",
                FallocateMode::KeepSize => "keep_size",
            };
            let _ = write!(
                out,
                "\"fallocate\",\"fd\":{},\"mode\":\"{mode_s}\",\"offset\":\"{offset}\",\"len\":\"{len}\"}}",
                fd.0
            );
        }
        OpKind::Ftruncate { fd, size } => {
            let _ = write!(out, "\"ftruncate\",\"fd\":{},\"size\":\"{size}\"}}", fd.0);
        }
    }
    Ok(())
}

fn decode_op_line(
    obj: &BTreeMap<String, JsonValue>,
    expected_seq: u32,
    sector_size: SectorSize,
) -> Result<OpRecord, Error> {
    let seq = req_field(obj, "seq")
        .and_then(JsonValue::as_u32)
        .map_err(|_| Error::TraceCorrupt)?;
    if seq != expected_seq {
        return Err(Error::TraceCorrupt);
    }
    let expected_ok = req_field(obj, "expected_ok")
        .and_then(JsonValue::as_bool)
        .map_err(|_| Error::TraceCorrupt)?;
    let op_name = req_field(obj, "op")
        .and_then(JsonValue::as_str)
        .map_err(|_| Error::TraceCorrupt)?;

    let kind = match op_name {
        "create_dir" => {
            check_exact_keys(obj, &["type", "seq", "expected_ok", "op", "path", "all"])
                .map_err(|_| Error::TraceCorrupt)?;
            OpKind::CreateDir {
                path: req_field(obj, "path")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned)
                    .map_err(|_| Error::TraceCorrupt)?,
                all: req_field(obj, "all")
                    .and_then(JsonValue::as_bool)
                    .map_err(|_| Error::TraceCorrupt)?,
            }
        }
        "open" => {
            check_exact_keys(
                obj,
                &["type", "seq", "expected_ok", "op", "fd", "path", "opts"],
            )
            .map_err(|_| Error::TraceCorrupt)?;
            let oo = req_field(obj, "opts")
                .and_then(JsonValue::as_object)
                .map_err(|_| Error::TraceCorrupt)?;
            check_exact_keys(
                oo,
                &[
                    "read",
                    "write",
                    "create",
                    "create_new",
                    "truncate",
                    "append",
                ],
            )
            .map_err(|_| Error::TraceCorrupt)?;
            OpKind::Open {
                fd: FileId(
                    req_field(obj, "fd")
                        .and_then(JsonValue::as_u32)
                        .map_err(|_| Error::TraceCorrupt)?,
                ),
                path: req_field(obj, "path")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned)
                    .map_err(|_| Error::TraceCorrupt)?,
                opts: OpenOpts {
                    read: req_field(oo, "read")
                        .and_then(JsonValue::as_bool)
                        .map_err(|_| Error::TraceCorrupt)?,
                    write: req_field(oo, "write")
                        .and_then(JsonValue::as_bool)
                        .map_err(|_| Error::TraceCorrupt)?,
                    create: req_field(oo, "create")
                        .and_then(JsonValue::as_bool)
                        .map_err(|_| Error::TraceCorrupt)?,
                    create_new: req_field(oo, "create_new")
                        .and_then(JsonValue::as_bool)
                        .map_err(|_| Error::TraceCorrupt)?,
                    truncate: req_field(oo, "truncate")
                        .and_then(JsonValue::as_bool)
                        .map_err(|_| Error::TraceCorrupt)?,
                    append: req_field(oo, "append")
                        .and_then(JsonValue::as_bool)
                        .map_err(|_| Error::TraceCorrupt)?,
                },
            }
        }
        "open_dir" => {
            check_exact_keys(obj, &["type", "seq", "expected_ok", "op", "dir", "path"])
                .map_err(|_| Error::TraceCorrupt)?;
            OpKind::OpenDir {
                dir: DirId(
                    req_field(obj, "dir")
                        .and_then(JsonValue::as_u32)
                        .map_err(|_| Error::TraceCorrupt)?,
                ),
                path: req_field(obj, "path")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned)
                    .map_err(|_| Error::TraceCorrupt)?,
            }
        }
        "close" => {
            check_exact_keys(obj, &["type", "seq", "expected_ok", "op", "fd"])
                .map_err(|_| Error::TraceCorrupt)?;
            OpKind::Close {
                fd: FileId(
                    req_field(obj, "fd")
                        .and_then(JsonValue::as_u32)
                        .map_err(|_| Error::TraceCorrupt)?,
                ),
            }
        }
        "close_dir" => {
            check_exact_keys(obj, &["type", "seq", "expected_ok", "op", "dir"])
                .map_err(|_| Error::TraceCorrupt)?;
            OpKind::CloseDir {
                dir: DirId(
                    req_field(obj, "dir")
                        .and_then(JsonValue::as_u32)
                        .map_err(|_| Error::TraceCorrupt)?,
                ),
            }
        }
        "pwrite" => {
            check_exact_keys(
                obj,
                &[
                    "type",
                    "seq",
                    "expected_ok",
                    "op",
                    "fd",
                    "offset",
                    "data_len",
                    "data_crc32c",
                    "data_hex",
                ],
            )
            .map_err(|_| Error::TraceCorrupt)?;
            let fd = FileId(
                req_field(obj, "fd")
                    .and_then(JsonValue::as_u32)
                    .map_err(|_| Error::TraceCorrupt)?,
            );
            let offset = req_field(obj, "offset")
                .and_then(JsonValue::as_u64_decimal_str)
                .map_err(|_| Error::TraceCorrupt)?;
            let data_len = req_field(obj, "data_len")
                .and_then(JsonValue::as_u32)
                .map_err(|_| Error::TraceCorrupt)? as usize;
            let data_crc = req_field(obj, "data_crc32c")
                .and_then(JsonValue::as_str)
                .and_then(parse_crc32c_hex)
                .map_err(|_| Error::TraceCorrupt)?;
            let data_hex = req_field(obj, "data_hex")
                .and_then(JsonValue::as_str)
                .map_err(|_| Error::TraceCorrupt)?;
            if data_hex.len() != data_len.saturating_mul(2) {
                return Err(Error::TraceCorrupt);
            }
            let data = decode_hex(data_hex).map_err(|_| Error::TraceCorrupt)?;
            if crc32c(&data) != data_crc {
                return Err(Error::TraceCorrupt);
            }
            OpKind::Pwrite { fd, offset, data }
        }
        "set_len" => {
            check_exact_keys(obj, &["type", "seq", "expected_ok", "op", "fd", "size"])
                .map_err(|_| Error::TraceCorrupt)?;
            OpKind::SetLen {
                fd: FileId(
                    req_field(obj, "fd")
                        .and_then(JsonValue::as_u32)
                        .map_err(|_| Error::TraceCorrupt)?,
                ),
                size: req_field(obj, "size")
                    .and_then(JsonValue::as_u64_decimal_str)
                    .map_err(|_| Error::TraceCorrupt)?,
            }
        }
        "sync_data" => {
            check_exact_keys(obj, &["type", "seq", "expected_ok", "op", "fd"])
                .map_err(|_| Error::TraceCorrupt)?;
            OpKind::SyncData {
                fd: FileId(
                    req_field(obj, "fd")
                        .and_then(JsonValue::as_u32)
                        .map_err(|_| Error::TraceCorrupt)?,
                ),
            }
        }
        "sync_all" => {
            check_exact_keys(obj, &["type", "seq", "expected_ok", "op", "fd"])
                .map_err(|_| Error::TraceCorrupt)?;
            OpKind::SyncAll {
                fd: FileId(
                    req_field(obj, "fd")
                        .and_then(JsonValue::as_u32)
                        .map_err(|_| Error::TraceCorrupt)?,
                ),
            }
        }
        "sync_dir" => {
            check_exact_keys(obj, &["type", "seq", "expected_ok", "op", "dir"])
                .map_err(|_| Error::TraceCorrupt)?;
            OpKind::SyncDir {
                dir: DirId(
                    req_field(obj, "dir")
                        .and_then(JsonValue::as_u32)
                        .map_err(|_| Error::TraceCorrupt)?,
                ),
            }
        }
        "rename" => {
            check_exact_keys(obj, &["type", "seq", "expected_ok", "op", "from", "to"])
                .map_err(|_| Error::TraceCorrupt)?;
            OpKind::Rename {
                from: req_field(obj, "from")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned)
                    .map_err(|_| Error::TraceCorrupt)?,
                to: req_field(obj, "to")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned)
                    .map_err(|_| Error::TraceCorrupt)?,
            }
        }
        "unlink" => {
            check_exact_keys(obj, &["type", "seq", "expected_ok", "op", "path"])
                .map_err(|_| Error::TraceCorrupt)?;
            OpKind::Unlink {
                path: req_field(obj, "path")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned)
                    .map_err(|_| Error::TraceCorrupt)?,
            }
        }
        "advance_clock" => {
            check_exact_keys(obj, &["type", "seq", "expected_ok", "op", "delta_ns"])
                .map_err(|_| Error::TraceCorrupt)?;
            OpKind::AdvanceClock {
                delta_ns: req_field(obj, "delta_ns")
                    .and_then(JsonValue::as_u64_decimal_str)
                    .map_err(|_| Error::TraceCorrupt)?,
            }
        }
        "set_schedule" => {
            check_exact_keys(obj, &["type", "seq", "expected_ok", "op", "rules"])
                .map_err(|_| Error::TraceCorrupt)?;
            let arr = req_field(obj, "rules")
                .and_then(JsonValue::as_array)
                .map_err(|_| Error::TraceCorrupt)?;
            if arr.len() > 65_536 {
                return Err(Error::TraceCorrupt);
            }
            let mut sched = FaultSchedule::new();
            for item in arr {
                let ro = item.as_object().map_err(|_| Error::TraceCorrupt)?;
                let kind = req_field(ro, "kind")
                    .and_then(JsonValue::as_str)
                    .map_err(|_| Error::TraceCorrupt)?;
                match kind {
                    "enospc" => {
                        check_exact_keys(ro, &["kind", "after_sector_allocs"])
                            .map_err(|_| Error::TraceCorrupt)?;
                        sched.push(FaultRule::Enospc {
                            after_sector_allocs: req_field(ro, "after_sector_allocs")
                                .and_then(JsonValue::as_u32)
                                .map_err(|_| Error::TraceCorrupt)?,
                        });
                    }
                    "eio" => {
                        check_exact_keys(ro, &["kind", "path", "start", "end", "sync_only"])
                            .map_err(|_| Error::TraceCorrupt)?;
                        sched.push(FaultRule::Eio {
                            path: req_field(ro, "path")
                                .and_then(JsonValue::as_str)
                                .map(str::to_owned)
                                .map_err(|_| Error::TraceCorrupt)?,
                            byte_range: (
                                req_field(ro, "start")
                                    .and_then(JsonValue::as_u64_decimal_str)
                                    .map_err(|_| Error::TraceCorrupt)?,
                                req_field(ro, "end")
                                    .and_then(JsonValue::as_u64_decimal_str)
                                    .map_err(|_| Error::TraceCorrupt)?,
                            ),
                            sync_only: req_field(ro, "sync_only")
                                .and_then(JsonValue::as_bool)
                                .map_err(|_| Error::TraceCorrupt)?,
                        });
                    }
                    "torn_sector" => {
                        check_exact_keys(ro, &["kind", "path", "sector_idx", "valid_prefix_bytes"])
                            .map_err(|_| Error::TraceCorrupt)?;
                        sched.push(FaultRule::TornSector {
                            path: req_field(ro, "path")
                                .and_then(JsonValue::as_str)
                                .map(str::to_owned)
                                .map_err(|_| Error::TraceCorrupt)?,
                            sector_idx: req_field(ro, "sector_idx")
                                .and_then(JsonValue::as_u64_decimal_str)
                                .map_err(|_| Error::TraceCorrupt)?,
                            valid_prefix_bytes: req_field(ro, "valid_prefix_bytes")
                                .and_then(JsonValue::as_u16)
                                .map_err(|_| Error::TraceCorrupt)?,
                        });
                    }
                    _ => return Err(Error::TraceCorrupt),
                }
            }
            OpKind::SetSchedule { schedule: sched }
        }
        "crash" => {
            check_exact_keys(
                obj,
                &["type", "seq", "expected_ok", "op", "crash_seed", "mask"],
            )
            .map_err(|_| Error::TraceCorrupt)?;
            let crash_seed = req_field(obj, "crash_seed")
                .and_then(JsonValue::as_u64_decimal_str)
                .map_err(|_| Error::TraceCorrupt)?;
            let mo = req_field(obj, "mask")
                .and_then(JsonValue::as_object)
                .map_err(|_| Error::TraceCorrupt)?;
            check_exact_keys(
                mo,
                &[
                    "bit_len",
                    "set_bits",
                    "corrupt_tail",
                    "partial_splits",
                    "dir_dentry_prefixes",
                ],
            )
            .map_err(|_| Error::TraceCorrupt)?;
            let mask = decode_mask_fields(mo, sector_size)?;
            OpKind::Crash { crash_seed, mask }
        }
        "link" => {
            check_exact_keys(obj, &["type", "seq", "expected_ok", "op", "src", "dst"])
                .map_err(|_| Error::TraceCorrupt)?;
            OpKind::Link {
                src: req_field(obj, "src")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned)
                    .map_err(|_| Error::TraceCorrupt)?,
                dst: req_field(obj, "dst")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned)
                    .map_err(|_| Error::TraceCorrupt)?,
            }
        }
        "fallocate" => {
            check_exact_keys(
                obj,
                &[
                    "type",
                    "seq",
                    "expected_ok",
                    "op",
                    "fd",
                    "mode",
                    "offset",
                    "len",
                ],
            )
            .map_err(|_| Error::TraceCorrupt)?;
            let mode = match req_field(obj, "mode")
                .and_then(JsonValue::as_str)
                .map_err(|_| Error::TraceCorrupt)?
            {
                "allocate" => FallocateMode::Allocate,
                "keep_size" => FallocateMode::KeepSize,
                _ => return Err(Error::TraceCorrupt),
            };
            OpKind::Fallocate {
                fd: FileId(
                    req_field(obj, "fd")
                        .and_then(JsonValue::as_u32)
                        .map_err(|_| Error::TraceCorrupt)?,
                ),
                mode,
                offset: req_field(obj, "offset")
                    .and_then(JsonValue::as_u64_decimal_str)
                    .map_err(|_| Error::TraceCorrupt)?,
                len: req_field(obj, "len")
                    .and_then(JsonValue::as_u64_decimal_str)
                    .map_err(|_| Error::TraceCorrupt)?,
            }
        }
        "ftruncate" => {
            check_exact_keys(obj, &["type", "seq", "expected_ok", "op", "fd", "size"])
                .map_err(|_| Error::TraceCorrupt)?;
            OpKind::Ftruncate {
                fd: FileId(
                    req_field(obj, "fd")
                        .and_then(JsonValue::as_u32)
                        .map_err(|_| Error::TraceCorrupt)?,
                ),
                size: req_field(obj, "size")
                    .and_then(JsonValue::as_u64_decimal_str)
                    .map_err(|_| Error::TraceCorrupt)?,
            }
        }
        _ => return Err(Error::TraceCorrupt),
    };

    Ok(OpRecord { kind, expected_ok })
}

#[allow(dead_code)]
fn _assert_io_error_unused(_: io::Error) {}
