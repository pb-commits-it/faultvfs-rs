use std::io::{self, ErrorKind};

use crate::geometry::canonicalize_path;

/// Deterministic storage fault rule evaluated by [`FaultSchedule`].
///
/// ### Open-FD Path-Matching Semantics Across `rename` and `unlink`
/// Path-targeted rules (`Eio` and `TornSector`) match the **current live canonical namespace path**
/// associated with an open [`crate::FileId`]:
/// - Renaming `from -> to` updates any open file descriptors bound to `from` on the moved inode so
///   subsequent `pwrite`, `sync_data`, and `sync_all` calls match rules targeting `to`.
/// - Any open file descriptors bound to a replaced destination inode (or an `unlink`ed inode whose
///   `nlink` drops to `0`) become anonymous unlinked handles and no longer match path rules.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum FaultRule {
    /// Fails sector growth with `StorageFull` (`ENOSPC`) once `after_sector_allocs` allocations succeed.
    Enospc { after_sector_allocs: u32 },
    /// Injects `EIO` (`ErrorKind::Other`) on matching `(canonical_path, byte_range)` writes or syncs.
    Eio {
        path: String,
        byte_range: (u64, u64),
        sync_only: bool,
    },
    /// Partially writes `valid_prefix_bytes` into `sector_idx` on `path` and returns `EIO`.
    TornSector {
        path: String,
        sector_idx: u64,
        valid_prefix_bytes: u16,
    },
}

impl FaultRule {
    /// Returns `ENOSPC` after `after_sector_allocs` newly allocated sectors.
    pub fn enospc_after(after_sector_allocs: u32) -> Self {
        Self::Enospc {
            after_sector_allocs,
        }
    }

    /// Injects `EIO` on `pwrite` or `sync_*` overlapping `byte_range` of `path`.
    pub fn eio_on_write(path: impl AsRef<str>, byte_range: (u64, u64)) -> Self {
        Self::Eio {
            path: normalize_rule_path(path.as_ref()),
            byte_range,
            sync_only: false,
        }
    }

    /// Injects `EIO` on `sync_data`/`sync_all` when `path` has dirty/live bytes overlapping `byte_range`.
    pub fn eio_on_sync(path: impl AsRef<str>, byte_range: (u64, u64)) -> Self {
        Self::Eio {
            path: normalize_rule_path(path.as_ref()),
            byte_range,
            sync_only: true,
        }
    }

    /// Writes `valid_prefix_bytes` of `sector_idx` on `path` and fails the `pwrite` with `EIO`.
    pub fn torn_sector(path: impl AsRef<str>, sector_idx: u64, valid_prefix_bytes: u16) -> Self {
        Self::TornSector {
            path: normalize_rule_path(path.as_ref()),
            sector_idx,
            valid_prefix_bytes,
        }
    }
}

pub(crate) fn normalize_rule_path(raw: &str) -> String {
    match canonicalize_path(raw) {
        Ok(segs) if segs.is_empty() => String::from("/"),
        Ok(segs) => format!("/{}", segs.join("/")),
        Err(_) => raw.to_owned(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriteFaultAction {
    Allow,
    FailEio,
    PartialWriteThenEio(usize),
}

/// Ordered deterministic fault injection schedule attached to [`crate::SimFs`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FaultSchedule {
    rules: Vec<FaultRule>,
    sector_allocs_seen: u32,
}

impl FaultSchedule {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_rule(mut self, rule: FaultRule) -> Self {
        self.rules.push(rule);
        self
    }

    pub fn push(&mut self, rule: FaultRule) {
        self.rules.push(rule);
    }

    pub fn rules(&self) -> &[FaultRule] {
        &self.rules
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub(crate) fn check_sector_growth(&mut self, newly_needed: u32) -> io::Result<()> {
        if newly_needed == 0 {
            return Ok(());
        }
        let next_total = self.sector_allocs_seen.saturating_add(newly_needed);
        for rule in &self.rules {
            if let FaultRule::Enospc {
                after_sector_allocs,
            } = rule
            {
                if next_total > *after_sector_allocs {
                    return Err(io::Error::new(
                        ErrorKind::StorageFull,
                        "scheduled ENOSPC on sector growth",
                    ));
                }
            }
        }
        self.sector_allocs_seen = next_total;
        Ok(())
    }

    pub(crate) fn evaluate_pwrite(
        &self,
        canon_path: &str,
        offset: u64,
        len: usize,
        sec_bytes: usize,
    ) -> WriteFaultAction {
        if len == 0 {
            return WriteFaultAction::Allow;
        }
        let end = offset.saturating_add(len as u64);
        for rule in &self.rules {
            match rule {
                FaultRule::Eio {
                    path,
                    byte_range,
                    sync_only: false,
                } if normalize_rule_path(path) == canon_path
                    && ranges_overlap((offset, end), *byte_range) =>
                {
                    return WriteFaultAction::FailEio;
                }
                FaultRule::TornSector {
                    path,
                    sector_idx,
                    valid_prefix_bytes,
                } if normalize_rule_path(path) == canon_path => {
                    let sec_start = sector_idx.saturating_mul(sec_bytes as u64);
                    let sec_end = sec_start.saturating_add(sec_bytes as u64);
                    if ranges_overlap((offset, end), (sec_start, sec_end)) {
                        let tear_at = sec_start.saturating_add(*valid_prefix_bytes as u64);
                        let prefix = tear_at.saturating_sub(offset).min(len as u64) as usize;
                        return WriteFaultAction::PartialWriteThenEio(prefix);
                    }
                }
                _ => {}
            }
        }
        WriteFaultAction::Allow
    }

    pub(crate) fn check_sync(
        &self,
        canon_path: &str,
        dirty_span: Option<(u64, u64)>,
    ) -> io::Result<()> {
        let Some(span) = dirty_span else {
            return Ok(());
        };
        for rule in &self.rules {
            if let FaultRule::Eio {
                path, byte_range, ..
            } = rule
            {
                if normalize_rule_path(path) == canon_path && ranges_overlap(span, *byte_range) {
                    return Err(io::Error::other("scheduled EIO on sync barrier"));
                }
            }
        }
        Ok(())
    }
}

#[inline]
fn ranges_overlap(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}
