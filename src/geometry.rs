use std::collections::BTreeMap;
use std::io::{self, ErrorKind};

/// Physical or logical atomic sector geometry simulated by [`crate::SimFs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SectorSize {
    /// Legacy / sub-page NVMe 512-byte atomic sector.
    B512 = 512,
    /// Advanced Format 4096-byte atomic sector.
    B4096 = 4096,
}

impl SectorSize {
    /// Sector size in bytes (`512` or `4096`).
    #[inline]
    pub const fn bytes(self) -> usize {
        self as usize
    }

    /// Power-of-two bit shift (`9` for 512 B, `12` for 4096 B).
    #[inline]
    pub const fn shift(self) -> u8 {
        match self {
            Self::B512 => 9,
            Self::B4096 => 12,
        }
    }

    /// Reconstructs [`SectorSize`] from wire `sector_shift`.
    #[inline]
    pub const fn from_shift(shift: u8) -> Option<Self> {
        match shift {
            9 => Some(Self::B512),
            12 => Some(Self::B4096),
            _ => None,
        }
    }
}

/// Power-cut writeback and sector-tearing model for un-`fsync`ed writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TornPolicy {
    /// Arbitrary bitmask of sectors in un-`fsync`ed writes land on disk.
    AtomicSectorSubset,
    /// Contiguous prefix `[0..k]` of pending sector writes land before power cut.
    PrefixSectorsOnly,
    /// Prefix lands and the partially written tail sector has non-zero XOR mask applied.
    CorruptFinalTornSector(u8),
    /// Cross-file out-of-order writeback, sub-sector byte-prefix partial tears, and per-directory
    /// partial dentry prefixes with 100% of crash decisions resident inside [`TornSectorMask`].
    ///
    /// Note: cross-directory `rename` is decomposed into independent source-unlink and
    /// destination-create dentry ops, so a power cut where only the source directory flushes can
    /// produce a model-only outcome where neither name survives (stricter than journaling
    /// filesystems that commit cross-directory renames in a single transaction).
    PartialSectorReorder,
}

/// Bitmask of pending un-`fsync`ed sector/metadata operations materialized during a power cut.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TornSectorMask {
    bits: Vec<bool>,
    corrupt_tail: Option<(usize, u8)>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "BTreeMap::is_empty")
    )]
    partial_splits: BTreeMap<usize, u16>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "BTreeMap::is_empty")
    )]
    dir_dentry_prefixes: BTreeMap<u64, usize>,
}

impl TornSectorMask {
    /// Creates an explicit mask (used by replay and `ddmin` mask shrinking).
    pub fn new(bits: Vec<bool>, corrupt_tail: Option<(usize, u8)>) -> Self {
        let corrupt_tail =
            corrupt_tail.filter(|&(idx, xor)| xor != 0 && bits.get(idx).copied().unwrap_or(false));
        Self {
            bits,
            corrupt_tail,
            partial_splits: BTreeMap::new(),
            dir_dentry_prefixes: BTreeMap::new(),
        }
    }

    /// Attaches per-slot sub-sector byte-prefix split points (`1 <= split < sector_size`) for
    /// [`TornPolicy::PartialSectorReorder`]. Entries targeting unlanded slots or `split == 0` are
    /// ignored here; trace encoders also omit splits `>= sector_size` canonically to match crash
    /// materialization semantics.
    pub fn with_partial_splits(mut self, partial_splits: BTreeMap<usize, u16>) -> Self {
        self.partial_splits = partial_splits
            .into_iter()
            .filter(|&(idx, split)| split > 0 && self.bits.get(idx).copied().unwrap_or(false))
            .collect();
        self
    }

    /// Attaches per-directory pending dentry prefix lengths (`dir_inode -> prefix_len`) for
    /// [`TornPolicy::PartialSectorReorder`]. Zero inode IDs, zero-length prefixes, and prefix
    /// lengths exceeding `u32::MAX` are omitted canonically.
    pub fn with_dir_dentry_prefixes(mut self, dir_dentry_prefixes: BTreeMap<u64, usize>) -> Self {
        self.dir_dentry_prefixes = dir_dentry_prefixes
            .into_iter()
            .filter(|&(dir_ino, prefix)| dir_ino > 0 && prefix > 0 && u32::try_from(prefix).is_ok())
            .collect();
        self
    }

    /// Deterministically samples a crash writeback mask for `count` pending dirty sector writes.
    pub fn sample(policy: TornPolicy, root_seed: u64, crash_seed: u64, count: usize) -> Self {
        let all_writes = vec![true; count];
        Self::sample_with_kinds(policy, root_seed, crash_seed, &all_writes)
    }

    /// Deterministically samples a full mask-resident [`TornPolicy::PartialSectorReorder`] crash mask
    /// covering cross-file dirty op slots, sub-sector partial tear splits, and per-directory dentry prefixes.
    pub fn sample_partial_reorder(
        root_seed: u64,
        crash_seed: u64,
        sector_size: SectorSize,
        is_sector_write: &[bool],
        dirty_dirs: &[(u64, usize)],
    ) -> Self {
        let count = is_sector_write.len();
        if count == 0 && dirty_dirs.is_empty() {
            return Self::new(Vec::new(), None);
        }
        let mut rng = SplitMix64::new(
            root_seed ^ crash_seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x517C_C1B7_2722_0A95,
        );
        let _ = rng.next_u64();

        let mut bits = vec![false; count];
        if count > 0 {
            match rng.next_usize(8) {
                0 => {}
                1 => {
                    let idx = if count > 1 {
                        1 + rng.next_usize(count - 1)
                    } else {
                        0
                    };
                    bits[idx] = true;
                }
                2 => {
                    let k = if count > 1 {
                        1 + rng.next_usize(count - 1)
                    } else {
                        1
                    };
                    bits[..k].fill(true);
                }
                3 => {
                    let k = if count > 1 {
                        1 + rng.next_usize(count - 1)
                    } else {
                        0
                    };
                    bits[k..].fill(true);
                }
                _ => {
                    let mut word = 0u64;
                    for (i, slot) in bits.iter_mut().enumerate() {
                        if i % 64 == 0 {
                            word = rng.next_u64();
                        }
                        *slot = ((word >> (i % 64)) & 1) == 1;
                    }
                }
            }
        }

        let sec_bytes = sector_size.bytes();
        let mut partial_splits = BTreeMap::new();
        let landed_writes: Vec<usize> = is_sector_write
            .iter()
            .enumerate()
            .filter_map(|(i, &is_w)| (is_w && bits[i]).then_some(i))
            .collect();
        if !landed_writes.is_empty() && sec_bytes > 1 && rng.next_usize(4) != 0 {
            for &slot in &landed_writes {
                if (rng.next_u64() & 1) == 1 {
                    let split = (1 + rng.next_usize(sec_bytes - 1)) as u16;
                    partial_splits.insert(slot, split);
                }
            }
            if partial_splits.is_empty() {
                let chosen = landed_writes[rng.next_usize(landed_writes.len())];
                let split = (1 + rng.next_usize(sec_bytes - 1)) as u16;
                partial_splits.insert(chosen, split);
            }
        }

        let mut dir_dentry_prefixes = BTreeMap::new();
        for &(dir_ino, pending_len) in dirty_dirs {
            if dir_ino > 0 && pending_len > 0 {
                let k_dir = rng.next_usize(pending_len + 1);
                if k_dir > 0 {
                    dir_dentry_prefixes.insert(dir_ino, k_dir);
                }
            }
        }

        Self {
            bits,
            corrupt_tail: None,
            partial_splits,
            dir_dentry_prefixes,
        }
    }

    /// Samples a crash writeback mask knowing which dirty ops are sector writes (`true`) vs size metadata (`false`).
    pub(crate) fn sample_with_kinds(
        policy: TornPolicy,
        root_seed: u64,
        crash_seed: u64,
        is_sector_write: &[bool],
    ) -> Self {
        if policy == TornPolicy::PartialSectorReorder {
            return Self::sample_partial_reorder(
                root_seed,
                crash_seed,
                SectorSize::B512,
                is_sector_write,
                &[],
            );
        }
        let count = is_sector_write.len();
        if count == 0 {
            return Self::new(Vec::new(), None);
        }
        let mut rng = SplitMix64::new(root_seed ^ crash_seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let _ = rng.next_u64();
        let mut bits = vec![false; count];
        let mut corrupt_tail = None;

        match policy {
            TornPolicy::AtomicSectorSubset => match rng.next_usize(8) {
                0 => {}
                1 => {
                    let idx = if count > 1 {
                        1 + rng.next_usize(count - 1)
                    } else {
                        0
                    };
                    bits[idx] = true;
                }
                2 => {
                    let k = if count > 1 {
                        1 + rng.next_usize(count - 1)
                    } else {
                        1
                    };
                    bits[..k].fill(true);
                }
                3 => {
                    let k = if count > 1 {
                        1 + rng.next_usize(count - 1)
                    } else {
                        0
                    };
                    bits[k..].fill(true);
                }
                _ => {
                    let mut word = 0u64;
                    for (i, slot) in bits.iter_mut().enumerate() {
                        if i % 64 == 0 {
                            word = rng.next_u64();
                        }
                        *slot = ((word >> (i % 64)) & 1) == 1;
                    }
                }
            },
            TornPolicy::PrefixSectorsOnly => {
                let k = rng.next_usize(count + 1);
                bits[..k].fill(true);
            }
            TornPolicy::CorruptFinalTornSector(mask) => {
                let eff = if mask == 0 { 0xFF } else { mask };
                let write_idxs: Vec<usize> = is_sector_write
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &w)| w.then_some(i))
                    .collect();
                if write_idxs.is_empty() {
                    let k = rng.next_usize(count + 1);
                    bits[..k].fill(true);
                } else {
                    let chosen = write_idxs[rng.next_usize(write_idxs.len())];
                    bits[..=chosen].fill(true);
                    corrupt_tail = Some((chosen, eff));
                }
            }
            TornPolicy::PartialSectorReorder => unreachable!("handled above"),
        }
        Self {
            bits,
            corrupt_tail,
            partial_splits: BTreeMap::new(),
            dir_dentry_prefixes: BTreeMap::new(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.bits.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.bits.is_empty()
    }

    #[inline]
    pub fn bits(&self) -> &[bool] {
        &self.bits
    }

    #[inline]
    pub fn is_landed(&self, idx: usize) -> bool {
        self.bits.get(idx).copied().unwrap_or(false)
    }

    #[inline]
    pub fn landed_count(&self) -> usize {
        self.bits.iter().filter(|&&b| b).count()
    }

    #[inline]
    pub fn set_bit_indices(&self) -> Vec<usize> {
        self.bits
            .iter()
            .enumerate()
            .filter_map(|(i, &b)| b.then_some(i))
            .collect()
    }

    #[inline]
    pub fn corrupt_tail(&self) -> Option<(usize, u8)> {
        self.corrupt_tail
    }

    #[inline]
    pub fn partial_splits(&self) -> &BTreeMap<usize, u16> {
        &self.partial_splits
    }

    #[inline]
    pub fn partial_split(&self, idx: usize) -> Option<u16> {
        self.partial_splits.get(&idx).copied()
    }

    #[inline]
    pub fn dir_dentry_prefixes(&self) -> &BTreeMap<u64, usize> {
        &self.dir_dentry_prefixes
    }

    #[inline]
    pub fn dir_dentry_prefix(&self, dir_ino: u64) -> usize {
        self.dir_dentry_prefixes.get(&dir_ino).copied().unwrap_or(0)
    }
}

/// Deterministic Sebastiano Vigna `SplitMix64` PRNG (`0` external dependencies).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Creates a deterministic generator from `seed`.
    #[inline]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Returns the internal state word.
    #[inline]
    pub const fn state(&self) -> u64 {
        self.state
    }

    /// Advances the state and returns the next 64-bit pseudorandom word.
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Returns a bounded index in `0..bound` (or `0` when `bound <= 1`).
    #[inline]
    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            0
        } else {
            (self.next_u64() % (bound as u64)) as usize
        }
    }
}

/// Canonicalizes a VFS path into clean segment names under `/`, rejecting `..` root escapes.
pub(crate) fn canonicalize_path(path: &str) -> io::Result<Vec<String>> {
    if path.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidInput, "empty path"));
    }
    if path.as_bytes().contains(&0) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "path contains NUL byte",
        ));
    }

    let mut stack: Vec<String> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        "path escapes VFS root",
                    ));
                }
            }
            name => stack.push(name.to_owned()),
        }
    }
    Ok(stack)
}

/// Splits canonicalized path segments into `(parent_segments, leaf_name)`.
pub(crate) fn split_parent(segments: &[String]) -> io::Result<(&[String], &str)> {
    let (leaf, parent) = segments
        .split_last()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "operation invalid on root '/'"))?;
    Ok((parent, leaf.as_str()))
}
