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
}

/// Bitmask of pending un-`fsync`ed sector/metadata operations materialized during a power cut.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TornSectorMask {
    bits: Vec<bool>,
    corrupt_tail: Option<(usize, u8)>,
}

impl TornSectorMask {
    /// Creates an explicit mask (used by replay and `ddmin` mask shrinking).
    pub fn new(bits: Vec<bool>, corrupt_tail: Option<(usize, u8)>) -> Self {
        let corrupt_tail =
            corrupt_tail.filter(|&(idx, xor)| xor != 0 && bits.get(idx).copied().unwrap_or(false));
        Self { bits, corrupt_tail }
    }

    /// Deterministically samples a crash writeback mask for `count` pending dirty sector writes.
    pub fn sample(policy: TornPolicy, root_seed: u64, crash_seed: u64, count: usize) -> Self {
        let all_writes = vec![true; count];
        Self::sample_with_kinds(policy, root_seed, crash_seed, &all_writes)
    }

    /// Samples a crash writeback mask knowing which dirty ops are sector writes (`true`) vs size metadata (`false`).
    pub(crate) fn sample_with_kinds(
        policy: TornPolicy,
        root_seed: u64,
        crash_seed: u64,
        is_sector_write: &[bool],
    ) -> Self {
        let count = is_sector_write.len();
        if count == 0 {
            return Self {
                bits: Vec::new(),
                corrupt_tail: None,
            };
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
        }
        Self { bits, corrupt_tail }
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
