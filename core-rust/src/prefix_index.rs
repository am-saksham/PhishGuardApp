use std::collections::BTreeSet;
use thiserror::Error;

const MAGIC: &[u8; 4] = b"PGPI";
const SUPPORTED_VERSION: u32 = 1;
const HEADER_LEN: usize = 12; // 4 (magic) + 4 (version) + 4 (count)

#[derive(Debug, Error)]
pub enum PrefixIndexError {
    #[error("invalid prefix index header")]
    InvalidHeader,
    #[error("unsupported prefix index version: {0}")]
    UnsupportedVersion(u32),
    #[error("truncated prefix index payload: expected {expected} bytes, got {actual}")]
    Truncated { expected: usize, actual: usize },
}

/// Sorted 4-byte SHA-256 prefix store enabling O(log N) binary search in sub-millisecond time.
#[derive(Debug, Clone, Default)]
pub struct PrefixIndex {
    prefixes: Vec<u32>,
}

impl PrefixIndex {
    pub fn empty() -> Self {
        Self {
            prefixes: Vec::new(),
        }
    }

    pub fn from_prefixes(raw: &[[u8; 4]]) -> Self {
        let mut prefixes: Vec<u32> = raw.iter().map(|p| u32::from_be_bytes(*p)).collect();
        prefixes.sort_unstable();
        prefixes.dedup();
        Self { prefixes }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PrefixIndexError> {
        if bytes.len() < HEADER_LEN || &bytes[0..4] != MAGIC {
            return Err(PrefixIndexError::InvalidHeader);
        }
        let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if version != SUPPORTED_VERSION {
            return Err(PrefixIndexError::UnsupportedVersion(version));
        }
        let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let expected = HEADER_LEN + count * 4;
        if bytes.len() != expected {
            return Err(PrefixIndexError::Truncated {
                expected,
                actual: bytes.len(),
            });
        }
        let mut prefixes = Vec::with_capacity(count);
        let (chunks, _) = bytes[HEADER_LEN..].as_chunks::<4>();
        for chunk in chunks {
            prefixes.push(u32::from_be_bytes(*chunk));
        }
        // Guarantee sorted order even if an external file had unsorted entries.
        if !prefixes.windows(2).all(|w| w[0] <= w[1]) {
            prefixes.sort_unstable();
            prefixes.dedup();
        }
        Ok(Self { prefixes })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.prefixes.len() * 4);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&SUPPORTED_VERSION.to_le_bytes());
        out.extend_from_slice(&(self.prefixes.len() as u32).to_le_bytes());
        for &p in &self.prefixes {
            out.extend_from_slice(&p.to_be_bytes());
        }
        out
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.prefixes.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }

    #[inline]
    pub fn contains_prefix(&self, prefix_4b: &[u8; 4]) -> bool {
        let key = u32::from_be_bytes(*prefix_4b);
        self.prefixes.binary_search(&key).is_ok()
    }

    pub fn apply_delta(&mut self, additions: &[[u8; 4]], removals: &[[u8; 4]]) {
        let mut set: BTreeSet<u32> = self.prefixes.iter().copied().collect();
        for rem in removals {
            set.remove(&u32::from_be_bytes(*rem));
        }
        for add in additions {
            set.insert(u32::from_be_bytes(*add));
        }
        self.prefixes = set.into_iter().collect();
    }
}
