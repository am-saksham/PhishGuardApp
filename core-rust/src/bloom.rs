use sha2::{Digest, Sha256};
use thiserror::Error;

const MAGIC: &[u8; 4] = b"PGBF";
const SUPPORTED_VERSION: u32 = 1;
const HEADER_LEN: usize = 20; // 4 (magic) + 4 (version) + 8 (num_bits) + 4 (num_hashes)

#[derive(Debug, Error)]
pub enum BloomError {
    #[error("invalid bloom header")]
    InvalidHeader,
    #[error("unsupported bloom version: {0}")]
    UnsupportedVersion(u32),
    #[error("truncated bloom payload: expected {expected} bytes, got {actual}")]
    Truncated { expected: usize, actual: usize },
}

#[derive(Debug, Clone)]
pub struct BloomFilter {
    num_bits: u64,
    num_hashes: u32,
    bits: Vec<u8>,
}

impl BloomFilter {
    pub fn new(expected_items: usize, fpr: f64) -> Self {
        let n = expected_items.max(1) as f64;
        let p = fpr.clamp(1e-9, 0.5);
        let ln2_sq = std::f64::consts::LN_2 * std::f64::consts::LN_2;
        let raw_bits = (-(n * p.ln()) / ln2_sq).ceil() as u64;
        let num_bits = raw_bits.max(64).div_ceil(8) * 8;
        let num_hashes = (((num_bits as f64) / n) * std::f64::consts::LN_2)
            .round()
            .max(1.0) as u32;
        Self {
            num_bits,
            num_hashes,
            bits: vec![0u8; (num_bits / 8) as usize],
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BloomError> {
        if bytes.len() < HEADER_LEN || &bytes[0..4] != MAGIC {
            return Err(BloomError::InvalidHeader);
        }
        let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if version != SUPPORTED_VERSION {
            return Err(BloomError::UnsupportedVersion(version));
        }
        let num_bits = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let num_hashes = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
        if num_bits == 0 || !num_bits.is_multiple_of(8) || num_hashes == 0 {
            return Err(BloomError::InvalidHeader);
        }
        let expected_payload = (num_bits / 8) as usize;
        let expected_total = HEADER_LEN + expected_payload;
        if bytes.len() != expected_total {
            return Err(BloomError::Truncated {
                expected: expected_total,
                actual: bytes.len(),
            });
        }
        Ok(Self {
            num_bits,
            num_hashes,
            bits: bytes[HEADER_LEN..].to_vec(),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.bits.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&SUPPORTED_VERSION.to_le_bytes());
        out.extend_from_slice(&self.num_bits.to_le_bytes());
        out.extend_from_slice(&self.num_hashes.to_le_bytes());
        out.extend_from_slice(&self.bits);
        out
    }

    #[inline]
    fn pair_hashes(item: &str) -> (u64, u64) {
        let digest = Sha256::digest(item.to_ascii_lowercase().as_bytes());
        let h1 = u64::from_le_bytes(digest[0..8].try_into().unwrap());
        let h2 = u64::from_le_bytes(digest[8..16].try_into().unwrap());
        (h1, h2)
    }

    pub fn insert(&mut self, item: &str) {
        let (h1, h2) = Self::pair_hashes(item);
        let h1_m = h1 % self.num_bits;
        let h2_m = h2 % self.num_bits;
        for i in 0..self.num_hashes {
            let bit_idx = ((h1_m + (i as u64) * h2_m) % self.num_bits) as usize;
            self.bits[bit_idx >> 3] |= 1u8 << (bit_idx & 7);
        }
    }

    #[inline]
    pub fn contains(&self, item: &str) -> bool {
        if item.is_empty() {
            return false;
        }
        let (h1, h2) = Self::pair_hashes(item);
        let h1_m = h1 % self.num_bits;
        let h2_m = h2 % self.num_bits;
        for i in 0..self.num_hashes {
            let bit_idx = ((h1_m + (i as u64) * h2_m) % self.num_bits) as usize;
            if (self.bits[bit_idx >> 3] & (1u8 << (bit_idx & 7))) == 0 {
                return false;
            }
        }
        true
    }
}
