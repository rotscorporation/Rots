//! Tipo Hash256 de 32 bytes para identificadores compactos en ROTS.

use core::fmt;
use core::str::FromStr;

use crate::error::CryptoHashError;

/// Digest criptográfico de 256 bits (32 bytes).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Hash256(pub [u8; 32]);

impl Hash256 {
    pub const ZERO: Self = Self([0u8; 32]);
    pub const BYTE_SIZE: usize = 32;

    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoHashError> {
        if slice.len() != Self::BYTE_SIZE {
            return Err(CryptoHashError::InvalidLength {
                expected: Self::BYTE_SIZE,
                found: slice.len(),
            });
        }
        let mut buf = [0u8; 32];
        buf.copy_from_slice(slice);
        Ok(Self(buf))
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for byte in &self.0 {
            use core::fmt::Write;
            let _ = write!(s, "{byte:02x}");
        }
        s
    }

    #[inline]
    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 32]
    }
}

impl AsRef<[u8]> for Hash256 {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl fmt::Debug for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash256({})", self.to_hex())
    }
}

impl FromStr for Hash256 {
    type Err = CryptoHashError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.len() != 64 {
            return Err(CryptoHashError::InvalidLength {
                expected: 64,
                found: s.len(),
            });
        }
        if !s.is_ascii() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CryptoHashError::InvalidHexFormat);
        }

        let mut bytes = [0u8; 32];
        for i in 0..32 {
            let hex_slice = &s[i * 2..i * 2 + 2];
            bytes[i] = u8::from_str_radix(hex_slice, 16)
                .map_err(|_| CryptoHashError::InvalidHexFormat)?;
        }

        Ok(Self(bytes))
    }
}

impl From<[u8; 32]> for Hash256 {
    #[inline]
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}
