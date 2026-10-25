//! Tipo Hash512 de 64 bytes para seguridad criptográfica post-cuántica sobredimensionada.

use core::fmt;
use core::str::FromStr;

use crate::error::CryptoHashError;

/// Digest criptográfico de 512 bits (64 bytes).
/// Ofrece 256 bits de resistencia post-cuántica contra ataques de colisión (Grover).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash512(pub [u8; 64]);

impl Default for Hash512 {
    #[inline]
    fn default() -> Self {
        Self::ZERO
    }
}

impl Hash512 {
    /// Constante con todos los bytes en cero.
    pub const ZERO: Self = Self([0u8; 64]);

    /// Tamaño en bytes (64 bytes = 512 bits).
    pub const BYTE_SIZE: usize = 64;

    /// Construye un Hash512 a partir de un arreglo estático de 64 bytes.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Intenta construir un Hash512 desde un slice de bytes.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoHashError> {
        if slice.len() != Self::BYTE_SIZE {
            return Err(CryptoHashError::InvalidLength {
                expected: Self::BYTE_SIZE,
                found: slice.len(),
            });
        }
        let mut buf = [0u8; 64];
        buf.copy_from_slice(slice);
        Ok(Self(buf))
    }

    /// Retorna una referencia a los 64 bytes subyacentes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// Devuelve los bytes consumiendo la estructura.
    #[inline]
    pub fn into_bytes(self) -> [u8; 64] {
        self.0
    }

    /// Devuelve la representación hexadecimal en minúsculas (128 caracteres).
    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(128);
        for byte in &self.0 {
            use core::fmt::Write;
            let _ = write!(s, "{byte:02x}");
        }
        s
    }

    /// Comprueba si el hash es estrictamente cero.
    #[inline]
    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 64]
    }
}

impl AsRef<[u8]> for Hash512 {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Hash512 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl fmt::Debug for Hash512 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash512({})", self.to_hex())
    }
}

impl FromStr for Hash512 {
    type Err = CryptoHashError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.len() != 128 {
            return Err(CryptoHashError::InvalidLength {
                expected: 128,
                found: s.len(),
            });
        }

        let mut bytes = [0u8; 64];
        for i in 0..64 {
            let hex_slice = &s[i * 2..i * 2 + 2];
            bytes[i] = u8::from_str_radix(hex_slice, 16)
                .map_err(|_| CryptoHashError::InvalidHexFormat)?;
        }

        Ok(Self(bytes))
    }
}

impl From<[u8; 64]> for Hash512 {
    #[inline]
    fn from(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }
}
