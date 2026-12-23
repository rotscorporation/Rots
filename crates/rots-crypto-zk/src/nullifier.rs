//! Nullifiers Post-Cuánticos BLAKE3 (PqcNullifier).
//!
//! Representa la imagen de clave post-cuántica determinista que garantiza la prevención
//! incondicional de doble gasto sin revelar el titular ni el compromiso gastado.

use core::fmt;
use rots_crypto_hash::{hash512_with_domain, Hash512};
use crate::error::ZkError;

/// Dominio de separación para el cálculo de Nullifiers
pub const DOMAIN_PQC_NULLIFIER: &[u8] = b"ROTS-PQC-NULLIFIER-V1";

/// Identificador único post-cuántico de salida gastada (Nullifier).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct PqcNullifier(pub Hash512);

impl PqcNullifier {
    /// Longitud en bytes de un PqcNullifier (64 bytes).
    pub const BYTE_LEN: usize = 64;

    /// Nullifier nulo o vacío.
    pub const fn zero() -> Self {
        Self(Hash512::from_bytes([0u8; 64]))
    }

    /// Calcula un Nullifier post-cuántico determinista a partir de la clave secreta de gasto,
    /// el compromiso de salida y el factor de cegado $\rho$:
    ///
    /// \[
    /// \text{Nullifier} = \text{BLAKE3-512}(sk_{spend} \parallel C \parallel \rho)
    /// \]
    pub fn compute(sk_spend: &[u8], commitment: &Hash512, rho: &[u8; 32]) -> Self {
        use zeroize::Zeroize;
        let mut data = Vec::with_capacity(sk_spend.len() + 64 + 32);
        data.extend_from_slice(sk_spend);
        data.extend_from_slice(commitment.as_bytes());
        data.extend_from_slice(rho);
        let out = Self(hash512_with_domain(DOMAIN_PQC_NULLIFIER, &data));
        data.zeroize();
        out
    }

    /// Crea un Nullifier a partir de un Hash512 existente.
    pub const fn from_hash(hash: Hash512) -> Self {
        Self(hash)
    }

    /// Construye un Nullifier desde un slice de 64 bytes.
    pub fn from_bytes(bytes: [u8; Self::BYTE_LEN]) -> Self {
        Self(Hash512::from_bytes(bytes))
    }

    /// Retorna una referencia a los 64 bytes internos.
    pub fn as_bytes(&self) -> &[u8; Self::BYTE_LEN] {
        self.0.as_bytes()
    }

    /// Serializa el Nullifier a un slice de bytes.
    pub fn to_bytes(&self) -> [u8; Self::BYTE_LEN] {
        *self.0.as_bytes()
    }

    /// Parsea un Nullifier a partir de un slice arbitrario verificando la longitud.
    pub fn from_slice(slice: &[u8]) -> Result<Self, ZkError> {
        if slice.len() != Self::BYTE_LEN {
            return Err(ZkError::InvalidNullifier(format!(
                "Longitud de Nullifier inválida: esperados {} bytes, encontrados {}",
                Self::BYTE_LEN,
                slice.len()
            )));
        }
        let mut bytes = [0u8; Self::BYTE_LEN];
        bytes.copy_from_slice(slice);
        Ok(Self::from_bytes(bytes))
    }
}

impl fmt::Display for PqcNullifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PqcNullifier({})", self.0)
    }
}
