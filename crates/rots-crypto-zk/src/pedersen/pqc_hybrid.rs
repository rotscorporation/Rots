//! Compromisos híbridos post-cuánticos con doble vinculación (Pedersen + BLAKE3-512 PQC Binding).
//!
//! Mitigación contra el algoritmo de Shor:
//! Los compromisos de Pedersen clásicos ofrecen ocultamiento perfecto (inmune a Shor),
//! pero su vinculación computacional se basa en el logaritmo discreto.
//! Este módulo implementa doble vinculación:
//! 1. Compromiso homomórfico de Pedersen C = v * G + r * H.
//! 2. Compromiso post-cuántico incondicional: C_pqc = BLAKE3-512(v || r || domain).
//!
//! Incluso si una computadora cuántica resuelve el logaritmo discreto en Ristretto255,
//! está matemáticamente imposibilitada de abrir el compromiso a un valor v' != v
//! sin encontrar una colisión en BLAKE3-512 (256 bits de seguridad cuántica bajo Grover).

use std::ops::{Add, Sub};
use curve25519_dalek::scalar::Scalar;
use rots_crypto_hash::{hash512_with_domain, Hash512};
use zeroize::Zeroize;

use super::commitment::PedersenCommitment;
use crate::error::ZkError;

/// Etiqueta de dominio para la vinculación post-cuántica resistente a colisiones.
pub const DOMAIN_PQC_ZK_COMMITMENT: &[u8] = b"ROTS-PQC-ZK-COMMITMENT-BLAKE3-512-V1";

/// Compromiso híbrido post-cuántico con doble vinculación (Dual Binding).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PqcDualBindingCommitment {
    /// Componente homomórfica aditiva de Pedersen sobre Ristretto255 (32 bytes).
    pub pedersen: PedersenCommitment,
    /// Componente de vinculación post-cuántica BLAKE3-512 (64 bytes).
    pub pqc_binding: Hash512,
}

impl PqcDualBindingCommitment {
    /// Crea un nuevo compromiso híbrido con doble vinculación a partir de un valor y un factor de cegado.
    pub fn commit<V: super::commitment::IntoAmount128>(value: V, blinding: &Scalar) -> Self {
        let val_128 = value.to_u128();
        let pedersen = PedersenCommitment::commit(val_128, blinding);

        // Vinculación post-cuántica resistente a Shor y Grover:
        // C_pqc = BLAKE3-512(v || r) con separación de dominio estricta.
        let mut preimage = Vec::with_capacity(16 + 32);
        preimage.extend_from_slice(&val_128.to_le_bytes());
        preimage.extend_from_slice(blinding.as_bytes());

        let pqc_binding = hash512_with_domain(DOMAIN_PQC_ZK_COMMITMENT, &preimage);
        preimage.zeroize();

        Self {
            pedersen,
            pqc_binding,
        }
    }

    /// Crea un compromiso híbrido público (sin factor de cegado) para comisiones o montos explícitos.
    pub fn commit_public<V: super::commitment::IntoAmount128>(value: V) -> Self {
        let val_128 = value.to_u128();
        let pedersen = PedersenCommitment::commit_public(val_128);

        let mut preimage = Vec::with_capacity(16 + 32);
        preimage.extend_from_slice(&val_128.to_le_bytes());
        preimage.extend_from_slice(Scalar::ZERO.as_bytes());

        let pqc_binding = hash512_with_domain(DOMAIN_PQC_ZK_COMMITMENT, &preimage);
        preimage.zeroize();

        Self {
            pedersen,
            pqc_binding,
        }
    }

    /// Verifica formalmente la apertura del compromiso contra un valor $v$ y factor de cegado $r$.
    ///
    /// Valida simultáneamente:
    /// 1. La coherencia en la curva Ristretto255: $C == v \cdot G + r \cdot H$.
    /// 2. La resistencia post-cuántica en BLAKE3-512: $C_{pqc} == \text{BLAKE3-512}(v \parallel r)$.
    ///
    /// Retorna `true` únicamente si ambas verificaciones coinciden con exactitud matemática.
    pub fn verify_opening<V: super::commitment::IntoAmount128>(&self, value: V, blinding: &Scalar) -> bool {
        let val_128 = value.to_u128();
        let expected_pedersen = PedersenCommitment::commit(val_128, blinding);
        if self.pedersen != expected_pedersen {
            return false;
        }

        let mut preimage = Vec::with_capacity(16 + 32);
        preimage.extend_from_slice(&val_128.to_le_bytes());
        preimage.extend_from_slice(blinding.as_bytes());

        let expected_pqc = hash512_with_domain(DOMAIN_PQC_ZK_COMMITMENT, &preimage);
        preimage.zeroize();
        self.pqc_binding == expected_pqc
    }

    /// Serializa el compromiso híbrido a 96 bytes: [32B Pedersen][64B PQC Binding].
    pub fn to_bytes(&self) -> [u8; 96] {
        let mut buf = [0u8; 96];
        buf[0..32].copy_from_slice(&self.pedersen.to_bytes());
        buf[32..96].copy_from_slice(self.pqc_binding.as_bytes());
        buf
    }

    /// Deserializa el compromiso híbrido a partir de 96 bytes.
    pub fn from_bytes(bytes: &[u8; 96]) -> Result<Self, ZkError> {
        let mut pedersen_bytes = [0u8; 32];
        pedersen_bytes.copy_from_slice(&bytes[0..32]);
        let pedersen = PedersenCommitment::from_bytes(&pedersen_bytes)?;

        let mut pqc_bytes = [0u8; 64];
        pqc_bytes.copy_from_slice(&bytes[32..96]);
        let pqc_binding = Hash512::from_bytes(pqc_bytes);

        Ok(Self {
            pedersen,
            pqc_binding,
        })
    }
}

impl Add for PqcDualBindingCommitment {
    type Output = PedersenCommitment;

    /// La suma homomórfica opera sobre la componente de Pedersen:
    /// C1 + C2 = (v1 + v2) * G + (r1 + r2) * H
    fn add(self, rhs: Self) -> Self::Output {
        self.pedersen + rhs.pedersen
    }
}

impl Sub for PqcDualBindingCommitment {
    type Output = PedersenCommitment;

    /// La resta homomórfica opera sobre la componente de Pedersen:
    /// C1 - C2 = (v1 - v2) * G + (r1 - r2) * H
    fn sub(self, rhs: Self) -> Self::Output {
        self.pedersen - rhs.pedersen
    }
}

impl Zeroize for PqcDualBindingCommitment {
    fn zeroize(&mut self) {
        self.pedersen = PedersenCommitment::commit_public(0);
        self.pqc_binding = Hash512::ZERO;
    }
}
