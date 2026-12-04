//! Compromisos criptográficos post-cuánticos basados en Poseidon2-Goldilocks (cero curvas elípticas).
//!
//! El compromiso principal son los 4 elementos `[GoldilocksField; 4]` (256 bits) de salida
//! de la permutación Poseidon2 ($t=12, c=4, R_F=8, R_P=22$, S-box $x^7$), lo que permite
//! verificar la apertura algebraica **dentro** del circuito STARK AIR en milisegundos.

use rots_crypto_hash::{hash512_with_domain, Hash512};

use crate::error::ZkError;
use crate::generators::Scalar;
use crate::stark::goldilocks::GoldilocksField;
use crate::stark::poseidon2::poseidon2_commit;

pub const DOMAIN_PQC_COMMITMENT_V2: &[u8] = b"ROTS-ZK-POSEIDON2-COMMITMENT-V3";
const DOMAIN_POSEIDON2_COMMIT_EXT: &[u8] = b"ROTS-POSEIDON2-COMMIT-EXT-V3";

pub trait IntoAmount128 {
    fn to_u128(self) -> u128;
}

impl IntoAmount128 for u64 {
    fn to_u128(self) -> u128 {
        self as u128
    }
}

impl IntoAmount128 for u128 {
    fn to_u128(self) -> u128 {
        self
    }
}

impl IntoAmount128 for rots_types::Amount {
    fn to_u128(self) -> u128 {
        self.as_atomic()
    }
}

/// Construye el `Hash512` de 64 bytes a partir de los 4 elementos `[GoldilocksField; 4]` de Poseidon2:
/// - Bytes `0..32`: los 4 elementos de campo Poseidon2 en little-endian (verificados in-circuit).
/// - Bytes `32..64`: etiqueta determinista BLAKE3 sobre los bytes `0..32` (no filtra estado interno `s[4..12]`).
fn limbs_to_digest(limbs: &[GoldilocksField; 4]) -> Hash512 {
    let mut raw32 = [0u8; 32];
    for (i, limb) in limbs.iter().enumerate() {
        raw32[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    let ext = hash512_with_domain(DOMAIN_POSEIDON2_COMMIT_EXT, &raw32);
    let mut full = [0u8; 64];
    full[0..32].copy_from_slice(&raw32);
    full[32..64].copy_from_slice(&ext.as_bytes()[0..32]);
    Hash512::from_bytes(full)
}

/// Compromiso post-cuántico basado en **Poseidon2 sobre `GoldilocksField`** (sin curvas elípticas):
/// `limbs = Poseidon2_Permute(limb0, limb1, limb2, limb3, r0, r1, r2, r3, DOMAIN_0..3)[0..4]`.
///
/// Serializa en 64 bytes (32 bytes canónicos de Poseidon2 + 32 bytes de etiqueta determinista),
/// manteniendo compatibilidad de formato binario con `rots-tx` y `rots-storage` mientras expone
/// los 4 elementos nativos `[GoldilocksField; 4]` para la verificación in-circuit AIR.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PedersenCommitment {
    /// Salida nativa de Poseidon2-Goldilocks (`s[0..4]`, 256 bits) verificada dentro del STARK AIR.
    pub limbs: [GoldilocksField; 4],
    /// Representación canónica de 64 bytes para serialización e indexación en árboles Merkle.
    pub digest: Hash512,
}

impl PedersenCommitment {
    /// Crea un compromiso vinculante y ocultante post-cuántico con Poseidon2-Goldilocks.
    pub fn commit<V: IntoAmount128>(value: V, blinding: &Scalar) -> Self {
        let limbs = poseidon2_commit(value.to_u128(), blinding);
        let digest = limbs_to_digest(&limbs);
        Self { limbs, digest }
    }

    /// Crea un compromiso a partir de los 4 elementos nativos de salida Poseidon2.
    pub fn from_limbs(limbs: [GoldilocksField; 4]) -> Self {
        let digest = limbs_to_digest(&limbs);
        Self { limbs, digest }
    }

    /// Crea un compromiso público determinista (blinding = 0) para montos explícitos.
    pub fn commit_public<V: IntoAmount128>(value: V) -> Self {
        Self::commit(value, &Scalar::ZERO)
    }

    /// Verifica formalmente la apertura del compromiso.
    pub fn verify_opening<V: IntoAmount128>(&self, value: V, blinding: &Scalar) -> bool {
        Self::commit(value, blinding) == *self
    }

    /// Devuelve los 4 elementos `[GoldilocksField; 4]` del compromiso Poseidon2.
    #[inline]
    pub fn poseidon_limbs(&self) -> &[GoldilocksField; 4] {
        &self.limbs
    }

    #[inline]
    pub fn to_bytes(&self) -> [u8; 64] {
        *self.digest.as_bytes()
    }

    /// Deserializa validando estrictamente que los 4 limbs son canónicos (`< GOLDILOCKS_MODULUS`)
    /// y que la etiqueta de integridad de 32 bytes coincide.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        if bytes.len() != 64 {
            return Err(ZkError::Serialization(format!(
                "Longitud de compromiso ZK inválida: esperados 64 bytes, recibidos {}",
                bytes.len()
            )));
        }
        let mut limbs = [GoldilocksField::ZERO; 4];
        for i in 0..4 {
            limbs[i] = GoldilocksField::try_from_le_bytes(
                bytes[i * 8..(i + 1) * 8].try_into().unwrap(),
            )?;
        }
        let expected = limbs_to_digest(&limbs);
        if expected.as_bytes() != bytes {
            return Err(ZkError::Serialization(
                "Compromiso Poseidon2-Goldilocks corrupto: etiqueta de integridad inválida".into(),
            ));
        }
        Ok(Self {
            limbs,
            digest: expected,
        })
    }
}
