//! Verificación por compromiso hash BLAKE3-512 (reemplaza pruebas DLEQ sobre Ristretto255).

pub const DOMAIN_DLEQ_CHALLENGE: &[u8] = b"ROTS-THRESHOLD-HASH-PROOF-V2";

/// Estructura de prueba de apertura de cuota (sin curvas elípticas).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DleqProof {
    pub commitment_salt: [u8; 32],
}
