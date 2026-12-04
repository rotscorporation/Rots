//! Mensaje de Voto BFT firmado con criptografía post-cuántica.

use rots_crypto_hash::{hash512_with_domain, Hash512};
use rots_types::BlockHeight;

use crate::error::ConsensusTypeError;
use crate::validator::ValidatorSet;
use crate::view::ViewNumber;

/// Etiqueta de dominio para digests de votos BFT.
pub const DOMAIN_BFT_VOTE: &[u8] = b"ROTS-BFT-VOTE-V1";

/// Voto emitido por un validador para aprobar una propuesta de bloque.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    /// Hash512 del bloque votado.
    pub block_hash: Hash512,
    /// Vista / ronda para la que se emite el voto.
    pub view: ViewNumber,
    /// Altura de bloque propuesta.
    pub height: BlockHeight,
    /// Identificador del validador que emite el voto.
    pub voter: Hash512,
    /// Firma digital post-cuántica que autentica el voto.
    pub signature: Vec<u8>,
}

impl Vote {
    /// Calcula el digest determinista de 64 bytes que debe ser firmado para este voto.
    pub fn compute_digest(block_hash: &Hash512, view: ViewNumber, height: BlockHeight) -> Hash512 {
        let mut buf = Vec::with_capacity(64 + 8 + 8);
        buf.extend_from_slice(block_hash.as_bytes());
        buf.extend_from_slice(&view.as_u64().to_le_bytes());
        buf.extend_from_slice(&height.as_u64().to_le_bytes());
        hash512_with_domain(DOMAIN_BFT_VOTE, &buf)
    }

    /// Retorna el digest de este voto.
    pub fn digest(&self) -> Hash512 {
        Self::compute_digest(&self.block_hash, self.view, self.height)
    }

    /// Verifica que el voto pertenezca a un validador registrado y que la firma post-cuántica sea válida.
    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), ConsensusTypeError> {
        if self.view.as_u64() >= u64::MAX - 1 {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "Vista de voto cercana a u64::MAX rechazada".into(),
            ));
        }
        let val_info = validator_set
            .get(&self.voter)
            .ok_or(ConsensusTypeError::UnknownValidator(self.voter))?;

        let digest = self.digest();
        Self::verify_signature_bytes(&val_info.public_key, &self.signature, digest.as_bytes())
            .map_err(|e| ConsensusTypeError::InvalidSignature {
                voter: self.voter,
                reason: e,
            })
    }

    /// Verificación criptográfica polimórfica según el byte de tipo/versión (type tag) de la clave pública del validador.
    pub fn verify_signature_bytes(
        public_key: &[u8],
        signature: &[u8],
        message: &[u8],
    ) -> Result<(), String> {
        rots_crypto_pqc::verify_pqc_signature(public_key, signature, message)
            .map_err(|e| e.to_string())
    }
}
