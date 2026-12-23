//! Mensaje de Voto BFT firmado con criptografía post-cuántica.

use rots_crypto_hash::{hash512_with_domain, Hash512};
use rots_types::BlockHeight;

use crate::error::ConsensusTypeError;
use crate::shard::ShardId;
use crate::validator::ValidatorSet;
use crate::view::ViewNumber;

/// Etiqueta de dominio para digests de votos BFT (Shard 0 / Monolithic).
pub const DOMAIN_BFT_VOTE: &[u8] = b"ROTS-BFT-VOTE-V1";
/// Etiqueta de dominio para digests de votos BFT en shards secundarios (`shard_id > 0`).
pub const DOMAIN_BFT_VOTE_SHARD: &[u8] = b"ROTS-BFT-VOTE-SHARD-V1";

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
    /// Calcula el digest determinista de 64 bytes que debe ser firmado para este voto (Shard 0 / Monolithic).
    pub fn compute_digest(block_hash: &Hash512, view: ViewNumber, height: BlockHeight) -> Hash512 {
        let mut buf = Vec::with_capacity(64 + 8 + 8);
        buf.extend_from_slice(block_hash.as_bytes());
        buf.extend_from_slice(&view.as_u64().to_le_bytes());
        buf.extend_from_slice(&height.as_u64().to_le_bytes());
        hash512_with_domain(DOMAIN_BFT_VOTE, &buf)
    }

    /// Calcula el digest determinista incluyendo separación estricta por `shard_id`
    /// para prevención absoluta de *cross-shard replay*. En `ShardId::BEACON` (0) es idéntico a `compute_digest`.
    pub fn compute_digest_for_shard(
        block_hash: &Hash512,
        view: ViewNumber,
        height: BlockHeight,
        shard_id: ShardId,
    ) -> Hash512 {
        if shard_id.is_beacon() {
            return Self::compute_digest(block_hash, view, height);
        }
        let mut buf = Vec::with_capacity(2 + 64 + 8 + 8);
        buf.extend_from_slice(&shard_id.as_u16().to_le_bytes());
        buf.extend_from_slice(block_hash.as_bytes());
        buf.extend_from_slice(&view.as_u64().to_le_bytes());
        buf.extend_from_slice(&height.as_u64().to_le_bytes());
        hash512_with_domain(DOMAIN_BFT_VOTE_SHARD, &buf)
    }

    /// Retorna el digest de este voto (Shard 0 / Monolithic).
    pub fn digest(&self) -> Hash512 {
        Self::compute_digest(&self.block_hash, self.view, self.height)
    }

    /// Retorna el digest de este voto vinculado explícitamente a `shard_id`.
    pub fn digest_for_shard(&self, shard_id: ShardId) -> Hash512 {
        Self::compute_digest_for_shard(&self.block_hash, self.view, self.height, shard_id)
    }

    /// Verifica que el voto pertenezca a un validador registrado y que la firma post-cuántica sea válida.
    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), ConsensusTypeError> {
        self.verify_for_shard(validator_set, ShardId::BEACON)
    }

    /// Verifica un voto vinculándolo estrictamente al dominio de `shard_id`.
    pub fn verify_for_shard(
        &self,
        validator_set: &ValidatorSet,
        shard_id: ShardId,
    ) -> Result<(), ConsensusTypeError> {
        if self.view.as_u64() >= u64::MAX - 1 {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "Vista de voto cercana a u64::MAX rechazada".into(),
            ));
        }
        let val_info = validator_set
            .get(&self.voter)
            .ok_or(ConsensusTypeError::UnknownValidator(self.voter))?;

        let digest = self.digest_for_shard(shard_id);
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

    /// Comprueba si el votante utiliza una clave caliente **Falcon-1024** (`type_tag == 0x02`),
    /// recomendada para consenso BFT sobre Tor/I2P (~1.3 KB frente a ~4.6 KB de ML-DSA-87).
    pub fn is_falcon_voter(&self, validator_set: &ValidatorSet) -> bool {
        validator_set
            .get(&self.voter)
            .and_then(|v| v.public_key.first().copied())
            == Some(2)
    }

    /// Serializa el voto en formato compacto de época sustituyendo `voter: Hash512` (64B) por
    /// `voter_index: u16` (2B), ahorrando 62 bytes en cada voto difundido por red.
    pub fn to_compact_bytes(
        &self,
        validator_set: &ValidatorSet,
    ) -> Result<Vec<u8>, ConsensusTypeError> {
        let voter_index = validator_set
            .index_of(&self.voter)
            .ok_or(ConsensusTypeError::UnknownValidator(self.voter))?;
        let mut buf = Vec::with_capacity(64 + 8 + 8 + 2 + 4 + self.signature.len());
        buf.extend_from_slice(self.block_hash.as_bytes());
        buf.extend_from_slice(&self.view.as_u64().to_le_bytes());
        buf.extend_from_slice(&self.height.as_u64().to_le_bytes());
        buf.extend_from_slice(&voter_index.to_le_bytes());
        buf.extend_from_slice(&(self.signature.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.signature);
        Ok(buf)
    }

    /// Decodifica un voto en formato compacto resolviendo `voter_index: u16` contra `validator_set`.
    pub fn from_compact_bytes(
        bytes: &[u8],
        validator_set: &ValidatorSet,
    ) -> Result<Self, ConsensusTypeError> {
        if bytes.len() < 64 + 8 + 8 + 2 + 4 {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "Voto compacto truncado".into(),
            ));
        }
        let block_hash = Hash512::try_from_slice(&bytes[0..64])
            .map_err(|e| ConsensusTypeError::InvalidBlockStructure(e.to_string()))?;
        let view = ViewNumber::new(u64::from_le_bytes(bytes[64..72].try_into().unwrap()));
        let height = BlockHeight::new(u64::from_le_bytes(bytes[72..80].try_into().unwrap()));
        let voter_index = u16::from_le_bytes(bytes[80..82].try_into().unwrap());
        let sig_len = u32::from_le_bytes(bytes[82..86].try_into().unwrap()) as usize;
        if sig_len > 16_384 || bytes.len() != 86 + sig_len {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "Longitud de firma inválida en voto compacto".into(),
            ));
        }
        let val = validator_set
            .by_index(voter_index)
            .ok_or_else(|| {
                ConsensusTypeError::InvalidBlockStructure(format!(
                    "Índice de validador {} fuera de rango en voto compacto",
                    voter_index
                ))
            })?;
        Ok(Self {
            block_hash,
            view,
            height,
            voter: val.validator_id,
            signature: bytes[86..86 + sig_len].to_vec(),
        })
    }
}
