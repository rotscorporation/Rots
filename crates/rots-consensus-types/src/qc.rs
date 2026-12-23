//! Certificado de Quórum (Quorum Certificate - QC) con agregación de firmas post-cuánticas.

use std::collections::HashSet;
use rots_crypto_hash::{hash512_with_domain, Hash512};
use rots_types::BlockHeight;

use crate::error::ConsensusTypeError;
use crate::shard::ShardId;
use crate::validator::ValidatorSet;
use crate::view::ViewNumber;
use crate::vote::Vote;

const DOMAIN_QC_SIGNATURES_COMMIT: &[u8] = b"ROTS-QC-SIGNATURES-COMMIT-V1";

/// Identificador centinela reservado para distinguir un `QuorumCertificate` cuyo payload transporta
/// una prueba STARK DEEP-ALI agregada (`StarkQcProof`) en lugar de decenas de firmas PQC crudas.
pub const STARK_QC_SENTINEL_ID: Hash512 = Hash512::from_bytes([0x53u8; 64]);

/// Representación explícita del payload de un Certificado de Quórum (firmas crudas o STARK agregado).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QcPayload {
    RawSignatures(Vec<(Hash512, Vec<u8>)>),
    StarkAggregated(rots_crypto_zk::StarkQcProof),
}

/// Certificado de Quórum (QC) que prueba matemáticamente el respaldo supermayoritario (> 2/3) de un bloque.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumCertificate {
    /// Hash512 del bloque certificado.
    pub block_hash: Hash512,
    /// Vista en la que se alcanzó el consenso.
    pub view: ViewNumber,
    /// Altura de bloque certificada.
    pub height: BlockHeight,
    /// Firmas post-cuánticas agregadas: vector de pares `(validator_id, signature_bytes)`.
    pub signatures: Vec<(Hash512, Vec<u8>)>,
}

impl QuorumCertificate {
    /// Construye el QC canónico de Génesis.
    pub fn genesis() -> Self {
        Self {
            block_hash: Hash512::ZERO,
            view: ViewNumber::GENESIS,
            height: BlockHeight::GENESIS,
            signatures: Vec::new(),
        }
    }

    /// Comprueba si este certificado corresponde al Génesis.
    pub fn is_genesis(&self) -> bool {
        self.block_hash.is_zero() && self.view.as_u64() == 0 && self.height.as_u64() == 0
    }

    /// Retorna el digest firmado por los votos que componen este QC (Shard 0 / Monolithic).
    pub fn digest(&self) -> Hash512 {
        Vote::compute_digest(&self.block_hash, self.view, self.height)
    }

    /// Retorna el digest del QC vinculado estrictamente al dominio de `shard_id`.
    pub fn digest_for_shard(&self, shard_id: ShardId) -> Hash512 {
        Vote::compute_digest_for_shard(&self.block_hash, self.view, self.height, shard_id)
    }

    /// Compromiso criptográfico determinista sobre las firmas agregadas del QC (ordenado por `validator_id`).
    pub fn signatures_commitment(&self) -> Hash512 {
        let mut sorted: Vec<(&Hash512, &[u8])> = self
            .signatures
            .iter()
            .map(|(id, sig)| (id, sig.as_slice()))
            .collect();
        sorted.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let mut buf = Vec::with_capacity(4 + sorted.len() * 128);
        buf.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
        for (id, sig) in sorted {
            buf.extend_from_slice(id.as_bytes());
            buf.extend_from_slice(&(sig.len() as u32).to_le_bytes());
            buf.extend_from_slice(sig);
        }
        hash512_with_domain(DOMAIN_QC_SIGNATURES_COMMIT, &buf)
    }

    /// Verifica que el QC contenga firmas válidas únicas y acumuladas de validadores que superen el umbral > 2/3.
    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), ConsensusTypeError> {
        self.verify_for_shard(validator_set, ShardId::BEACON)
    }

    /// Verifica el QC vinculándolo estrictamente al dominio criptográfico de `shard_id`.
    pub fn verify_for_shard(
        &self,
        validator_set: &ValidatorSet,
        shard_id: ShardId,
    ) -> Result<(), ConsensusTypeError> {
        if self.view.as_u64() >= u64::MAX - 1 {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "Vista de QuorumCertificate cercana a u64::MAX rechazada".into(),
            ));
        }
        if self.is_genesis() {
            if !self.signatures.is_empty() {
                return Err(ConsensusTypeError::InvalidBlockStructure(
                    "El QuorumCertificate de Génesis no debe contener firmas".into(),
                ));
            }
            return Ok(());
        }

        let digest = self.digest_for_shard(shard_id);

        // C-02: Rechazar pruebas STARK como sustituto de firmas PQC mientras `QcAggregationAir`
        // no verifique firmas PQC in-circuit.
        if self.is_stark_aggregated() {
            return Err(ConsensusTypeError::InvalidBlockStructure(
                "QuorumCertificate STARK rechazado: QcAggregationAir no verifica firmas PQC in-circuit".into(),
            ));
        }

        let mut accumulated_weight: u64 = 0;
        let mut seen_voters = HashSet::with_capacity(self.signatures.len());
        let mut to_verify = Vec::with_capacity(self.signatures.len());

        for (voter_id, sig) in &self.signatures {
            if !seen_voters.insert(*voter_id) {
                return Err(ConsensusTypeError::InvalidBlockStructure(format!(
                    "Votante duplicado {} en QuorumCertificate",
                    voter_id
                )));
            }

            let val_info = validator_set
                .get(voter_id)
                .ok_or(ConsensusTypeError::UnknownValidator(*voter_id))?;

            accumulated_weight = accumulated_weight.checked_add(val_info.weight).ok_or_else(|| {
                ConsensusTypeError::InvalidBlockStructure("Overflow de peso acumulado en QC".into())
            })?;
            to_verify.push((*voter_id, &val_info.public_key, sig));
        }

        if !validator_set.has_quorum(accumulated_weight) {
            return Err(ConsensusTypeError::InsufficientQuorum {
                weight: accumulated_weight,
                required: validator_set.quorum_threshold(),
            });
        }

        if to_verify.len() < 4 {
            for (voter_id, pk, sig) in to_verify {
                Vote::verify_signature_bytes(pk, sig, digest.as_bytes()).map_err(|e| {
                    ConsensusTypeError::InvalidSignature {
                        voter: voter_id,
                        reason: e,
                    }
                })?;
            }
        } else {
            let digest_bytes = digest.as_bytes();
            let max_workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .min(to_verify.len());
            let chunk_size = to_verify.len().div_ceil(max_workers);
            std::thread::scope(|s| {
                let mut handles = Vec::new();
                let mut fallback_chunks = Vec::new();
                for chunk in to_verify.chunks(chunk_size) {
                    match std::thread::Builder::new().spawn_scoped(s, move || {
                        for &(voter_id, pk, sig) in chunk {
                            Vote::verify_signature_bytes(pk, sig, digest_bytes).map_err(|e| {
                                ConsensusTypeError::InvalidSignature {
                                    voter: voter_id,
                                    reason: e,
                                }
                            })?;
                        }
                        Ok::<(), ConsensusTypeError>(())
                    }) {
                        Ok(h) => handles.push(h),
                        Err(_) => fallback_chunks.push(chunk),
                    }
                }
                // AUD9-M01: Fallback secuencial si el SO niega creación de hilos (EAGAIN), evitando panic! remoto.
                for chunk in fallback_chunks {
                    for &(voter_id, pk, sig) in chunk {
                        Vote::verify_signature_bytes(pk, sig, digest_bytes).map_err(|e| {
                            ConsensusTypeError::InvalidSignature {
                                voter: voter_id,
                                reason: e,
                            }
                        })?;
                    }
                }
                for h in handles {
                    h.join().map_err(|_| {
                        ConsensusTypeError::InvalidBlockStructure(
                            "Fallo de hilo verificando QC".into(),
                        )
                    })??;
                }
                Ok::<(), ConsensusTypeError>(())
            })?;
        }

        Ok(())
    }

    /// Verifica las firmas PQC en paralelo y genera la prueba STARK DEEP-ALI sobre $\mathbb{F}_{p^2}$
    /// vinculada al compromiso de firmas y al umbral del comité (Shard 0 / Monolithic).
    pub fn aggregate_to_stark(
        &self,
        validator_set: &ValidatorSet,
    ) -> Result<rots_crypto_zk::StarkQcProof, ConsensusTypeError> {
        self.aggregate_to_stark_for_shard(validator_set, ShardId::BEACON)
    }

    /// Genera la prueba STARK DEEP-ALI vinculada al dominio criptográfico de `shard_id`.
    pub fn aggregate_to_stark_for_shard(
        &self,
        validator_set: &ValidatorSet,
        shard_id: ShardId,
    ) -> Result<rots_crypto_zk::StarkQcProof, ConsensusTypeError> {
        self.verify_for_shard(validator_set, shard_id)?;
        let mut bitfield = vec![0u8; validator_set.validators().len().div_ceil(8)];

        for (voter_id, _) in &self.signatures {
            if let Some(idx) = validator_set
                .validators()
                .iter()
                .position(|v| &v.validator_id == voter_id)
            {
                bitfield[idx / 8] |= 1u8 << (idx % 8);
            }
        }

        // Construir `weights` en el mismo orden canónico por índice que usa `verify_for_shard`.
        let mut weights = Vec::with_capacity(self.signatures.len());
        for (idx, val) in validator_set.validators().iter().enumerate() {
            if (bitfield[idx / 8] & (1u8 << (idx % 8))) != 0 {
                weights.push(val.weight);
            }
        }

        rots_crypto_zk::StarkQcProof::prove_with_signatures_commitment(
            self.digest_for_shard(shard_id),
            validator_set.merkle_root(),
            self.signatures_commitment(),
            &weights,
            validator_set.quorum_threshold(),
            bitfield,
        )
        .map_err(|e| ConsensusTypeError::InvalidBlockStructure(e.to_string()))
    }

    /// Verifica la prueba STARK DEEP-ALI junto con la autenticidad de las firmas PQC del QC,
    /// el umbral real del comité y el compromiso Poseidon2 de los pesos reales del `ValidatorSet`
    /// (Shard 0 / Monolithic).
    pub fn verify_stark_aggregated(
        &self,
        proof: &rots_crypto_zk::StarkQcProof,
        validator_set: &ValidatorSet,
    ) -> Result<(), ConsensusTypeError> {
        self.verify_stark_aggregated_for_shard(proof, validator_set, ShardId::BEACON)
    }

    /// Verifica la prueba STARK DEEP-ALI junto con la autenticidad de las firmas PQC del QC,
    /// el umbral real del comité y el compromiso Poseidon2 de los pesos reales del `ValidatorSet`
    /// vinculados estrictamente a `shard_id`.
    pub fn verify_stark_aggregated_for_shard(
        &self,
        proof: &rots_crypto_zk::StarkQcProof,
        validator_set: &ValidatorSet,
        shard_id: ShardId,
    ) -> Result<(), ConsensusTypeError> {
        // 1. Verificar las firmas PQC reales del QC (impide falsificación sin claves privadas > 2/3)
        self.verify_for_shard(validator_set, shard_id)?;
        // 2. Recalcular el compromiso Poseidon2 de los pesos reales en orden canónico por índice
        let mut bitfield = vec![0u8; validator_set.validators().len().div_ceil(8)];
        for (voter_id, _) in &self.signatures {
            let idx = validator_set
                .validators()
                .iter()
                .position(|v| &v.validator_id == voter_id)
                .ok_or(ConsensusTypeError::UnknownValidator(*voter_id))?;
            bitfield[idx / 8] |= 1u8 << (idx % 8);
        }
        let mut expected_weights = Vec::with_capacity(self.signatures.len());
        for (idx, val) in validator_set.validators().iter().enumerate() {
            if (bitfield[idx / 8] & (1u8 << (idx % 8))) != 0 {
                expected_weights.push(val.weight);
            }
        }
        let expected_wc =
            rots_crypto_zk::stark::qc_stark::compute_weights_poseidon_commitment(&expected_weights);
        // 3. Verificar prueba STARK DEEP-ALI exigiendo umbral, signatures_commitment y weights_commitment
        proof
            .verify_strict(
                &self.digest_for_shard(shard_id),
                &validator_set.merkle_root(),
                validator_set.quorum_threshold(),
                &self.signatures_commitment(),
                &expected_wc,
            )
            .map_err(|e| ConsensusTypeError::InvalidBlockStructure(e.to_string()))
    }

    /// Comprueba si este `QuorumCertificate` transporta una prueba STARK agregada compacta.
    #[inline]
    pub fn is_stark_aggregated(&self) -> bool {
        self.signatures.len() == 1 && self.signatures[0].0 == STARK_QC_SENTINEL_ID
    }

    /// Extrae la prueba `StarkQcProof` si el QC está en formato agregado compacto.
    pub fn extract_stark_proof(&self) -> Option<rots_crypto_zk::StarkQcProof> {
        if self.is_stark_aggregated() {
            rots_crypto_zk::StarkQcProof::from_bytes(&self.signatures[0].1).ok()
        } else {
            None
        }
    }

    /// Convierte un QC con firmas crudas en un QC compacto respaldado por `StarkQcProof`
    /// para difusión eficiente por red Tor/I2P (reemplaza decenas de firmas PQC individuales).
    pub fn into_stark_aggregated(
        &self,
        validator_set: &ValidatorSet,
    ) -> Result<Self, ConsensusTypeError> {
        self.into_stark_aggregated_for_shard(validator_set, ShardId::BEACON)
    }

    /// Convierte un QC de shard `shard_id` en su versión compacta `StarkQcProof`
    /// (usado por defecto al construir `ShardHeaderAnchor` para anclaje en Shard 0 sobre Tor/I2P).
    pub fn into_stark_aggregated_for_shard(
        &self,
        validator_set: &ValidatorSet,
        shard_id: ShardId,
    ) -> Result<Self, ConsensusTypeError> {
        if self.is_genesis() || self.is_stark_aggregated() {
            return Ok(self.clone());
        }
        let proof = self.aggregate_to_stark_for_shard(validator_set, shard_id)?;
        Ok(Self {
            block_hash: self.block_hash,
            view: self.view,
            height: self.height,
            signatures: vec![(STARK_QC_SENTINEL_ID, proof.to_bytes())],
        })
    }

    /// Devuelve el payload tipado del certificado (`RawSignatures` o `StarkAggregated`).
    pub fn payload(&self) -> QcPayload {
        if let Some(proof) = self.extract_stark_proof() {
            QcPayload::StarkAggregated(proof)
        } else {
            QcPayload::RawSignatures(self.signatures.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validator::ValidatorInfo;
    use rots_crypto_hash::hash512;
    use rots_crypto_pqc::{Falcon1024KeyPair, PqcSignature};

    #[test]
    fn test_stark_qc_heterogeneous_weights_out_of_order() {
        let weights = [100u64, 500, 250, 900];
        let mut kps = Vec::new();
        let mut infos = Vec::new();
        for &w in &weights {
            let kp = Falcon1024KeyPair::generate().unwrap();
            let pk = kp.public_key().as_bytes().to_vec();
            let vid = hash512(&pk);
            infos.push(ValidatorInfo {
                validator_id: vid,
                public_key: pk,
                weight: w,
            });
            kps.push((vid, kp));
        }
        let vs = ValidatorSet::new(infos).unwrap();
        let shard_id = ShardId(2);
        let block_hash = Hash512::from_bytes([0x77; 64]);
        let view = ViewNumber::new(15);
        let height = BlockHeight::new(12);
        let digest = Vote::compute_digest_for_shard(&block_hash, view, height, shard_id);

        // Insertar firmas en orden inverso/desordenado (índices 3, 1, 2 -> peso 900+500+250 = 1650 > 2/3 de 1750)
        let mut sigs = Vec::new();
        for &idx in &[3usize, 1, 2] {
            let (vid, kp) = &kps[idx];
            let sig = kp.sign(digest.as_bytes()).unwrap();
            sigs.push((*vid, sig.to_bytes()));
        }
        let raw_qc = QuorumCertificate {
            block_hash,
            view,
            height,
            signatures: sigs,
        };

        let proof = raw_qc
            .aggregate_to_stark_for_shard(&vs, shard_id)
            .expect("generar StarkQcProof con pesos heterogéneos desordenados");
        raw_qc
            .verify_stark_aggregated_for_shard(&proof, &vs, shard_id)
            .expect("verify_stark_aggregated_for_shard debe pasar");
        assert!(raw_qc
            .verify_stark_aggregated_for_shard(&proof, &vs, ShardId(3))
            .is_err());

        let compact_qc = raw_qc
            .into_stark_aggregated_for_shard(&vs, shard_id)
            .expect("into_stark_aggregated_for_shard");
        // C-02: `verify_for_shard` debe rechazar QC STARK sin verificación PQC in-circuit
        assert!(compact_qc.verify_for_shard(&vs, shard_id).is_err());
        assert!(compact_qc.verify_for_shard(&vs, ShardId(0)).is_err());
        // Mientras que `raw_qc` con firmas PQC reales sí verifica en `shard_id` y falla en Shard 0
        raw_qc
            .verify_for_shard(&vs, shard_id)
            .expect("raw_qc PQC debe pasar en shard_id");
        assert!(raw_qc.verify_for_shard(&vs, ShardId(0)).is_err());
    }
}
