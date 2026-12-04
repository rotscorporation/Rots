//! Certificado de Quórum (Quorum Certificate - QC) con agregación de firmas post-cuánticas.

use std::collections::HashSet;
use rots_crypto_hash::{hash512_with_domain, Hash512};
use rots_types::BlockHeight;

use crate::error::ConsensusTypeError;
use crate::validator::ValidatorSet;
use crate::view::ViewNumber;
use crate::vote::Vote;

const DOMAIN_QC_SIGNATURES_COMMIT: &[u8] = b"ROTS-QC-SIGNATURES-COMMIT-V1";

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

    /// Retorna el digest firmado por los votos que componen este QC.
    pub fn digest(&self) -> Hash512 {
        Vote::compute_digest(&self.block_hash, self.view, self.height)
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

        let digest = self.digest();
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
                let handles: Vec<_> = to_verify
                    .chunks(chunk_size)
                    .map(|chunk| {
                        s.spawn(move || {
                            for &(voter_id, pk, sig) in chunk {
                                Vote::verify_signature_bytes(pk, sig, digest_bytes).map_err(|e| {
                                    ConsensusTypeError::InvalidSignature {
                                        voter: voter_id,
                                        reason: e,
                                    }
                                })?;
                            }
                            Ok::<(), ConsensusTypeError>(())
                        })
                    })
                    .collect();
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
    /// vinculada al compromiso de firmas y al umbral del comité.
    pub fn aggregate_to_stark(
        &self,
        validator_set: &ValidatorSet,
    ) -> Result<rots_crypto_zk::StarkQcProof, ConsensusTypeError> {
        self.verify(validator_set)?;
        let mut weights = Vec::with_capacity(self.signatures.len());
        let mut bitfield = vec![0u8; validator_set.validators().len().div_ceil(8)];

        for (voter_id, _) in &self.signatures {
            if let Some(idx) = validator_set
                .validators()
                .iter()
                .position(|v| &v.validator_id == voter_id)
            {
                bitfield[idx / 8] |= 1u8 << (idx % 8);
                weights.push(validator_set.validators()[idx].weight);
            }
        }

        rots_crypto_zk::StarkQcProof::prove_with_signatures_commitment(
            self.digest(),
            validator_set.merkle_root(),
            self.signatures_commitment(),
            &weights,
            validator_set.quorum_threshold(),
            bitfield,
        )
        .map_err(|e| ConsensusTypeError::InvalidBlockStructure(e.to_string()))
    }

    /// Verifica la prueba STARK DEEP-ALI junto con la autenticidad de las firmas PQC del QC,
    /// el umbral real del comité y el compromiso Poseidon2 de los pesos reales del `ValidatorSet`.
    pub fn verify_stark_aggregated(
        &self,
        proof: &rots_crypto_zk::StarkQcProof,
        validator_set: &ValidatorSet,
    ) -> Result<(), ConsensusTypeError> {
        // 1. Verificar las firmas PQC reales del QC (impide falsificación sin claves privadas > 2/3)
        self.verify(validator_set)?;
        // 2. Recalcular el compromiso Poseidon2 de los pesos reales de los firmantes desde ValidatorSet
        let mut expected_weights = Vec::with_capacity(self.signatures.len());
        for (voter_id, _) in &self.signatures {
            let val = validator_set
                .get(voter_id)
                .ok_or(ConsensusTypeError::UnknownValidator(*voter_id))?;
            expected_weights.push(val.weight);
        }
        let expected_wc =
            rots_crypto_zk::stark::qc_stark::compute_weights_poseidon_commitment(&expected_weights);
        // 3. Verificar prueba STARK DEEP-ALI exigiendo umbral, signatures_commitment y weights_commitment
        proof
            .verify_strict_with_weights(
                &self.digest(),
                &validator_set.merkle_root(),
                validator_set.quorum_threshold(),
                &self.signatures_commitment(),
                Some(&expected_wc),
            )
            .map_err(|e| ConsensusTypeError::InvalidBlockStructure(e.to_string()))
    }
}
