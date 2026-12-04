//! Cliente ligero SPV para verificación BFT sin descargar bloques completos.
//!
//! Soporta finalidad estricta 2-Chain HotStuff, expiración automática de comités antiguos
//! (mitigación de Long-Range Attacks) y verificación de pruebas Merkle de transacciones.

use rots_consensus_types::{BlockHeader, QuorumCertificate, ValidatorSet};
use rots_crypto_hash::{hash512_with_domain, Hash512, MerkleProof};
use rots_types::BlockHeight;

use crate::error::BftError;

const DOMAIN_VALIDATOR_SET_TRANSITION: &[u8] = b"ROTS-BFT-VALSET-TRANSITION-V1";

/// Cliente ligero BFT que mantiene el estado de cabecera confiable más reciente
/// y verifica la finalidad mediante Certificados de Quórum (QC).
#[derive(Debug, Clone)]
pub struct LightClient {
    trusted_height: BlockHeight,
    trusted_block_hash: Hash512,
    validator_set: ValidatorSet,
    previous_validator_set: Option<ValidatorSet>,
}

impl LightClient {
    /// Crea un nuevo cliente ligero anclado en un bloque y conjunto de validadores confiable.
    pub fn new(
        trusted_height: BlockHeight,
        trusted_block_hash: Hash512,
        validator_set: ValidatorSet,
    ) -> Self {
        Self {
            trusted_height,
            trusted_block_hash,
            validator_set,
            previous_validator_set: None,
        }
    }

    /// Altura del último bloque verificado.
    pub fn trusted_height(&self) -> BlockHeight {
        self.trusted_height
    }

    /// Hash del último bloque verificado.
    pub fn trusted_block_hash(&self) -> Hash512 {
        self.trusted_block_hash
    }

    /// Conjunto de validadores activo.
    pub fn validator_set(&self) -> &ValidatorSet {
        &self.validator_set
    }

    /// Actualiza el conjunto de validadores tras una transición de época, preservando el anterior
    /// únicamente hasta que se verifique el primer bloque con el nuevo comité.
    pub fn update_validator_set(&mut self, new_set: ValidatorSet) {
        let prev = std::mem::replace(&mut self.validator_set, new_set);
        self.previous_validator_set = Some(prev);
    }

    /// Actualiza el conjunto de validadores verificando criptográficamente un QC del comité actual
    /// que respalda el compromiso del nuevo `ValidatorSet`.
    pub fn update_validator_set_verified(
        &mut self,
        new_set: ValidatorSet,
        transition_qc: &QuorumCertificate,
    ) -> Result<(), BftError> {
        let expected_hash =
            hash512_with_domain(DOMAIN_VALIDATOR_SET_TRANSITION, new_set.merkle_root().as_bytes());
        if transition_qc.block_hash != expected_hash {
            return Err(BftError::InvalidProposal(
                "El QC de transición no compromete al nuevo ValidatorSet".into(),
            ));
        }
        transition_qc.verify(&self.validator_set)?;
        self.update_validator_set(new_set);
        Ok(())
    }

    /// Verifica finalidad estricta **2-Chain HotStuff** (`committed_header` justificado por `child_header`
    /// en vista consecutiva y respaldado por `child_qc`) y avanza el estado confiable.
    pub fn verify_and_advance_2chain(
        &mut self,
        committed_header: &BlockHeader,
        child_header: &BlockHeader,
        child_qc: &QuorumCertificate,
    ) -> Result<(), BftError> {
        let committed_hash = committed_header.block_hash();
        let child_hash = child_header.block_hash();

        if child_header.parent_hash != committed_hash
            || child_header.justify_qc.block_hash != committed_hash
            || child_header.view != committed_header.view.next()
            || child_header.height.as_u64() != committed_header.height.as_u64().saturating_add(1)
        {
            return Err(BftError::InvalidProposal(
                "Regla de finalidad 2-Chain HotStuff violada entre committed_header y child_header"
                    .into(),
            ));
        }
        if child_qc.block_hash != child_hash
            || child_qc.height != child_header.height
            || child_qc.view != child_header.view
        {
            return Err(BftError::InvalidProposal(
                "child_qc no coincide con child_header en verificación 2-Chain".into(),
            ));
        }

        self.verify_qc_with_expiry(&child_header.justify_qc)?;
        self.verify_qc_with_expiry(child_qc)?;
        self.verify_and_advance_header(committed_header, &child_header.justify_qc)
    }

    /// Verifica un QC contra el comité activo (o el anterior durante la frontera de época)
    /// y **expira `previous_validator_set`** en cuanto el nuevo comité firma un QC (anti Long-Range).
    fn verify_qc_with_expiry(&mut self, qc: &QuorumCertificate) -> Result<(), BftError> {
        if qc.verify(&self.validator_set).is_ok() {
            self.previous_validator_set = None;
            return Ok(());
        }
        if let Some(ref prev) = self.previous_validator_set {
            qc.verify(prev)?;
            return Ok(());
        }
        qc.verify(&self.validator_set)?;
        Ok(())
    }

    /// Verifica una cabecera consecutiva y su QuorumCertificate, y avanza la raíz de confianza.
    pub fn verify_and_advance_header(
        &mut self,
        header: &BlockHeader,
        commit_qc: &QuorumCertificate,
    ) -> Result<(), BftError> {
        let header_hash = header.block_hash();

        if commit_qc.block_hash != header_hash {
            return Err(BftError::InvalidProposal(
                "El hash del QC de commit no coincide con la cabecera".into(),
            ));
        }
        if commit_qc.height != header.height {
            return Err(BftError::InvalidProposal(
                "La altura del QC de commit no coincide con la cabecera".into(),
            ));
        }
        if commit_qc.view != header.view {
            return Err(BftError::InvalidProposal(
                "La vista del QC de commit no coincide con la cabecera".into(),
            ));
        }

        // Exigir continuidad estricta de cadena (impide saltos arbitrarios sin prueba de ancestros)
        if header.height.as_u64() != self.trusted_height.as_u64().saturating_add(1) {
            return Err(BftError::InvalidProposal(format!(
                "Altura de cabecera ({}) debe ser consecutiva a la altura confiable ({})",
                header.height.as_u64(),
                self.trusted_height.as_u64()
            )));
        }
        if header.parent_hash != self.trusted_block_hash {
            return Err(BftError::InvalidProposal(
                "parent_hash no enlaza con el bloque confiable anterior".into(),
            ));
        }

        self.verify_qc_with_expiry(commit_qc)?;

        self.trusted_height = header.height;
        self.trusted_block_hash = header_hash;
        Ok(())
    }

    /// Verifica que una transacción (`tx_id`) está incluida en el bloque cuya cabecera fue verificada.
    pub fn verify_tx_inclusion(
        header: &BlockHeader,
        tx_id: &Hash512,
        proof: &MerkleProof,
    ) -> bool {
        proof.verify(&header.tx_merkle_root, tx_id)
    }
}
