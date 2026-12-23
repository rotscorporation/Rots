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
    last_transition_height: Option<BlockHeight>,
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
            last_transition_height: None,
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

    /// Actualiza internamente el conjunto de validadores tras verificar criptográficamente `transition_qc`.
    /// Privada para impedir rotación no autenticada de comité (ALTA-05).
    fn update_validator_set(&mut self, new_set: ValidatorSet) {
        let prev = std::mem::replace(&mut self.validator_set, new_set);
        self.previous_validator_set = Some(prev);
    }

    /// Actualiza el conjunto de validadores verificando criptográficamente un QC del comité actual
    /// vinculado estrictamente a `(prev_root, new_root, transition_qc.height)` (cierra R2-A04).
    pub fn update_validator_set_verified(
        &mut self,
        new_set: ValidatorSet,
        transition_qc: &QuorumCertificate,
    ) -> Result<(), BftError> {
        if transition_qc.height < self.trusted_height {
            return Err(BftError::InvalidProposal(
                "El QC de transición tiene altura inferior a trusted_height (replay rechazado)".into(),
            ));
        }
        if let Some(last_h) = self.last_transition_height {
            if transition_qc.height <= last_h {
                return Err(BftError::InvalidProposal(
                    "Replay de QC de transición a la misma o menor altura rechazado".into(),
                ));
            }
        }
        let mut msg = Vec::with_capacity(136);
        msg.extend_from_slice(self.validator_set.merkle_root().as_bytes());
        msg.extend_from_slice(new_set.merkle_root().as_bytes());
        msg.extend_from_slice(&transition_qc.height.as_u64().to_le_bytes());
        let expected_hash = hash512_with_domain(DOMAIN_VALIDATOR_SET_TRANSITION, &msg);
        if transition_qc.block_hash != expected_hash {
            return Err(BftError::InvalidProposal(
                "El QC de transición no compromete a (prev_set, new_set, height)".into(),
            ));
        }
        transition_qc.verify(&self.validator_set)?;
        self.last_transition_height = Some(transition_qc.height);
        self.update_validator_set(new_set);
        Ok(())
    }

    /// Verifica finalidad estricta **2-Chain HotStuff** (`committed_header` justificado por `child_header`
    /// en vista consecutiva y respaldado por `child_qc`) y avanza el estado confiable atómicamente (A-08).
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
            || committed_header.height.as_u64().checked_add(1) != Some(child_header.height.as_u64())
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

        // 1. Verificar ambos QCs sin mutar `previous_validator_set` todavía (evita bloqueo en frontera de época)
        let justify_with_new = child_header.justify_qc.verify(&self.validator_set).is_ok();
        if !justify_with_new {
            let prev = self.previous_validator_set.as_ref().ok_or_else(|| {
                BftError::InvalidProposal("justify_qc inválido bajo comité activo".into())
            })?;
            child_header.justify_qc.verify(prev)?;
        }
        let child_with_new = child_qc.verify(&self.validator_set).is_ok();
        if !child_with_new {
            // R2-M04: Prohibir transición inversa de comité (justify_qc nuevo -> child_qc antiguo)
            if justify_with_new {
                return Err(BftError::InvalidProposal(
                    "Transición inversa de comité prohibida: justify_qc pertenece al comité nuevo pero child_qc no".into(),
                ));
            }
            let prev = self.previous_validator_set.as_ref().ok_or_else(|| {
                BftError::InvalidProposal("child_qc inválido bajo comité activo".into())
            })?;
            child_qc.verify(prev)?;
        }

        // 2. Verificar continuidad con `trusted_height` y `trusted_block_hash`
        let next_expected_height = self
            .trusted_height
            .as_u64()
            .checked_add(1)
            .ok_or_else(|| BftError::InvalidProposal("Overflow de altura en LightClient".into()))?;
        if committed_header.height.as_u64() != next_expected_height
            || committed_header.parent_hash != self.trusted_block_hash
        {
            return Err(BftError::InvalidProposal(
                "Continuidad de cadena violada en verify_and_advance_2chain".into(),
            ));
        }
        if child_header.justify_qc.height != committed_header.height
            || child_header.justify_qc.view != committed_header.view
        {
            return Err(BftError::InvalidProposal(
                "justify_qc inconsistente con committed_header".into(),
            ));
        }

        // 3. Mutar estado atómicamente al finalizar toda verificación
        if justify_with_new || child_with_new {
            self.previous_validator_set = None;
        }
        self.trusted_height = committed_header.height;
        self.trusted_block_hash = committed_hash;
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
