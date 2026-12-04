//! Motor de consenso BFT completo que orquesta propuestas, votos y certificados QC.

use std::collections::HashSet;
use fips203::ml_kem_1024;
use zeroize::Zeroize;
use rots_consensus_types::{
    block::hash_equivocation_pair, Block, BlockHeader, QuorumCertificate, TimeoutCertificate,
    TimeoutVote, ValidatorSet, ViewNumber, Vote,
};
use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
use rots_crypto_pqc::{MlDsa87KeyPair, PqcKeyPair, PqcPublicKey, PqcSignature};
use rots_crypto_threshold::decryption::DecryptionShare;
use rots_crypto_threshold::dkg::{PrivateShare, ThresholdKeySet};
use rots_mempool::{InclusionList, InclusionListValidator, Mempool};
use rots_monetary::BlockRewardCalculator;
use rots_tx::{CoinbaseBuilder, Transaction};
use rots_types::{Amount, BlockHeight};
use rots_utxo::UtxoSet;

use crate::error::BftError;
use crate::pacemaker::Pacemaker;
use crate::safety::SafetyRules;
use crate::state::ConsensusState;

/// Ventana máxima de gracia (en vistas) para aceptar QCs/votos del comité anterior durante rotación de época.
pub const PREVIOUS_COMMITTEE_GRACE_VIEWS: u64 = 16;

/// Motor de consenso BFT para un nodo validador en ROTS.
///
/// Es genérico sobre el algoritmo criptográfico post-cuántico `K: PqcKeyPair`,
/// admitiendo de forma polimórfica ML-DSA-87 (por defecto), Falcon-1024 o esquema Híbrido dual.
pub struct BftEngine<K: PqcKeyPair = MlDsa87KeyPair> {
    pub validator_set: ValidatorSet,
    pub previous_validator_set: Option<ValidatorSet>,
    pub previous_validator_set_expiry_view: Option<ViewNumber>,
    pub my_keypair: K,
    pub my_id: Hash512,
    pub reward_address: Hash512,
    pub pacemaker: Pacemaker,
    pub safety: SafetyRules,
    pub state: ConsensusState,
    pub threshold_key_set: Option<ThresholdKeySet>,
    pub my_threshold_share: Option<PrivateShare>,
    pub pqc_decaps_key: Option<ml_kem_1024::DecapsKey>,
}

impl<K: PqcKeyPair> BftEngine<K> {
    /// Inicializa un nuevo motor BFT para el validador especificado en memoria.
    pub fn new(validator_set: ValidatorSet, my_keypair: K) -> Self {
        let my_id = hash512(my_keypair.public_key().as_bytes());
        Self {
            validator_set,
            previous_validator_set: None,
            previous_validator_set_expiry_view: None,
            my_keypair,
            my_id,
            reward_address: my_id,
            pacemaker: Pacemaker::new(),
            safety: SafetyRules::new(),
            state: ConsensusState::new(),
            threshold_key_set: None,
            my_threshold_share: None,
            pqc_decaps_key: None,
        }
    }

    /// Inicializa un nuevo motor BFT persistiendo y restaurando SafetyRules desde disco.
    pub fn new_with_storage<P: AsRef<std::path::Path>>(
        validator_set: ValidatorSet,
        my_keypair: K,
        storage_dir: P,
    ) -> Result<Self, BftError> {
        let my_id = hash512(my_keypair.public_key().as_bytes());
        let safety = SafetyRules::load_or_create(storage_dir)?;
        let mut pacemaker = Pacemaker::new();
        pacemaker.advance_to(safety.locked_qc.view.next());
        if let Some(last_voted) = safety.last_voted_view {
            pacemaker.advance_to(last_voted.next());
        }

        Ok(Self {
            validator_set,
            previous_validator_set: None,
            previous_validator_set_expiry_view: None,
            my_keypair,
            my_id,
            reward_address: my_id,
            pacemaker,
            safety,
            state: ConsensusState::new(),
            threshold_key_set: None,
            my_threshold_share: None,
            pqc_decaps_key: None,
        })
    }

    /// Restaura el estado del árbol de consenso (`highest_qc`, bloques recientes y commits) tras un reinicio.
    pub fn restore_state(
        &mut self,
        highest_qc: QuorumCertificate,
        recent_blocks: Vec<Block>,
        committed_hashes: Vec<Hash512>,
    ) {
        self.pacemaker.advance_to(highest_qc.view.next());
        self.pacemaker.advance_to(self.safety.locked_qc.view.next());
        if let Some(last_voted) = self.safety.last_voted_view {
            self.pacemaker.advance_to(last_voted.next());
        }
        self.state
            .restore_from_committed(highest_qc, recent_blocks, committed_hashes);
    }

    /// Permite especificar una dirección de billetera personalizada para recibir las recompensas Coinbase de minado.
    pub fn set_reward_address(&mut self, address: Hash512) {
        self.reward_address = address;
    }

    /// Retorna los bytes de la clave pública post-cuántica completa configurada en este motor BFT.
    #[inline]
    pub fn my_public_key(&self) -> &[u8] {
        self.my_keypair.public_key().as_bytes()
    }

    /// Asigna las claves y parámetros de criptografía por umbral para el comité BFT.
    /// Si existían claves anteriores en memoria, estas son sobrescritas con ceros (`Zeroize`).
    pub fn configure_threshold(
        &mut self,
        key_set: ThresholdKeySet,
        my_share: Option<PrivateShare>,
        pqc_decaps_key: Option<ml_kem_1024::DecapsKey>,
    ) {
        if let Some(mut old_dk) = self.pqc_decaps_key.take() {
            old_dk.zeroize();
        }
        if let Some(mut old_share) = self.my_threshold_share.take() {
            old_share.zeroize();
        }
        self.threshold_key_set = Some(key_set);
        self.my_threshold_share = my_share;
        self.pqc_decaps_key = pqc_decaps_key;
    }

    /// Limpia de manera segura e inmediata todas las claves privadas y cuotas criptográficas sensibles de la memoria RAM con Zeroize.
    pub fn clear_sensitive_keys(&mut self) {
        if let Some(mut dk) = self.pqc_decaps_key.take() {
            dk.zeroize();
        }
        if let Some(mut share) = self.my_threshold_share.take() {
            share.zeroize();
        }
    }

    /// Emite una cuota de descifrado por umbral ML-KEM-1024 + Shamir F_p para un texto cifrado dado.
    pub fn generate_decryption_share(
        &self,
        ct: &rots_crypto_threshold::ThresholdCiphertext,
    ) -> Result<DecryptionShare, BftError> {
        let share = self
            .my_threshold_share
            .as_ref()
            .ok_or_else(|| BftError::ThresholdError("Validador no posee cuota privada por umbral".into()))?;

        DecryptionShare::generate(share, ct).map_err(|e| BftError::ThresholdError(e.to_string()))
    }

    /// Verifica formalmente una cuota de descifrado recibida de otro validador contra su compromiso BLAKE3-512.
    pub fn verify_decryption_share(
        &self,
        share: &DecryptionShare,
        ct: &rots_crypto_threshold::ThresholdCiphertext,
    ) -> Result<(), BftError> {
        let key_set = self
            .threshold_key_set
            .as_ref()
            .ok_or_else(|| BftError::ThresholdError("Conjunto de claves por umbral no configurado".into()))?;

        if key_set.get_encaps_key(share.participant_id).is_none() {
            return Err(BftError::ThresholdError(format!(
                "Participante {} desconocido en keyset",
                share.participant_id
            )));
        }

        if !share.verify(ct) {
            return Err(BftError::ThresholdError(format!(
                "Compromiso de cuota inválido para participante {}",
                share.participant_id
            )));
        }
        Ok(())
    }

    /// Genera una propuesta de bloque con la transacción Coinbase especificada y la raíz de estado indicada.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_block_with_coinbase(
        &mut self,
        height: BlockHeight,
        timestamp: u64,
        mempool: &Mempool,
        crlist: &InclusionList,
        max_block_weight: usize,
        state_root: Hash512,
        coinbase: Transaction,
    ) -> Result<Block, BftError> {
        let current_view = self.pacemaker.current_view();
        let expected_leader = self.validator_set.select_leader(current_view);

        // 1. Verificamos turno de liderazgo comprobando tanto el ID canónico como la clave pública completa
        if expected_leader.validator_id != self.my_id
            || !expected_leader.matches_public_key(self.my_keypair.public_key().as_bytes())
        {
            return Err(BftError::LeaderMismatch {
                expected: Box::new(expected_leader.validator_id),
                actual: Box::new(self.my_id),
            });
        }

        // 2. Seleccionar transacciones respetando la crList anti-censura y el límite de peso
        let mut txs = mempool.select_block_transactions(max_block_weight);
        let mut current_weight: usize = txs.iter().map(|t| t.size_bytes()).sum();

        for req_tx in &crlist.required_transactions {
            if !txs.iter().any(|t| t.tx_id() == req_tx.tx_id()) {
                let req_size = req_tx.size_bytes();
                if current_weight.saturating_add(req_size) <= max_block_weight {
                    current_weight = current_weight.saturating_add(req_size);
                    txs.push(req_tx.clone());
                }
            }
        }

        // 3. Vector final de transacciones (primera es Coinbase)
        let mut all_txs = Vec::with_capacity(1 + txs.len());
        all_txs.push(coinbase);
        all_txs.extend(txs);

        self.build_block_proposal(height, timestamp, state_root, all_txs)
    }

    /// Ensambla el bloque propuesto, valida liderazgo, calcula el árbol Merkle y lo registra en el estado local.
    fn build_block_proposal(
        &mut self,
        height: BlockHeight,
        timestamp: u64,
        state_root: Hash512,
        all_txs: Vec<Transaction>,
    ) -> Result<Block, BftError> {
        let current_view = self.pacemaker.current_view();
        let expected_leader = self.validator_set.select_leader(current_view);

        if expected_leader.validator_id != self.my_id
            || !expected_leader.matches_public_key(self.my_keypair.public_key().as_bytes())
        {
            return Err(BftError::LeaderMismatch {
                expected: Box::new(expected_leader.validator_id),
                actual: Box::new(self.my_id),
            });
        }

        // Construcción del árbol de Merkle para la cabecera
        self.build_block_proposal_with_equivocations(height, timestamp, state_root, all_txs, Vec::new())
    }

    /// Ensambla el bloque propuesto incluyendo evidencias de equivocación on-chain comprometidas en `tx_merkle_root`.
    pub fn build_block_proposal_with_equivocations(
        &mut self,
        height: BlockHeight,
        timestamp: u64,
        state_root: Hash512,
        all_txs: Vec<Transaction>,
        equivocations: Vec<(Vote, Vote)>,
    ) -> Result<Block, BftError> {
        let current_view = self.pacemaker.current_view();
        let expected_leader = self.validator_set.select_leader(current_view);

        if expected_leader.validator_id != self.my_id
            || !expected_leader.matches_public_key(self.my_keypair.public_key().as_bytes())
        {
            return Err(BftError::LeaderMismatch {
                expected: Box::new(expected_leader.validator_id),
                actual: Box::new(self.my_id),
            });
        }

        let mut leaves: Vec<Hash512> = all_txs.iter().map(|t| t.tx_id()).collect();
        for (v1, v2) in &equivocations {
            leaves.push(hash_equivocation_pair(v1, v2));
        }
        let tree = MerkleTree512::from_leaves(&leaves)
            .map_err(|e| BftError::InvalidProposal(e.to_string()))?;

        let justify_qc = self.state.highest_qc.clone();
        let parent_hash = justify_qc.block_hash;

        let mut header = BlockHeader {
            parent_hash,
            height,
            view: current_view,
            tx_merkle_root: tree.root(),
            state_root,
            timestamp,
            proposer: self.my_id,
            justify_qc,
            proposer_signature: Vec::new(),
        };
        let prop_digest = header.proposal_sign_digest();
        let prop_sig = self
            .my_keypair
            .sign(prop_digest.as_bytes())
            .map_err(|e| BftError::InvalidProposal(format!("Error firmando cabecera de bloque: {e}")))?;
        header.proposer_signature = prop_sig.to_bytes();

        let block = Block::new_with_equivocations(header, all_txs, equivocations)
            .map_err(|e| BftError::InvalidProposal(e.to_string()))?;

        self.state.add_block(block.clone());
        Ok(block)
    }

    /// Genera una propuesta de bloque con la raíz criptográfica de estado (state_root) indicada.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_block_with_state_root(
        &mut self,
        height: BlockHeight,
        total_blocks: BlockHeight,
        timestamp: u64,
        mempool: &Mempool,
        crlist: &InclusionList,
        max_block_weight: usize,
        state_root: Hash512,
    ) -> Result<Block, BftError> {
        let subsidy = BlockRewardCalculator::block_reward(height, total_blocks)
            .map_err(|e| BftError::UtxoError(e.to_string()))?;
        let coinbase = CoinbaseBuilder::build(height, subsidy, self.reward_address, b"rots_bft_block")
            .map_err(|e| BftError::UtxoError(e.to_string()))?;

        self.propose_block_with_coinbase(
            height,
            timestamp,
            mempool,
            crlist,
            max_block_weight,
            state_root,
            coinbase,
        )
    }

    /// Genera una propuesta de bloque calculando automáticamente el `state_root` y las comisiones si se suministra el `UtxoSet`.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_block_with_utxo(
        &mut self,
        height: BlockHeight,
        total_blocks: BlockHeight,
        timestamp: u64,
        mempool: &Mempool,
        crlist: &InclusionList,
        max_block_weight: usize,
        utxo_set: Option<&UtxoSet>,
    ) -> Result<Block, BftError> {
        if let Some(set) = utxo_set {
            let mut simulated_set = set.clone();

            let mut raw_txs = mempool.select_block_transactions(max_block_weight);
            let mut current_weight: usize = raw_txs.iter().map(|t| t.size_bytes()).sum();
            for req_tx in &crlist.required_transactions {
                if !raw_txs.iter().any(|t| t.tx_id() == req_tx.tx_id()) {
                    let req_size = req_tx.size_bytes();
                    if current_weight.saturating_add(req_size) <= max_block_weight {
                        current_weight = current_weight.saturating_add(req_size);
                        raw_txs.push(req_tx.clone());
                    }
                }
            }

            // Filtrar y aplicar transacciones válidas directamente sobre el estado simulado,
            // acumulando las comisiones exactas sin clonaciones de memoria redundantes (VULN-22)
            let mut txs = Vec::with_capacity(raw_txs.len());
            let mut total_fees = Amount::ZERO;
            for tx in raw_txs {
                if let Ok(fee) = simulated_set.apply_transaction(&tx, height) {
                    total_fees = total_fees
                        .checked_add(fee)
                        .map_err(|e| BftError::UtxoError(e.to_string()))?;
                    txs.push(tx);
                }
            }

            let subsidy = BlockRewardCalculator::block_reward(height, total_blocks)
                .map_err(|e| BftError::UtxoError(e.to_string()))?;

            let total_reward = subsidy
                .checked_add(total_fees)
                .map_err(|e| BftError::UtxoError(e.to_string()))?;

            let coinbase = CoinbaseBuilder::build(height, total_reward, self.reward_address, b"rots_bft_block")
                .map_err(|e| BftError::UtxoError(e.to_string()))?;

            simulated_set.apply_coinbase(&coinbase, height);

            let state_root = simulated_set.state_root();

            let mut all_txs = Vec::with_capacity(1 + txs.len());
            all_txs.push(coinbase);
            all_txs.extend(txs);

            self.build_block_proposal(height, timestamp, state_root, all_txs)
        } else {
            self.propose_block_with_state_root(
                height,
                total_blocks,
                timestamp,
                mempool,
                crlist,
                max_block_weight,
                Hash512::ZERO,
            )
        }
    }

    /// Genera una propuesta de bloque con state_root por defecto (ZERO).
    pub fn propose_block(
        &mut self,
        height: BlockHeight,
        total_blocks: BlockHeight,
        timestamp: u64,
        mempool: &Mempool,
        crlist: &InclusionList,
        max_block_weight: usize,
    ) -> Result<Block, BftError> {
        self.propose_block_with_state_root(
            height,
            total_blocks,
            timestamp,
            mempool,
            crlist,
            max_block_weight,
            Hash512::ZERO,
        )
    }

    /// Retorna el comité anterior únicamente si sigue dentro de su ventana de gracia acotada.
    pub fn active_previous_validator_set(&self, view: ViewNumber) -> Option<&ValidatorSet> {
        let expiry = self.previous_validator_set_expiry_view?;
        if view <= expiry && self.pacemaker.current_view() <= expiry {
            self.previous_validator_set.as_ref()
        } else {
            None
        }
    }

    /// Expira explícitamente el comité anterior una vez superada la ventana de transición o confirmado un QC del nuevo comité.
    pub fn expire_previous_validator_set(&mut self) {
        self.previous_validator_set = None;
        self.previous_validator_set_expiry_view = None;
    }

    /// Verifica un QC contra el comité activo o contra el comité anterior dentro de su ventana de gracia.
    /// Si el QC no génesis verifica contra el comité activo, expira inmediatamente el comité anterior.
    pub fn verify_qc_with_grace(&mut self, qc: &QuorumCertificate) -> Result<(), BftError> {
        if qc.view.as_u64() >= u64::MAX - 1 {
            return Err(BftError::InvalidProposal(
                "Vista de QC cercana a u64::MAX rechazada".into(),
            ));
        }
        match qc.verify(&self.validator_set) {
            Ok(()) => {
                if !qc.is_genesis() {
                    self.expire_previous_validator_set();
                }
                Ok(())
            }
            Err(err) => {
                if let Some(prev_set) = self.active_previous_validator_set(qc.view) {
                    qc.verify(prev_set).map_err(|_| err.into())
                } else {
                    Err(err.into())
                }
            }
        }
    }

    /// Prevalida firma del proponente, líder, QC, Merkle, peso, crList y SafeNode SIN mutar estado
    /// (evita clonar `UtxoSet` ante propuestas maliciosas o no autenticadas).
    pub fn prevalidate_proposal(
        &self,
        block: &Block,
        crlist: &InclusionList,
        max_block_weight: usize,
    ) -> Result<(), BftError> {
        let header = &block.header;

        // SEC-BFT-08: Validación temporal contra reloj del sistema (máxima deriva 15s) y bloque padre
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let max_allowed_timestamp = now.saturating_add(15);
        if header.timestamp > max_allowed_timestamp {
            return Err(BftError::InvalidProposal(format!(
                "Timestamp del bloque ({}) excede la deriva de reloj máxima permitida de 15s (límite: {})",
                header.timestamp, max_allowed_timestamp
            )));
        }

        if let Some(parent) = self.state.get_block(&header.parent_hash) {
            if header.timestamp < parent.header.timestamp {
                return Err(BftError::InvalidProposal(format!(
                    "Timestamp del bloque ({}) es menor que el timestamp del bloque padre ({})",
                    header.timestamp, parent.header.timestamp
                )));
            }
        }

        // 0b. Validación estructural obligatoria del bloque (no vacío, coinbase válida, sin duplicados y raíz Merkle)
        if !block.verify_merkle_root() {
            return Err(BftError::InvalidProposal(
                "Estructura de bloque o raíz de Merkle inválida".into(),
            ));
        }

        // 1. Verificación de vista (y protección contra saturación u64::MAX / Liveness Kill)
        if header.view.as_u64() >= u64::MAX - 1 {
            return Err(BftError::InvalidProposal(
                "Vista de propuesta cerca de u64::MAX rechazada".into(),
            ));
        }
        if header.view < self.pacemaker.current_view() {
            return Err(BftError::ViewBehindCurrent {
                current: self.pacemaker.current_view().as_u64(),
                proposal: header.view.as_u64(),
            });
        }

        // 2. Verificación del líder legítimo y firma criptográfica del proponente
        let expected_leader = self.validator_set.select_leader(header.view);
        if expected_leader.validator_id != header.proposer {
            return Err(BftError::LeaderMismatch {
                expected: Box::new(expected_leader.validator_id),
                actual: Box::new(header.proposer),
            });
        }
        header.verify_proposer_signature(&expected_leader.public_key)?;

        // 3. Verificación del justify_qc (soporta transición de época solo dentro de ventana acotada)
        if header.justify_qc.view >= header.view {
            return Err(BftError::InvalidProposal(format!(
                "justify_qc.view ({}) debe ser estrictamente menor que header.view ({})",
                header.justify_qc.view, header.view
            )));
        }
        if let Err(err) = header.justify_qc.verify(&self.validator_set) {
            if let Some(prev_set) = self.active_previous_validator_set(header.justify_qc.view) {
                header.justify_qc.verify(prev_set).map_err(|_| err)?;
            } else {
                return Err(err.into());
            }
        }

        // 3b. Protección contra saltos arbitrarios de vista sin quórum (CRIT-03)
        if header.view > self.pacemaker.current_view()
            && header.justify_qc.view.next() != header.view
            && !self
                .state
                .certified_timeout_views
                .contains(&header.view.as_u64().saturating_sub(1))
        {
            return Err(BftError::InvalidProposal(format!(
                "Salto de vista a {} sin justify_qc consecutivo ni TimeoutCertificate para vista {}",
                header.view,
                header.view.as_u64().saturating_sub(1)
            )));
        }

        // 4. Verificación de peso máximo del bloque (incluyendo coinbase) y cumplimiento de la crList
        let total_weight = block.total_tx_weight_bytes();
        if total_weight > max_block_weight {
            return Err(BftError::InvalidProposal(format!(
                "Peso total del bloque ({total_weight} B) excede el máximo permitido ({max_block_weight} B)"
            )));
        }

        InclusionListValidator::validate_block_against_crlist(
            block.regular_transactions(),
            crlist,
            max_block_weight,
        )?;

        // 4b. Consistencia estructural entre parent_hash, justify_qc y altura
        if header.parent_hash != header.justify_qc.block_hash {
            return Err(BftError::InvalidProposal(
                "parent_hash del bloque no coincide con justify_qc.block_hash".into(),
            ));
        }
        if let Some(parent) = self.state.get_block(&header.parent_hash) {
            if header.height.as_u64() != parent.header.height.as_u64().saturating_add(1) {
                return Err(BftError::InvalidProposal(format!(
                    "Altura del bloque ({}) no es consecutiva a la del padre ({})",
                    header.height.as_u64(),
                    parent.header.height.as_u64()
                )));
            }
        } else if header.parent_hash.is_zero() {
            if header.height.as_u64() < 1 {
                return Err(BftError::InvalidProposal(
                    "Altura del primer bloque post-génesis debe ser >= 1".into(),
                ));
            }
        } else if header.height.as_u64() != header.justify_qc.height.as_u64().saturating_add(1) {
            return Err(BftError::InvalidProposal(format!(
                "Altura del bloque ({}) no es consecutiva a justify_qc.height ({})",
                header.height.as_u64(),
                header.justify_qc.height.as_u64()
            )));
        }

        // 5. Evaluación del predicado SafeNode
        self.safety.check_safe_node(header)?;
        Ok(())
    }

    /// Procesa una propuesta de bloque recibida: valida reglas de liderazgo, crList, SafeNode y emite un voto.
    pub fn handle_proposal(
        &mut self,
        block: &Block,
        crlist: &InclusionList,
        max_block_weight: usize,
    ) -> Result<Vote, BftError> {
        self.prevalidate_proposal(block, crlist, max_block_weight)?;
        let header = &block.header;

        // Si el justify_qc no génesis fue validado por el comité activo, expirar el comité anterior
        if !header.justify_qc.is_genesis() && header.justify_qc.verify(&self.validator_set).is_ok() {
            self.expire_previous_validator_set();
        }

        // 6. Firmar el voto post-cuántico
        let digest = Vote::compute_digest(&block.block_hash(), header.view, header.height);
        let signature = self
            .my_keypair
            .sign(digest.as_bytes())
            .map_err(|e| BftError::SafetyRuleViolation(e.to_string()))?;

        // 7. Persistir estado de seguridad en una sola escritura atómica ANTES de emitir el voto
        self.safety
            .record_vote_and_lock(header.view, &header.justify_qc)?;

        // BFT-CRIT-02: Procesar commit en réplicas al justificar ancestros via justify_qc
        if header.justify_qc.view > self.state.highest_qc.view {
            self.state.highest_qc = header.justify_qc.clone();
        }
        let _ = self.state.process_commit(&header.justify_qc);
        // Sincronizar el Pacemaker solo hasta la vista de la propuesta (nunca a view + 1 antes de
        // formar el QC o TC de esta vista, evitando cascadas de propuestas sin quórum).
        self.pacemaker.advance_to(header.justify_qc.view.next());
        self.pacemaker.advance_to(header.view);
        self.state.add_block(block.clone());

        Ok(Vote {
            block_hash: block.block_hash(),
            view: header.view,
            height: header.height,
            voter: self.my_id,
            signature: signature.to_bytes(),
        })
    }

    /// Recibe un voto, lo acumula y, si alcanza quórum (> 2/3), genera un QC y verifica compromiso (Commit).
    /// No actualiza `locked_qc` prematuramente en el 1-chain QC (regla estricta HotStuff para preservar viveza).
    pub fn handle_vote(&mut self, vote: Vote) -> Result<Option<QuorumCertificate>, BftError> {
        if vote.view.as_u64() >= u64::MAX - 1 {
            return Err(BftError::InvalidProposal(
                "Vista de voto cercana a u64::MAX rechazada".into(),
            ));
        }
        let mut verified_with_current = false;
        let qc_opt = match self.state.add_vote(vote.clone(), &self.validator_set) {
            Ok(opt) => {
                verified_with_current = true;
                opt
            }
            Err(err) => {
                if let Some(prev_set) = self.active_previous_validator_set(vote.view).cloned() {
                    self.state.add_vote(vote, &prev_set).map_err(|_| err)?
                } else {
                    return Err(err);
                }
            }
        };

        if let Some(qc) = qc_opt {
            if verified_with_current {
                self.expire_previous_validator_set();
            }
            self.pacemaker.advance_to(qc.view.next());
            let _committed_block = self.state.process_commit(&qc);
            Ok(Some(qc))
        } else {
            Ok(None)
        }
    }

    /// Actualiza el comité de validadores del motor BFT con expiración acotada del comité anterior.
    pub fn update_validator_set(&mut self, new_set: ValidatorSet) {
        let expiry = ViewNumber::new(
            self.pacemaker
                .current_view()
                .as_u64()
                .saturating_add(PREVIOUS_COMMITTEE_GRACE_VIEWS),
        );
        self.previous_validator_set = Some(std::mem::replace(&mut self.validator_set, new_set));
        self.previous_validator_set_expiry_view = Some(expiry);
    }

    /// Emite un voto de expiración (TimeoutVote) firmado para la vista actual del Pacemaker,
    /// registrando la vista en `SafetyRules` para impedir votar posteriormente en esa misma vista.
    pub fn create_timeout_vote(&mut self) -> Result<TimeoutVote, BftError> {
        if !self.validator_set.contains(&self.my_id) {
            return Err(BftError::SafetyRuleViolation(format!(
                "El nodo {} no pertenece al comité validador activo",
                self.my_id
            )));
        }
        let view = self.pacemaker.current_view();
        if view.as_u64() >= u64::MAX - 1 {
            return Err(BftError::InvalidProposal(
                "Vista actual cercana a u64::MAX".into(),
            ));
        }
        self.safety.record_timeout(view)?;

        let high_qc_view = self.state.highest_qc.view;
        let digest = TimeoutVote::compute_digest(view, high_qc_view);
        let signature = self
            .my_keypair
            .sign(digest.as_bytes())
            .map_err(|e| BftError::InvalidProposal(e.to_string()))?;

        Ok(TimeoutVote {
            view,
            voter_id: self.my_id,
            high_qc_view,
            signature: signature.to_bytes(),
        })
    }

    /// Procesa un TimeoutVote entrante y, si alcanza quórum (> 2/3), genera un TimeoutCertificate y avanza la vista.
    pub fn handle_timeout_vote(
        &mut self,
        tv: TimeoutVote,
    ) -> Result<Option<TimeoutCertificate>, BftError> {
        if tv.view.as_u64() >= u64::MAX - 1 {
            return Err(BftError::InvalidProposal(
                "Vista de TimeoutVote cercana a u64::MAX rechazada".into(),
            ));
        }
        let mut verified_with_current = false;
        let tc_opt = match self.state.add_timeout_vote(tv.clone(), &self.validator_set) {
            Ok(opt) => {
                verified_with_current = true;
                opt
            }
            Err(err) => {
                if let Some(prev_set) = self.active_previous_validator_set(tv.view).cloned() {
                    self.state.add_timeout_vote(tv, &prev_set).map_err(|_| err)?
                } else {
                    return Err(err);
                }
            }
        };
        if let Some(tc) = tc_opt {
            if verified_with_current {
                self.expire_previous_validator_set();
            }
            self.pacemaker.advance_to(tc.view.next());
            return Ok(Some(tc));
        }
        Ok(None)
    }

    /// Verifica y procesa un TimeoutCertificate recibido de la red, sincronizando la vista y `highest_qc`.
    pub fn handle_timeout_certificate(
        &mut self,
        tc: &TimeoutCertificate,
    ) -> Result<(), BftError> {
        if tc.view.as_u64() >= u64::MAX - 1 {
            return Err(BftError::InvalidProposal(
                "Vista de TimeoutCertificate cercana a u64::MAX rechazada".into(),
            ));
        }
        match tc.verify(&self.validator_set) {
            Ok(()) => {
                self.expire_previous_validator_set();
            }
            Err(err) => {
                if let Some(prev_set) = self.active_previous_validator_set(tc.view) {
                    tc.verify(prev_set).map_err(|_| err)?;
                } else {
                    return Err(err.into());
                }
            }
        }
        self.state.certified_timeout_views.insert(tc.view.as_u64());
        if let Some(ref hqc) = tc.high_qc {
            if hqc.view > self.state.highest_qc.view {
                self.state.highest_qc = hqc.clone();
            }
        }
        self.pacemaker.advance_to(tc.view.next());
        Ok(())
    }

    /// Retorna el conjunto de hashes de bloques finalizados irrevocablemente.
    pub fn committed_blocks(&self) -> &HashSet<Hash512> {
        self.state.committed_blocks()
    }

    /// Ejecuta la política de poda y ventana deslizante sobre el estado de consenso en memoria.
    pub fn prune_consensus_state(&mut self) -> (usize, usize, usize) {
        self.state.prune()
    }
}

impl<K: PqcKeyPair> Drop for BftEngine<K> {
    fn drop(&mut self) {
        self.clear_sensitive_keys();
    }
}
