//! Motor de consenso BFT completo que orquesta propuestas, votos y certificados QC.

use std::collections::HashSet;
use curve25519_dalek::ristretto::RistrettoPoint;
use fips203::ml_kem_1024;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;
use rots_consensus_types::{
    Block, BlockHeader, QuorumCertificate, ValidatorSet, Vote,
};
use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
use rots_crypto_pqc::{MlDsa87KeyPair, PqcKeyPair, PqcPublicKey, PqcSignature};
use rots_crypto_threshold::decryption::DecryptionShare;
use rots_crypto_threshold::dkg::{PrivateShare, ThresholdKeySet};
use rots_mempool::{InclusionList, InclusionListValidator, Mempool};
use rots_monetary::BlockRewardCalculator;
use rots_tx::{CoinbaseBuilder, Transaction};
use rots_types::BlockHeight;
use rots_utxo::{BlockApplicator, UtxoSet};

use crate::error::BftError;
use crate::pacemaker::Pacemaker;
use crate::safety::SafetyRules;
use crate::state::ConsensusState;

/// Motor de consenso BFT para un nodo validador en ROTS.
///
/// Es genérico sobre el algoritmo criptográfico post-cuántico `K: PqcKeyPair`,
/// admitiendo de forma polimórfica ML-DSA-87 (por defecto), Falcon-1024 o esquema Híbrido dual.
pub struct BftEngine<K: PqcKeyPair = MlDsa87KeyPair> {
    pub validator_set: ValidatorSet,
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

        Ok(Self {
            validator_set,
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

    /// Emite una cuota de descifrado con prueba DLEQ Chaum-Pedersen para un punto efímero dado.
    pub fn generate_decryption_share<R: RngCore + CryptoRng>(
        &self,
        ephemeral_point: &RistrettoPoint,
        rng: &mut R,
    ) -> Result<DecryptionShare, BftError> {
        let share = self
            .my_threshold_share
            .as_ref()
            .ok_or_else(|| BftError::ThresholdError("Validador no posee cuota privada por umbral".into()))?;

        Ok(DecryptionShare::create(share, ephemeral_point, rng))
    }

    /// Verifica formalmente una cuota de descifrado con prueba DLEQ recibida de otro validador.
    pub fn verify_decryption_share(
        &self,
        share: &DecryptionShare,
        ephemeral_point: &RistrettoPoint,
    ) -> Result<(), BftError> {
        let key_set = self
            .threshold_key_set
            .as_ref()
            .ok_or_else(|| BftError::ThresholdError("Conjunto de claves por umbral no configurado".into()))?;

        let public_share = key_set
            .get_public_share(share.participant_id)
            .ok_or_else(|| BftError::ThresholdError(format!("Participante {} desconocido en keyset", share.participant_id)))?;

        share.verify(&public_share, ephemeral_point)?;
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

        // 2. Seleccionar transacciones respetando la crList anti-censura
        let mut txs = mempool.select_block_transactions(max_block_weight);

        for req_tx in &crlist.required_transactions {
            if !txs.iter().any(|t| t.tx_id() == req_tx.tx_id()) {
                txs.push(req_tx.clone());
            }
        }

        // 3. Vector final de transacciones (primera es Coinbase)
        let mut all_txs = Vec::with_capacity(1 + txs.len());
        all_txs.push(coinbase);
        all_txs.extend(txs);

        // 4. Construcción del árbol de Merkle para la cabecera
        let tx_ids: Vec<Hash512> = all_txs.iter().map(|t| t.tx_id()).collect();
        let tree = MerkleTree512::from_leaves(&tx_ids)
            .map_err(|e| BftError::InvalidProposal(e.to_string()))?;

        let justify_qc = self.state.highest_qc.clone();
        let parent_hash = justify_qc.block_hash;

        let header = BlockHeader {
            parent_hash,
            height,
            view: current_view,
            tx_merkle_root: tree.root(),
            state_root,
            timestamp,
            proposer: self.my_id,
            justify_qc,
        };

        let block = Block::new(header, all_txs)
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

            let mut txs = mempool.select_block_transactions(max_block_weight);
            for req_tx in &crlist.required_transactions {
                if !txs.iter().any(|t| t.tx_id() == req_tx.tx_id()) {
                    txs.push(req_tx.clone());
                }
            }

            // Calculamos comisiones de las transacciones simulando su ejecución sobre el UTXO
            let total_fees = BlockApplicator::compute_block_fees(&simulated_set, &txs, height)
                .map_err(|e| BftError::UtxoError(e.to_string()))?;

            let subsidy = BlockRewardCalculator::block_reward(height, total_blocks)
                .map_err(|e| BftError::UtxoError(e.to_string()))?;

            let total_reward = subsidy
                .checked_add(total_fees)
                .map_err(|e| BftError::UtxoError(e.to_string()))?;

            let coinbase = CoinbaseBuilder::build(height, total_reward, self.reward_address, b"rots_bft_block")
                .map_err(|e| BftError::UtxoError(e.to_string()))?;

            BlockApplicator::apply_block(
                &mut simulated_set,
                &coinbase,
                &txs,
                height,
                total_blocks,
            )
            .map_err(|e| BftError::UtxoError(e.to_string()))?;

            let state_root = simulated_set.state_root();

            self.propose_block_with_coinbase(
                height,
                timestamp,
                mempool,
                crlist,
                max_block_weight,
                state_root,
                coinbase,
            )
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

    /// Procesa una propuesta de bloque recibida: valida reglas de liderazgo, crList, SafeNode y emite un voto.
    pub fn handle_proposal(
        &mut self,
        block: &Block,
        crlist: &InclusionList,
        max_block_weight: usize,
    ) -> Result<Vote, BftError> {
        let header = &block.header;

        // 1. Verificación de vista
        if header.view < self.pacemaker.current_view() {
            return Err(BftError::ViewBehindCurrent {
                current: self.pacemaker.current_view().as_u64(),
                proposal: header.view.as_u64(),
            });
        }

        // 2. Verificación del líder legítimo para la vista de la propuesta
        let expected_leader = self.validator_set.select_leader(header.view);
        if expected_leader.validator_id != header.proposer {
            return Err(BftError::LeaderMismatch {
                expected: Box::new(expected_leader.validator_id),
                actual: Box::new(header.proposer),
            });
        }

        // 3. Verificación del justify_qc
        header.justify_qc.verify(&self.validator_set)?;

        // 4. Verificación de cumplimiento estricto de la crList anti-censura
        InclusionListValidator::validate_block_against_crlist(
            block.regular_transactions(),
            crlist,
            max_block_weight,
        )?;

        // 5. Evaluación del predicado SafeNode
        self.safety.check_safe_node(header)?;

        // 6. Firmar el voto post-cuántico
        let digest = Vote::compute_digest(&block.block_hash(), header.view, header.height);
        let signature = self
            .my_keypair
            .sign(digest.as_bytes())
            .map_err(|e| BftError::SafetyRuleViolation(e.to_string()))?;

        // 7. Actualizar estado y registrar el voto
        self.safety.record_vote(header.view)?;
        self.pacemaker.advance_to(header.view.next());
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
    pub fn handle_vote(&mut self, vote: Vote) -> Result<Option<QuorumCertificate>, BftError> {
        if let Some(qc) = self.state.add_vote(vote, &self.validator_set)? {
            // Actualizamos locked_qc y pacemaker
            self.safety.update_locked_qc(&qc)?;
            self.pacemaker.advance_to(qc.view.next());

            // Procesamos regla de finalidad (Commit)
            let _committed_block = self.state.process_commit(&qc);

            Ok(Some(qc))
        } else {
            Ok(None)
        }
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
