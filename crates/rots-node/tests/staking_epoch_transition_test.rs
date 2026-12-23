//! Prueba de integración para la conexión dinámica de StakingPool y transiciones de época BFT en ConsensusWorker (AUD-04).

use std::sync::{Arc, Mutex};
use rots_consensus_bft::BftEngine;
use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ValidatorInfo, ValidatorSet, ViewNumber, Vote};
use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
use rots_crypto_pqc::MlDsa87KeyPair;
use rots_mempool::{Mempool, MempoolConfig};
use rots_node::cluster::consensus_worker::{
    compute_epoch_entropy_root, compute_global_state_root_with_entropy, ConsensusWorker,
};
use rots_node::cluster::genesis::ClusterGenesis;
use rots_staking::{EpochSchedule, StakingPool, MINIMUM_VALIDATOR_STAKE};
use rots_storage::Database;
use rots_tx::{Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_monetary::constants::TOTAL_BLOCKS_CANONICAL;

#[test]
fn test_staking_dynamic_epoch_transition_in_consensus_worker() {
    let temp_dir = std::env::temp_dir().join("rots_test_staking_epoch_transition");
    let _ = std::fs::remove_dir_all(&temp_dir);

    let db = Database::open(&temp_dir).expect("Fallo al abrir base de datos");
    ClusterGenesis::init_database(&db).expect("Fallo al inicializar bloque Génesis");

    // 1. Inicializamos 4 validadores base para el comité BFT
    let kp0 = MlDsa87KeyPair::generate().unwrap();
    let kp1 = MlDsa87KeyPair::generate().unwrap();
    let kp2 = MlDsa87KeyPair::generate().unwrap();
    let kp3 = MlDsa87KeyPair::generate().unwrap();

    let v0 = ValidatorInfo {
        validator_id: hash512(kp0.public_key().as_bytes()),
        public_key: kp0.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let v1 = ValidatorInfo {
        validator_id: hash512(kp1.public_key().as_bytes()),
        public_key: kp1.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let v2 = ValidatorInfo {
        validator_id: hash512(kp2.public_key().as_bytes()),
        public_key: kp2.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let v3 = ValidatorInfo {
        validator_id: hash512(kp3.public_key().as_bytes()),
        public_key: kp3.public_key().as_bytes().to_vec(),
        weight: 1,
    };

    let initial_val_set = ValidatorSet::new(vec![v0.clone(), v1.clone(), v2.clone(), v3.clone()]).unwrap();

    // 2. Creamos el StakingPool con época reducida a 10 bloques para la prueba
    let schedule = EpochSchedule::new(10);
    let mut pool = StakingPool::new(initial_val_set.clone(), schedule);

    // Registramos un 5to candidato con stake muy alto
    let kp4 = MlDsa87KeyPair::generate().unwrap();
    let val4_id = hash512(kp4.public_key().as_bytes());
    let high_stake = MINIMUM_VALIDATOR_STAKE.checked_mul(10).unwrap();
    pool.register_candidate(val4_id, kp4.public_key().as_bytes().to_vec(), high_stake, 0).unwrap();

    let staking_pool = Arc::new(Mutex::new(pool));

    // 3. Inicializamos el ConsensusWorker
    let engine = BftEngine::new(initial_val_set.clone(), kp0.clone());
    let utxo_set = Arc::new(Mutex::new(db.load_utxo_snapshot().unwrap()));
    let mempool = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));
    let total_emission_blocks = BlockHeight::new(TOTAL_BLOCKS_CANONICAL);

    let mut worker = ConsensusWorker::new(
        engine,
        Arc::new(Mutex::new(db)),
        utxo_set,
        mempool,
        total_emission_blocks,
    );
    worker.set_staking_pool(Arc::clone(&staking_pool));

    assert_eq!(worker.engine.validator_set.validators().len(), 4);
    assert_eq!(staking_pool.lock().unwrap().current_epoch().as_u64(), 0);

    // 4. Simulamos la llegada y confirmación de bloques del 1 al 9 con líderes y QCs firmados por quórum real (3/4)
    let all_validators: Vec<(Hash512, &MlDsa87KeyPair)> = vec![
        (v0.validator_id, &kp0),
        (v1.validator_id, &kp1),
        (v2.validator_id, &kp2),
        (v3.validator_id, &kp3),
    ];
    let signers: Vec<(Hash512, &MlDsa87KeyPair)> = vec![
        (v0.validator_id, &kp0),
        (v1.validator_id, &kp1),
        (v2.validator_id, &kp2),
    ];
    let mut test_utxo = worker.db.lock().unwrap().load_utxo_snapshot().unwrap();
    let mut test_pool = staking_pool.lock().unwrap().clone();
    let mut parent_hash = Hash512::ZERO;
    let mut justify_qc = QuorumCertificate::genesis();
    let mut epoch_hashes: Vec<Hash512> = Vec::new();
    let mut epoch_qc_entropy: Vec<Hash512> = Vec::new();
    for h in 1..=9 {
        let view = ViewNumber::new(h);
        let leader = initial_val_set.select_leader(view).validator_id;
        let leader_kp = all_validators
            .iter()
            .find(|(id, _)| *id == leader)
            .map(|(_, kp)| *kp)
            .unwrap();
        let block = create_certified_block(
            BlockHeight::new(h),
            view,
            parent_hash,
            justify_qc,
            leader,
            leader_kp,
            &mut test_utxo,
            &mut test_pool,
            &mut epoch_hashes,
            &mut epoch_qc_entropy,
            total_emission_blocks,
        );
        parent_hash = block.block_hash();
        let cert_qc = sign_qc(&block, &signers);
        justify_qc = cert_qc.clone();
        worker
            .apply_historical_block_certified(&block, &cert_qc)
            .expect("Bloque debe aplicarse");
        // Aún en época 0
        assert_eq!(staking_pool.lock().unwrap().current_epoch().as_u64(), 0);
    }

    // 5. Aplicamos el bloque #10 (Frontera de época exacta para blocks_per_epoch = 10)
    let view10 = ViewNumber::new(10);
    let leader10 = initial_val_set.select_leader(view10).validator_id;
    let leader10_kp = all_validators
        .iter()
        .find(|(id, _)| *id == leader10)
        .map(|(_, kp)| *kp)
        .unwrap();
    let block_10 = create_certified_block(
        BlockHeight::new(10),
        view10,
        parent_hash,
        justify_qc,
        leader10,
        leader10_kp,
        &mut test_utxo,
        &mut test_pool,
        &mut epoch_hashes,
        &mut epoch_qc_entropy,
        total_emission_blocks,
    );
    let cert_qc_10 = sign_qc(&block_10, &signers);
    worker
        .apply_historical_block_certified(&block_10, &cert_qc_10)
        .expect("Bloque 10 debe aplicarse y gatillar época");

    // 6. Verificamos que la transición de época se ejecutó atómicamente:
    // - La época en StakingPool avanzó a 1
    assert_eq!(staking_pool.lock().unwrap().current_epoch().as_u64(), 1);

    // - El motor BFT en ConsensusWorker tiene su ValidatorSet actualizado
    let new_val_set = &worker.engine.validator_set;
    assert_eq!(new_val_set.validators().len(), 4);

    // - El nuevo candidato con alto stake fue incluido en la elección A-Res
    let elected_ids: Vec<Hash512> = new_val_set.validators().iter().map(|v| v.validator_id).collect();
    assert!(
        elected_ids.contains(&val4_id),
        "El nuevo candidato de alto stake debió ser electo en el comité BFT de la Época #1"
    );

    let _ = std::fs::remove_dir_all(temp_dir);
}

fn sign_qc(block: &Block, signers: &[(Hash512, &MlDsa87KeyPair)]) -> QuorumCertificate {
    let block_hash = block.block_hash();
    let digest = Vote::compute_digest(&block_hash, block.header.view, block.header.height);
    let signatures = signers
        .iter()
        .map(|(id, kp)| (*id, kp.sign(digest.as_bytes()).unwrap().as_bytes().to_vec()))
        .collect();
    QuorumCertificate {
        block_hash,
        view: block.header.view,
        height: block.header.height,
        signatures,
    }
}

#[allow(clippy::too_many_arguments)]
fn create_certified_block(
    height: BlockHeight,
    view: ViewNumber,
    parent_hash: Hash512,
    justify_qc: QuorumCertificate,
    proposer: Hash512,
    proposer_kp: &MlDsa87KeyPair,
    test_utxo: &mut rots_utxo::UtxoSet,
    test_pool: &mut StakingPool,
    epoch_hashes: &mut Vec<Hash512>,
    epoch_qc_entropy: &mut Vec<Hash512>,
    total_emission: BlockHeight,
) -> Block {
    let cb_in = TxInput::new_coinbase(b"dummy_cb");
    let cb_out = TxOutput::new(Amount::from_allianz(100), hash512(b"miner"));
    let cb_tx = Transaction::new_coinbase(1, cb_in, vec![cb_out], height).unwrap();

    let tx_merkle_root = MerkleTree512::from_leaves(&[cb_tx.tx_id()]).unwrap().root();

    rots_utxo::BlockApplicator::apply_block(
        test_utxo,
        &cb_tx,
        &[],
        height,
        total_emission,
    ).unwrap();

    if !justify_qc.is_genesis() {
        epoch_qc_entropy.push(justify_qc.signatures_commitment());
    }
    let is_boundary = test_pool.schedule().is_epoch_boundary(height);
    if is_boundary {
        let committee_size = test_pool.active_committee().validators().len().max(1);
        let _ = test_pool.try_epoch_transition_with_entropy(
            height,
            epoch_hashes,
            epoch_qc_entropy,
            committee_size,
        );
    }
    let entropy_root = if is_boundary {
        rots_crypto_hash::Hash512::ZERO
    } else {
        compute_epoch_entropy_root(epoch_hashes, epoch_qc_entropy)
    };
    let state_root = compute_global_state_root_with_entropy(
        test_utxo.state_root(),
        Some(test_pool.state_root()),
        None,
        Some(entropy_root),
    );

    let mut header = BlockHeader {
        parent_hash,
        height,
        view,
        tx_merkle_root,
        state_root,
        timestamp: 1700000000 + height.as_u64(),
        proposer,
        justify_qc,
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let prop_digest = header.proposal_sign_digest();
    header.proposer_signature = proposer_kp
        .sign(prop_digest.as_bytes())
        .unwrap()
        .as_bytes()
        .to_vec();

    let block = Block::new(header, vec![cb_tx]).unwrap();
    epoch_hashes.push(block.block_hash());
    block
}
