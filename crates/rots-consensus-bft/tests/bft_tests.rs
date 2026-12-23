use rots_consensus_bft::{BftEngine, BftError};
use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ValidatorInfo, ValidatorSet, ViewNumber, Vote};
use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
use rots_crypto_pqc::{MlDsa87KeyPair, PqcSignature};
use rots_mempool::{InclusionList, Mempool, MempoolConfig};
use rots_tx::CoinbaseBuilder;
use rots_types::BlockHeight;

#[test]
fn test_bft_full_consensus_round_and_finality() {
    // 1. Crear 4 validadores con claves post-cuánticas ML-DSA-87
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

    let val_set = ValidatorSet::new(vec![v0.clone(), v1.clone(), v2.clone(), v3.clone()]).unwrap();
    assert_eq!(val_set.quorum_threshold(), 3);

    // 2. Inicializar los motores BFT para cada nodo
    let mut engine0 = BftEngine::new(val_set.clone(), kp0);
    let mut engine1 = BftEngine::new(val_set.clone(), kp1);
    let mut engine2 = BftEngine::new(val_set.clone(), kp2);
    let mut _engine3 = BftEngine::new(val_set.clone(), kp3);

    let mempool = Mempool::new(MempoolConfig::default());
    let crlist = InclusionList::default();
    let total_blocks = BlockHeight::new(1_000_000);
    let max_weight = 2_000_000;

    // --- RONDA 1 (Vista 1): Líder es Validador 1 (1 % 4 = 1) ---
    assert_eq!(engine1.pacemaker.current_view().as_u64(), 1);
    assert_eq!(val_set.select_leader(engine1.pacemaker.current_view()).validator_id, v1.validator_id);

    let block1 = engine1
        .propose_block(
            BlockHeight::new(1),
            total_blocks,
            1000,
            &mempool,
            &crlist,
            max_weight,
        )
        .expect("Propuesta de Bloque 1 por líder 1");

    let block1_hash = block1.block_hash();

    // Los nodos validan la propuesta del Bloque 1 y emiten sus votos firmados
    let vote0 = engine0.handle_proposal(&block1, &crlist, max_weight).unwrap();
    let vote1 = engine1.handle_proposal(&block1, &crlist, max_weight).unwrap();
    let vote2 = engine2.handle_proposal(&block1, &crlist, max_weight).unwrap();

    // Acumulamos votos en engine1
    assert!(engine1.handle_vote(vote0).unwrap().is_none());
    assert!(engine1.handle_vote(vote1).unwrap().is_none());
    // El 3er voto alcanza el quórum (> 2/3) y produce el QuorumCertificate QC1
    let qc1 = engine1.handle_vote(vote2).unwrap().expect("QC1 debe ser generado");
    assert_eq!(qc1.block_hash, block1_hash);

    // Propagamos QC1 a engine2 para que avance su vista a 2
    let val_root = val_set.merkle_root();
    engine2.handle_vote(engine1.state.votes[&(val_root, block1_hash, qc1.view, qc1.height)][0].clone()).unwrap();
    engine2.handle_vote(engine1.state.votes[&(val_root, block1_hash, qc1.view, qc1.height)][1].clone()).unwrap();
    engine2.handle_vote(engine1.state.votes[&(val_root, block1_hash, qc1.view, qc1.height)][2].clone()).unwrap();

    // --- RONDA 2 (Vista 2): Líder es Validador 2 (2 % 4 = 2) ---
    assert_eq!(engine2.pacemaker.current_view().as_u64(), 2);
    assert_eq!(val_set.select_leader(engine2.pacemaker.current_view()).validator_id, v2.validator_id);

    let block2 = engine2
        .propose_block(
            BlockHeight::new(2),
            total_blocks,
            1002,
            &mempool,
            &crlist,
            max_weight,
        )
        .expect("Propuesta de Bloque 2 por líder 2");

    assert_eq!(block2.header.parent_hash, block1_hash);

    // Los nodos votan por el Bloque 2
    let b2_vote0 = engine0.handle_proposal(&block2, &crlist, max_weight).unwrap();
    let b2_vote1 = engine1.handle_proposal(&block2, &crlist, max_weight).unwrap();
    let b2_vote2 = engine2.handle_proposal(&block2, &crlist, max_weight).unwrap();

    // Al acumular 3 votos para Bloque 2 en engine2, se produce QC2 y el Bloque 1 queda FINALIZADO
    engine2.handle_vote(b2_vote0).unwrap();
    engine2.handle_vote(b2_vote1).unwrap();
    let _qc2 = engine2.handle_vote(b2_vote2).unwrap().expect("QC2 generado");

    // Verificamos que el Bloque 1 fue irrevocablemente comprometido (finalidad definitiva)
    assert!(
        engine2.committed_blocks().contains(&block1_hash),
        "El Bloque 1 debe estar definitivamente finalizado (committed) por la regla de 2 cadenas"
    );
}

#[test]
fn test_leader_mismatch_rejected() {
    let kp0 = MlDsa87KeyPair::generate().unwrap();
    let kp1 = MlDsa87KeyPair::generate().unwrap();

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

    let val_set = ValidatorSet::new(vec![v0, v1]).unwrap();

    // En vista 1 el líder es el índice 1 (1 % 2 = 1). Si el nodo 0 intenta proponer en vista 1, debe fallar.
    let mut engine0 = BftEngine::new(val_set, kp0);
    let mempool = Mempool::new(MempoolConfig::default());
    let crlist = InclusionList::default();

    let res = engine0.propose_block(
        BlockHeight::new(1),
        BlockHeight::new(100),
        1000,
        &mempool,
        &crlist,
        2_000_000,
    );

    assert!(matches!(res, Err(BftError::LeaderMismatch { .. })));
}

#[test]
fn test_two_chain_commit_consecutive_views_enforcement() {
    use rots_consensus_bft::state::ConsensusState;
    use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ViewNumber};
    use rots_crypto_hash::{Hash512, MerkleTree512};
    use rots_tx::CoinbaseBuilder;
    use rots_types::{Amount, BlockHeight};

    let mut state = ConsensusState::new();

    // 1. Bloque 1 en vista 1
    let cb1 = CoinbaseBuilder::build(
        BlockHeight::new(1),
        Amount::from_tokens(50).unwrap(),
        Hash512::ZERO,
        b"cb1",
    )
    .unwrap();
    let root1 = MerkleTree512::from_leaves(&[cb1.tx_id()]).unwrap().root();
    let header1 = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: root1,
        state_root: Hash512::ZERO,
        timestamp: 1000,
        proposer: Hash512::ZERO,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let block1 = Block::new(header1, vec![cb1]).unwrap();
    let block1_hash = block1.block_hash();
    state.add_block(block1);

    let qc1 = QuorumCertificate {
        block_hash: block1_hash,
        view: ViewNumber::new(1),
        height: BlockHeight::new(1),
        signatures: vec![],
    };

    // 2. Simular un timeout en la vista 2: el bloque 2 se propone en la vista 3 (NO consecutiva: 3 != 1 + 1)
    let cb2 = CoinbaseBuilder::build(
        BlockHeight::new(2),
        Amount::from_tokens(50).unwrap(),
        Hash512::ZERO,
        b"cb2",
    )
    .unwrap();
    let root2 = MerkleTree512::from_leaves(&[cb2.tx_id()]).unwrap().root();
    let header2 = BlockHeader {
        parent_hash: block1_hash,
        height: BlockHeight::new(2),
        view: ViewNumber::new(3), // Vista 3 (salta la vista 2)
        tx_merkle_root: root2,
        state_root: Hash512::ZERO,
        timestamp: 1005,
        proposer: Hash512::ZERO,
        justify_qc: qc1.clone(), // Justifica al bloque 1
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let block2 = Block::new(header2, vec![cb2]).unwrap();
    let block2_hash = block2.block_hash();
    state.add_block(block2);

    let qc2 = QuorumCertificate {
        block_hash: block2_hash,
        view: ViewNumber::new(3),
        height: BlockHeight::new(2),
        signatures: vec![],
    };

    // Con vistas no consecutivas (vista 3 sobre vista 1 tras timeout),
    // el modelo formal 2-Chain HotStuff PROHÍBE finalizar el bloque 1 directamente
    let commit_res = state.process_commit(&qc2);
    assert_eq!(commit_res, None, "No se debe comprometer si las vistas no son consecutivas");
    assert!(!state.committed_blocks().contains(&block1_hash));

    // 3. Bloque 3 se propone en vista 4 (estrictamente consecutiva con vista 3: 4 == 3 + 1)
    let cb3 = CoinbaseBuilder::build(
        BlockHeight::new(3),
        Amount::from_tokens(50).unwrap(),
        Hash512::ZERO,
        b"cb3",
    )
    .unwrap();
    let root3 = MerkleTree512::from_leaves(&[cb3.tx_id()]).unwrap().root();
    let header3 = BlockHeader {
        parent_hash: block2_hash,
        height: BlockHeight::new(3),
        view: ViewNumber::new(4), // Vista 4 consecutiva
        tx_merkle_root: root3,
        state_root: Hash512::ZERO,
        timestamp: 1010,
        proposer: Hash512::ZERO,
        justify_qc: qc2.clone(), // Justifica al bloque 2
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let block3 = Block::new(header3, vec![cb3]).unwrap();
    let block3_hash = block3.block_hash();
    state.add_block(block3);

    let qc3 = QuorumCertificate {
        block_hash: block3_hash,
        view: ViewNumber::new(4),
        height: BlockHeight::new(3),
        signatures: vec![],
    };

    // Al tener enlace consecutivo (vista 4 sobre vista 3), se compromete bloque 2 y su ancestro bloque 1
    let commit_res2 = state.process_commit(&qc3);
    assert_eq!(commit_res2, Some(block2_hash));
    assert!(state.committed_blocks().contains(&block1_hash), "Bloque 1 debe ser finalizado como ancestro");
    assert!(state.committed_blocks().contains(&block2_hash), "Bloque 2 debe ser finalizado");
}

#[test]
fn test_safety_rules_persistence_crash_recovery_and_monotonicity() {
    use rots_consensus_types::{BlockHeader, QuorumCertificate, ViewNumber};
    use rots_crypto_hash::Hash512;

    let temp_dir = std::env::temp_dir().join("rots_test_safety_crash_recovery");
    let _ = std::fs::remove_dir_all(&temp_dir);

    let kp = MlDsa87KeyPair::generate().unwrap();
    let kp2 = MlDsa87KeyPair::generate().unwrap();
    let v0 = ValidatorInfo {
        validator_id: hash512(kp.public_key().as_bytes()),
        public_key: kp.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let val_set = ValidatorSet::new(vec![v0]).unwrap();

    // 1. Inicializar BftEngine con almacenamiento
    let mut engine = BftEngine::new_with_storage(val_set.clone(), kp, &temp_dir).unwrap();
    assert_eq!(engine.safety.last_voted_view, None);
    assert_eq!(engine.safety.locked_qc, QuorumCertificate::genesis());

    // 2. Simular emisión de voto en vista 5
    engine.safety.record_vote(ViewNumber::new(5)).unwrap();

    // 3. Simular actualización de locked_qc a vista 4
    let fake_qc = QuorumCertificate {
        block_hash: hash512(b"locked_block"),
        view: ViewNumber::new(4),
        height: BlockHeight::new(10),
        signatures: vec![],
    };
    engine.safety.update_locked_qc(&fake_qc).unwrap();

    // 4. "Crash" del nodo (drop de engine) y reboot creando un nuevo motor desde la misma carpeta
    drop(engine);

    let restarted_engine = BftEngine::new_with_storage(val_set, kp2, &temp_dir).unwrap();
    assert_eq!(restarted_engine.safety.last_voted_view, Some(ViewNumber::new(5)));
    assert_eq!(restarted_engine.safety.locked_qc.view, ViewNumber::new(4));
    assert_eq!(restarted_engine.safety.locked_qc.block_hash, hash512(b"locked_block"));

    // 5. Verificar que el predicado SafeNode rechace intentos de votar en vistas pasadas (<= 5)
    let invalid_header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(11),
        view: ViewNumber::new(5), // Vista 5 ya votada
        tx_merkle_root: Hash512::ZERO,
        state_root: Hash512::ZERO,
        timestamp: 1000,
        proposer: Hash512::ZERO,
        justify_qc: fake_qc,
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let check_res = restarted_engine.safety.check_safe_node(&invalid_header);
    assert!(
        matches!(check_res, Err(BftError::SafetyRuleViolation(_))),
        "Debe rechazar votar en vista ya votada tras reinicio del nodo"
    );

    let _ = std::fs::remove_dir_all(temp_dir);
}

#[test]
fn test_consensus_state_sliding_window_pruning() {
    use rots_consensus_bft::state::ConsensusState;
    use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ViewNumber, Vote};
    use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
    use rots_tx::CoinbaseBuilder;
    use rots_types::{Amount, BlockHeight};

    // Ventana de 5 vistas y capacidad máxima de 3 bloques comprometidos en memoria
    let mut state = ConsensusState::new_with_window(5, 3);

    // 1. Crear e insertar bloques en las vistas 1, 3, 5, 8, 10
    let views = [1, 3, 5, 8, 10];
    let mut block_hashes = Vec::new();

    for &v in &views {
        let cb = CoinbaseBuilder::build(
            BlockHeight::new(v),
            Amount::from_tokens(50).unwrap(),
            Hash512::ZERO,
            format!("cb_{}", v).as_bytes(),
        )
        .unwrap();
        let root = MerkleTree512::from_leaves(&[cb.tx_id()]).unwrap().root();
        let header = BlockHeader {
            parent_hash: Hash512::ZERO,
            height: BlockHeight::new(v),
            view: ViewNumber::new(v),
            tx_merkle_root: root,
            state_root: Hash512::ZERO,
            timestamp: 1000 + v,
            proposer: Hash512::ZERO,
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: Vec::new(),
            outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
        };
        let block = Block::new(header, vec![cb]).unwrap();
        let h = block.block_hash();
        block_hashes.push(h);
        state.add_block(block);

        // Agregar un voto ficticio en esa misma vista
        let vote = Vote {
            block_hash: h,
            view: ViewNumber::new(v),
            height: BlockHeight::new(v),
            voter: hash512(format!("voter_{}", v).as_bytes()),
            signature: vec![0u8; 64],
        };
        state.votes.insert((Hash512::ZERO, h, ViewNumber::new(v), BlockHeight::new(v)), vec![vote]);
    }

    assert_eq!(state.blocks.len(), 5);
    assert_eq!(state.votes.len(), 5);

    // 2. Insertar 5 bloques comprometidos (h0, h1, h2, h3, h4)
    for &h in &block_hashes {
        state.committed_blocks.insert(h);
        state.committed_order.push_back(h);
    }
    assert_eq!(state.committed_blocks.len(), 5);

    // 3. Establecer highest_qc en vista 10 (cutoff_view = 10 - 5 = 5)
    state.highest_qc = QuorumCertificate {
        block_hash: block_hashes[4],
        view: ViewNumber::new(10),
        height: BlockHeight::new(10),
        signatures: vec![],
    };

    // 4. Ejecutar la poda
    let (pruned_votes, pruned_blocks, pruned_commits) = state.prune();

    // Verificaciones:
    // Vistas 1 y 3 < 5 -> 2 votos y 2 bloques purgados
    assert_eq!(pruned_votes, 2, "Debe podar exactamente 2 votos de vistas < 5");
    assert_eq!(pruned_blocks, 2, "Debe podar exactamente 2 bloques de vistas < 5");
    // 5 commits con límite de 3 -> 2 commits purgados (los más antiguos: 0 y 1)
    assert_eq!(pruned_commits, 2, "Debe podar exactamente 2 hashes comprometidos excedentes");

    assert_eq!(state.blocks.len(), 3, "Deben conservarse los bloques de vistas >= 5");
    assert_eq!(state.votes.len(), 3, "Deben conservarse los votos de vistas >= 5");
    assert_eq!(state.committed_blocks.len(), 3, "La ventana de committed_blocks debe ser 3");

    // Verificar que los bloques podados no existan y los conservados sí
    assert!(!state.blocks.contains_key(&block_hashes[0]), "Bloque vista 1 debe estar purgado");
    assert!(!state.blocks.contains_key(&block_hashes[1]), "Bloque vista 3 debe estar purgado");
    assert!(state.blocks.contains_key(&block_hashes[2]), "Bloque vista 5 debe conservarse");
    assert!(state.blocks.contains_key(&block_hashes[3]), "Bloque vista 8 debe conservarse");
    assert!(state.blocks.contains_key(&block_hashes[4]), "Bloque vista 10 debe conservarse");

    // Verificar que los hashes de commit conservados sean los últimos 3 (2, 3 y 4)
    assert!(!state.committed_blocks.contains(&block_hashes[0]), "Commit 0 debe estar purgado");
    assert!(!state.committed_blocks.contains(&block_hashes[1]), "Commit 1 debe estar purgado");
    assert!(state.committed_blocks.contains(&block_hashes[4]), "Commit 4 debe conservarse");
}

#[test]
fn test_bft_engine_sensitive_keys_zeroize_and_lifecycle() {
    use fips203::ml_kem_1024;
    use fips203::traits::{KeyGen, SerDes};
    use rand_core::OsRng;
    use rots_crypto_threshold::dkg::ThresholdKeySet;

    let mut rng = OsRng;
    let kp = MlDsa87KeyPair::generate().unwrap();
    let vinfo = ValidatorInfo {
        validator_id: hash512(kp.public_key().as_bytes()),
        public_key: kp.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let val_set = ValidatorSet::new(vec![vinfo]).unwrap();
    let mut engine = BftEngine::new(val_set, kp);

    let (key_set, shares) = ThresholdKeySet::generate(1, 1, &mut rng).unwrap();
    let (_ek, dk) = ml_kem_1024::KG::try_keygen_with_rng(&mut rng).unwrap();
    let share = shares[0].clone();

    // 1. Configurar claves por umbral
    engine.configure_threshold(key_set.clone(), Some(share), Some(dk));
    assert!(engine.pqc_decaps_key.is_some());
    assert!(engine.my_threshold_share.is_some());

    // 2. Reemplazo seguro en configure_threshold: zeroiza y limpia la cuota previa
    let (_ek2, dk2) = ml_kem_1024::KG::try_keygen_with_rng(&mut rng).unwrap();
    let dk2_bytes = dk2.clone().into_bytes();
    engine.configure_threshold(key_set, None, Some(dk2));

    assert!(engine.my_threshold_share.is_none());
    assert!(engine.pqc_decaps_key.is_some());
    assert_eq!(engine.pqc_decaps_key.as_ref().unwrap().clone().into_bytes(), dk2_bytes);

    // 3. clear_sensitive_keys limpia RAM inmediatamente
    engine.clear_sensitive_keys();
    assert!(engine.pqc_decaps_key.is_none());
    assert!(engine.my_threshold_share.is_none());

    // 4. Drop del motor asegura que la limpieza de claves ocurre al salir de ámbito
    {
        let mut local_engine = BftEngine::new(
            engine.validator_set.clone(),
            MlDsa87KeyPair::generate().unwrap(),
        );
        let (_ek3, dk3) = ml_kem_1024::KG::try_keygen_with_rng(&mut rng).unwrap();
        local_engine.pqc_decaps_key = Some(dk3);
        // local_engine sale de ámbito aquí invocando Drop::drop -> clear_sensitive_keys
    }
}

#[test]
fn test_bft_engine_falcon_and_hybrid_polymorphic_execution() {
    use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ViewNumber};
    use rots_crypto_hash::{Hash512, MerkleTree512};
    use rots_crypto_pqc::{Falcon1024KeyPair, HybridKeyPair, PqcPublicKey};
    use rots_tx::CoinbaseBuilder;
    use rots_types::Amount;

    // 1. Probar BftEngine polimórfico con Falcon1024KeyPair
    let falcon_kp = Falcon1024KeyPair::generate().unwrap();
    let val_info_falcon = ValidatorInfo::from_public_key(
        falcon_kp.public_key().as_bytes().to_vec(),
        1,
    );
    let falcon_id = val_info_falcon.validator_id;
    let val_set_falcon = ValidatorSet::new(vec![val_info_falcon]).unwrap();

    // Crear bloque propuesto para vista 1
    let coinbase = CoinbaseBuilder::build(
        BlockHeight::new(1),
        Amount::from_tokens(50).unwrap(),
        falcon_id,
        b"falcon_block",
    )
    .unwrap();
    let tx_ids = vec![coinbase.tx_id()];
    let tree = MerkleTree512::from_leaves(&tx_ids).unwrap();

    let mut header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: tree.root(),
        state_root: Hash512::ZERO,
        timestamp: 1000,
        proposer: falcon_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    header.proposer_signature = falcon_kp
        .sign(header.proposal_sign_digest().as_bytes())
        .unwrap()
        .to_bytes();
    let block = Block::new(header, vec![coinbase]).unwrap();
    let mut engine_falcon = BftEngine::new(val_set_falcon, falcon_kp);
    assert_eq!(engine_falcon.my_id, hash512(engine_falcon.my_public_key()));
    let crlist = InclusionList::default();

    // engine_falcon emite un voto firmado con Falcon-1024
    let vote_falcon = engine_falcon
        .handle_proposal(&block, &crlist, 2_000_000)
        .expect("Procesamiento de propuesta con Falcon-1024");
    assert_eq!(vote_falcon.voter, engine_falcon.my_id);
    assert!(vote_falcon.verify(&engine_falcon.validator_set).is_ok());

    // 2. Probar BftEngine polimórfico con HybridKeyPair
    let hybrid_kp = HybridKeyPair::generate().unwrap();
    let val_info_hybrid = ValidatorInfo::from_public_key(
        hybrid_kp.public_key().as_bytes().to_vec(),
        1,
    );
    let hybrid_id = val_info_hybrid.validator_id;
    let val_set_hybrid = ValidatorSet::new(vec![val_info_hybrid]).unwrap();

    let coinbase_hybrid = CoinbaseBuilder::build(
        BlockHeight::new(1),
        Amount::from_tokens(50).unwrap(),
        hybrid_id,
        b"hybrid_block",
    )
    .unwrap();
    let tx_ids_h = vec![coinbase_hybrid.tx_id()];
    let tree_h = MerkleTree512::from_leaves(&tx_ids_h).unwrap();

    let mut header_hybrid = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: tree_h.root(),
        state_root: Hash512::ZERO,
        timestamp: 1000,
        proposer: hybrid_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    header_hybrid.proposer_signature = hybrid_kp
        .sign(header_hybrid.proposal_sign_digest().as_bytes())
        .unwrap()
        .to_bytes();
    let block_hybrid = Block::new(header_hybrid, vec![coinbase_hybrid]).unwrap();
    let mut engine_hybrid = BftEngine::new(val_set_hybrid, hybrid_kp);
    assert_eq!(engine_hybrid.my_id, hash512(engine_hybrid.my_public_key()));

    // engine_hybrid emite un voto firmado con el esquema híbrido dual
    let vote_hybrid = engine_hybrid
        .handle_proposal(&block_hybrid, &crlist, 2_000_000)
        .expect("Procesamiento de propuesta con esquema Híbrido");
    assert_eq!(vote_hybrid.voter, engine_hybrid.my_id);
    assert!(vote_hybrid.verify(&engine_hybrid.validator_set).is_ok());
}

#[test]
fn test_replica_commits_block_on_proposal_receipt() {
    // BFT-CRIT-02: Las réplicas deben ejecutar finalidad al recibir una propuesta con justify_qc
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

    let val_set = ValidatorSet::new(vec![v0.clone(), v1.clone(), v2.clone(), v3.clone()]).unwrap();

    let mut engine0 = BftEngine::new(val_set.clone(), kp0);
    let mut engine1 = BftEngine::new(val_set.clone(), kp1);
    let mut engine2 = BftEngine::new(val_set.clone(), kp2);
    let mut engine3 = BftEngine::new(val_set.clone(), kp3);

    let mempool = Mempool::new(MempoolConfig::default());
    let crlist = InclusionList::default();
    let total_blocks = BlockHeight::new(1_000_000);
    let max_weight = 2_000_000;

    // Ronda 1 (Vista 1): Líder es v1
    let block1 = engine1
        .propose_block(BlockHeight::new(1), total_blocks, 1000, &mempool, &crlist, max_weight)
        .unwrap();
    let block1_hash = block1.block_hash();

    let vote0 = engine0.handle_proposal(&block1, &crlist, max_weight).unwrap();
    let vote1 = engine1.handle_proposal(&block1, &crlist, max_weight).unwrap();
    let vote2 = engine2.handle_proposal(&block1, &crlist, max_weight).unwrap();

    engine2.handle_vote(vote0).unwrap();
    engine2.handle_vote(vote1).unwrap();
    let _qc1 = engine2.handle_vote(vote2).unwrap().unwrap();

    // Ronda 2 (Vista 2): Líder es v2
    let block2 = engine2
        .propose_block(BlockHeight::new(2), total_blocks, 1002, &mempool, &crlist, max_weight)
        .unwrap();
    let _block2_hash = block2.block_hash();

    let b2_vote0 = engine0.handle_proposal(&block2, &crlist, max_weight).unwrap();
    let b2_vote1 = engine1.handle_proposal(&block2, &crlist, max_weight).unwrap();
    let b2_vote2 = engine2.handle_proposal(&block2, &crlist, max_weight).unwrap();

    engine3.handle_vote(b2_vote0).unwrap();
    engine3.handle_vote(b2_vote1).unwrap();
    let _qc2 = engine3.handle_vote(b2_vote2).unwrap().unwrap();

    // Ronda 3 (Vista 3): Líder es v3
    let block3 = engine3
        .propose_block(BlockHeight::new(3), total_blocks, 1004, &mempool, &crlist, max_weight)
        .unwrap();

    // v0 es una RÉPLICA para la Ronda 3.
    // Antes de recibir block3, el Bloque 1 no ha sido finalizado en v0 porque v0 nunca ensambló QC2 localmente.
    assert!(!engine0.committed_blocks().contains(&block1_hash));

    // v0 recibe block3. Como block3 contiene justify_qc = QC2 (que justifica a block2 que extiende a block1 consecutivamente),
    // v0 debe ejecutar process_commit(&block3.header.justify_qc) dentro de handle_proposal.
    let _vote_replica = engine0.handle_proposal(&block3, &crlist, max_weight).unwrap();

    // Verificamos que el Bloque 1 quedó FINALIZADO en la réplica v0
    assert!(
        engine0.committed_blocks().contains(&block1_hash),
        "La réplica debe finalizar el Bloque 1 al recibir la propuesta del Bloque 3 con justify_qc"
    );
}

#[test]
fn test_epoch_transition_justify_qc_verified_against_previous_validator_set() {
    use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ViewNumber};
    use rots_crypto_hash::{Hash512, MerkleTree512};
    use rots_tx::CoinbaseBuilder;
    use rots_types::Amount;

    // STK-HIGH-01: Probar que un justify_qc firmado por el comité anterior es aceptado tras update_validator_set
    let kp0 = MlDsa87KeyPair::generate().unwrap();
    let kp1 = MlDsa87KeyPair::generate().unwrap();
    let kp2 = MlDsa87KeyPair::generate().unwrap();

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

    let committee_a = ValidatorSet::new(vec![v0.clone(), v1.clone(), v2.clone()]).unwrap();

    // Nuevo comité B (validadores distintos)
    let kp3 = MlDsa87KeyPair::generate().unwrap();
    let kp4 = MlDsa87KeyPair::generate().unwrap();
    let kp5 = MlDsa87KeyPair::generate().unwrap();

    let v3 = ValidatorInfo {
        validator_id: hash512(kp3.public_key().as_bytes()),
        public_key: kp3.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let v4 = ValidatorInfo {
        validator_id: hash512(kp4.public_key().as_bytes()),
        public_key: kp4.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let v5 = ValidatorInfo {
        validator_id: hash512(kp5.public_key().as_bytes()),
        public_key: kp5.public_key().as_bytes().to_vec(),
        weight: 1,
    };

    let committee_b = ValidatorSet::new(vec![v3.clone(), v4.clone(), v5.clone()]).unwrap();

    // Generar un bloque en committee_A
    let cb_a = CoinbaseBuilder::build(
        BlockHeight::new(10),
        Amount::from_tokens(50).unwrap(),
        v1.validator_id,
        b"epoch_boundary_cb",
    )
    .unwrap();
    let root_a = MerkleTree512::from_leaves(&[cb_a.tx_id()]).unwrap().root();
    let header_a = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(10),
        view: ViewNumber::new(10),
        tx_merkle_root: root_a,
        state_root: Hash512::ZERO,
        timestamp: 2000,
        proposer: v1.validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let block_a = Block::new(header_a, vec![cb_a]).unwrap();
    let block_a_hash = block_a.block_hash();

    // Crear votos para block_a firmados por committee_A
    let digest_a = rots_consensus_types::Vote::compute_digest(&block_a_hash, ViewNumber::new(10), BlockHeight::new(10));
    let sig0 = kp0.sign(digest_a.as_bytes()).unwrap();
    let sig1 = kp1.sign(digest_a.as_bytes()).unwrap();
    let sig2 = kp2.sign(digest_a.as_bytes()).unwrap();

    let qc_epoch_a = QuorumCertificate {
        block_hash: block_a_hash,
        view: ViewNumber::new(10),
        height: BlockHeight::new(10),
        signatures: vec![
            (v0.validator_id, sig0.as_bytes().to_vec()),
            (v1.validator_id, sig1.as_bytes().to_vec()),
            (v2.validator_id, sig2.as_bytes().to_vec()),
        ],
    };

    // qc_epoch_a es válido para committee_A, pero no para committee_B
    assert!(qc_epoch_a.verify(&committee_a).is_ok());
    assert!(qc_epoch_a.verify(&committee_b).is_err());

    // Inicializamos un motor con committee_a y luego actualizamos a committee_b
    let mut engine_node = BftEngine::new(committee_a.clone(), kp3.clone());
    engine_node.update_validator_set(committee_b.clone());
    assert!(engine_node.previous_validator_set.is_some());

    // Avanzar vista del motor a 11
    engine_node.pacemaker.advance_to(ViewNumber::new(11));

    // En vista 11 el líder de committee_B es (11 % 3 = 2 -> v5). Probemos con líder correcto en vista 12 (12 % 3 = 0 -> v3 = kp3)
    engine_node.pacemaker.advance_to(ViewNumber::new(12));
    assert_eq!(committee_b.select_leader(ViewNumber::new(12)).validator_id, v3.validator_id);

    // El líder v3 propone el primer bloque de la nueva época justificando el último bloque de committee_A
    let cb_b = CoinbaseBuilder::build(
        BlockHeight::new(11),
        Amount::from_tokens(50).unwrap(),
        v3.validator_id,
        b"new_epoch_cb",
    )
    .unwrap();
    let root_b = MerkleTree512::from_leaves(&[cb_b.tx_id()]).unwrap().root();
    let mut header_b = BlockHeader {
        parent_hash: block_a_hash,
        height: BlockHeight::new(11),
        view: ViewNumber::new(12),
        tx_merkle_root: root_b,
        state_root: Hash512::ZERO,
        timestamp: 2010,
        proposer: v3.validator_id,
        justify_qc: qc_epoch_a, // Justificado por committee_A!
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    header_b.proposer_signature = kp3
        .sign(header_b.proposal_sign_digest().as_bytes())
        .unwrap()
        .to_bytes();
    let block_b = Block::new(header_b, vec![cb_b]).unwrap();
    engine_node.state.add_block(block_a);
    // El salto de vista 10 -> 12 requiere haber certificado el timeout de la vista 11
    engine_node.state.certified_timeout_views.insert(11);

    let crlist = InclusionList::default();
    let vote_res = engine_node.handle_proposal(&block_b, &crlist, 2_000_000);

    // Debe ser aceptado gracias a previous_validator_set
    assert!(
        vote_res.is_ok(),
        "El motor debe aceptar el bloque propuesto justificando el QC del comité anterior: {:?}",
        vote_res.err()
    );
}

#[test]
fn test_sec_bft_01_height_mismatch_rejected() {
    let kp = MlDsa87KeyPair::generate().unwrap();
    let val_info = ValidatorInfo {
        validator_id: hash512(kp.public_key().as_bytes()),
        public_key: kp.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let val_set = ValidatorSet::new(vec![val_info.clone()]).unwrap();
    let mut state = rots_consensus_bft::state::ConsensusState::new();

    let cb = CoinbaseBuilder::build(
        BlockHeight::new(1),
        rots_types::Amount::from_tokens(50).unwrap(),
        val_info.validator_id,
        b"cb_sec_01",
    ).unwrap();
    let root = MerkleTree512::from_leaves(&[cb.tx_id()]).unwrap().root();
    let header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: root,
        state_root: Hash512::ZERO,
        timestamp: 1000,
        proposer: val_info.validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let block = Block::new(header, vec![cb]).unwrap();
    let block_hash = block.block_hash();
    state.add_block(block);

    // Voto con altura 2 para un bloque con altura 1
    let digest = Vote::compute_digest(&block_hash, ViewNumber::new(1), BlockHeight::new(2));
    let sig = kp.sign(digest.as_bytes()).unwrap();
    let vote = Vote {
        block_hash,
        view: ViewNumber::new(1),
        height: BlockHeight::new(2),
        voter: val_info.validator_id,
        signature: sig.to_bytes(),
    };

    let res = state.add_vote(vote, &val_set);
    assert!(matches!(res, Err(BftError::InvalidProposal(msg)) if msg.contains("Discrepancia en altura")));
}

#[test]
fn test_sec_bft_02_equivocation_detected_in_state() {
    let kp = MlDsa87KeyPair::generate().unwrap();
    let val_info = ValidatorInfo {
        validator_id: hash512(kp.public_key().as_bytes()),
        public_key: kp.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let val_set = ValidatorSet::new(vec![val_info.clone()]).unwrap();
    let mut state = rots_consensus_bft::state::ConsensusState::new();

    let hash_a = hash512(b"block_proposal_a");
    let hash_b = hash512(b"block_proposal_b");

    let digest_a = Vote::compute_digest(&hash_a, ViewNumber::new(1), BlockHeight::new(1));
    let sig_a = kp.sign(digest_a.as_bytes()).unwrap();
    let vote_a = Vote {
        block_hash: hash_a,
        view: ViewNumber::new(1),
        height: BlockHeight::new(1),
        voter: val_info.validator_id,
        signature: sig_a.to_bytes(),
    };

    // Primer voto aceptado
    assert!(state.add_vote(vote_a, &val_set).is_ok());

    // Segundo voto para la misma vista pero distinto block_hash (equivocación)
    let digest_b = Vote::compute_digest(&hash_b, ViewNumber::new(1), BlockHeight::new(1));
    let sig_b = kp.sign(digest_b.as_bytes()).unwrap();
    let vote_b = Vote {
        block_hash: hash_b,
        view: ViewNumber::new(1),
        height: BlockHeight::new(1),
        voter: val_info.validator_id,
        signature: sig_b.to_bytes(),
    };

    let res = state.add_vote(vote_b, &val_set);
    assert_eq!(res, Err(BftError::DuplicateVote(val_info.validator_id)));
}

#[test]
fn test_sec_bft_06_prune_retains_uncommitted_blocks() {
    let mut state = rots_consensus_bft::state::ConsensusState::new_with_window(5, 10);

    // Crear un bloque no comprometido en vista 1
    let cb = CoinbaseBuilder::build(
        BlockHeight::new(1),
        rots_types::Amount::from_tokens(50).unwrap(),
        Hash512::ZERO,
        b"cb_uncommitted",
    ).unwrap();
    let root = MerkleTree512::from_leaves(&[cb.tx_id()]).unwrap().root();
    let header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: root,
        state_root: Hash512::ZERO,
        timestamp: 1001,
        proposer: Hash512::ZERO,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let block = Block::new(header, vec![cb]).unwrap();
    let uncommitted_hash = block.block_hash();
    state.add_block(block);

    // Establecer highest_qc en vista 10 (cutoff = 10 - 5 = 5)
    state.highest_qc = QuorumCertificate {
        block_hash: Hash512::ZERO,
        view: ViewNumber::new(10),
        height: BlockHeight::new(10),
        signatures: vec![],
    };

    let (_pruned_votes, pruned_blocks, _pruned_commits) = state.prune();
    // Como el bloque en vista 1 NO está en committed_blocks, NO debe podarse
    assert_eq!(pruned_blocks, 0);
    assert!(state.blocks.contains_key(&uncommitted_hash));
}

#[test]
fn test_sec_bft_08_timestamp_clock_drift_and_parent_monotonicity() {
    let kp = MlDsa87KeyPair::generate().unwrap();
    let val_info = ValidatorInfo {
        validator_id: hash512(kp.public_key().as_bytes()),
        public_key: kp.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let val_set = ValidatorSet::new(vec![val_info.clone()]).unwrap();
    let mut engine = BftEngine::new(val_set, kp.clone());

    let crlist = InclusionList::default();

    // 1. Bloque con timestamp futuro excesivo (> now + 15s)
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let cb = CoinbaseBuilder::build(
        BlockHeight::new(1),
        rots_types::Amount::from_tokens(50).unwrap(),
        val_info.validator_id,
        b"cb_drift",
    ).unwrap();
    let root = MerkleTree512::from_leaves(&[cb.tx_id()]).unwrap().root();

    let mut header_future = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: root,
        state_root: Hash512::ZERO,
        timestamp: now + 30, // 30s en el futuro (> 15s permitido)
        proposer: val_info.validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    header_future.proposer_signature = kp
        .sign(header_future.proposal_sign_digest().as_bytes())
        .unwrap()
        .to_bytes();
    let block_future = Block::new(header_future, vec![cb.clone()]).unwrap();
    let res = engine.handle_proposal(&block_future, &crlist, 2_000_000);
    assert!(matches!(res, Err(BftError::InvalidProposal(msg)) if msg.contains("deriva de reloj")));

    // 2. Bloque con timestamp menor al del padre
    let header_parent = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: root,
        state_root: Hash512::ZERO,
        timestamp: 1000,
        proposer: val_info.validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let block_parent = Block::new(header_parent, vec![cb.clone()]).unwrap();
    let parent_hash = block_parent.block_hash();
    engine.state.add_block(block_parent);
    engine.state.certified_timeout_views.insert(1);

    let mut header_child_invalid_time = BlockHeader {
        parent_hash,
        height: BlockHeight::new(2),
        view: ViewNumber::new(2),
        tx_merkle_root: root,
        state_root: Hash512::ZERO,
        timestamp: 999, // Menor que 1000 del padre
        proposer: val_info.validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    header_child_invalid_time.proposer_signature = kp
        .sign(header_child_invalid_time.proposal_sign_digest().as_bytes())
        .unwrap()
        .to_bytes();
    let block_child = Block::new(header_child_invalid_time, vec![cb]).unwrap();
    let res2 = engine.handle_proposal(&block_child, &crlist, 2_000_000);
    assert!(matches!(res2, Err(BftError::InvalidProposal(msg)) if msg.contains("menor que el timestamp del bloque padre")));
}

#[test]
fn test_audit_bft_rejects_non_monotonic_qc_view_and_oversized_block_weight() {
    let kp = MlDsa87KeyPair::generate().unwrap();
    let val_info = ValidatorInfo {
        validator_id: hash512(kp.public_key().as_bytes()),
        public_key: kp.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let val_set = ValidatorSet::new(vec![val_info.clone()]).unwrap();
    let mut engine = BftEngine::new(val_set, kp.clone());
    let crlist = InclusionList::default();

    let cb = CoinbaseBuilder::build(
        BlockHeight::new(1),
        rots_types::Amount::from_tokens(50).unwrap(),
        val_info.validator_id,
        b"cb_qc_view",
    )
    .unwrap();
    let root = MerkleTree512::from_leaves(&[cb.tx_id()]).unwrap().root();

    // 1. justify_qc.view >= header.view debe ser rechazado (vista 0 >= vista 0)
    let mut bad_view_header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(0),
        tx_merkle_root: root,
        state_root: Hash512::ZERO,
        timestamp: 1000,
        proposer: val_info.validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    bad_view_header.proposer_signature = kp
        .sign(bad_view_header.proposal_sign_digest().as_bytes())
        .unwrap()
        .to_bytes();
    let bad_view_block = Block::new(bad_view_header, vec![cb.clone()]).unwrap();
    assert!(engine.handle_proposal(&bad_view_block, &crlist, 2_000_000).is_err());

    // 2. Peso de transacciones regulares superior a max_block_weight debe ser rechazado
    let regular_tx = rots_tx::Transaction::new(
        1,
        vec![rots_tx::TxInput::new(
            rots_tx::OutPoint::new(hash512(b"src"), 0),
            vec![0xaa; 512],
            kp.public_key().as_bytes().to_vec(),
        )],
        vec![rots_tx::TxOutput::new(
            rots_types::Amount::from_tokens(1).unwrap(),
            hash512(b"dst"),
        )],
        BlockHeight::GENESIS,
    )
    .unwrap();
    let txs = vec![cb, regular_tx.clone()];
    let tx_ids: Vec<Hash512> = txs.iter().map(|t| t.tx_id()).collect();
    let mut heavy_header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: MerkleTree512::from_leaves(&tx_ids).unwrap().root(),
        state_root: Hash512::ZERO,
        timestamp: 1000,
        proposer: val_info.validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    heavy_header.proposer_signature = kp
        .sign(heavy_header.proposal_sign_digest().as_bytes())
        .unwrap()
        .to_bytes();
    let heavy_block = Block::new(heavy_header, txs).unwrap();
    let tiny_limit = regular_tx.size_bytes() - 1;
    assert!(engine.handle_proposal(&heavy_block, &crlist, tiny_limit).is_err());
}

#[test]
fn test_light_client_qc_verification_and_merkle_inclusion() {
    use rots_consensus_bft::LightClient;
    use rots_consensus_types::{BlockHeader, QuorumCertificate, ViewNumber, Vote};
    use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
    use rots_tx::CoinbaseBuilder;
    use rots_types::{Amount, BlockHeight};

    let kp = MlDsa87KeyPair::generate().unwrap();
    let v0 = ValidatorInfo {
        validator_id: hash512(kp.public_key().as_bytes()),
        public_key: kp.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let val_set = ValidatorSet::new(vec![v0.clone()]).unwrap();

    let cb = CoinbaseBuilder::build(
        BlockHeight::new(1),
        Amount::from_tokens(50).unwrap(),
        v0.validator_id,
        b"light_cb",
    )
    .unwrap();
    let tx_ids = vec![cb.tx_id()];
    let tree = MerkleTree512::from_leaves(&tx_ids).unwrap();
    let proof = tree.generate_proof(0).unwrap();

    let header1 = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: tree.root(),
        state_root: Hash512::ZERO,
        timestamp: 1_700_000_001,
        proposer: v0.validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let block1_hash = header1.block_hash();

    let vote_digest = Vote::compute_digest(&block1_hash, ViewNumber::new(1), BlockHeight::new(1));
    let vote_sig = kp.sign(vote_digest.as_bytes()).unwrap();
    let qc1 = QuorumCertificate {
        block_hash: block1_hash,
        view: ViewNumber::new(1),
        height: BlockHeight::new(1),
        signatures: vec![(v0.validator_id, vote_sig.as_bytes().to_vec())],
    };

    let header2 = BlockHeader {
        parent_hash: block1_hash,
        height: BlockHeight::new(2),
        view: ViewNumber::new(2),
        tx_merkle_root: tree.root(),
        state_root: Hash512::ZERO,
        timestamp: 1_700_000_002,
        proposer: v0.validator_id,
        justify_qc: qc1.clone(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let block2_hash = header2.block_hash();
    let vote2_digest = Vote::compute_digest(&block2_hash, ViewNumber::new(2), BlockHeight::new(2));
    let vote2_sig = kp.sign(vote2_digest.as_bytes()).unwrap();
    let qc2 = QuorumCertificate {
        block_hash: block2_hash,
        view: ViewNumber::new(2),
        height: BlockHeight::new(2),
        signatures: vec![(v0.validator_id, vote2_sig.as_bytes().to_vec())],
    };

    let mut lc = LightClient::new(BlockHeight::GENESIS, Hash512::ZERO, val_set);
    lc.verify_and_advance_2chain(&header1, &header2, &qc2)
        .expect("El LightClient debe verificar finalidad 2-Chain ML-DSA-87 y avanzar");
    assert_eq!(lc.trusted_height(), BlockHeight::new(1));
    assert_eq!(lc.trusted_block_hash(), block1_hash);
    assert!(LightClient::verify_tx_inclusion(&header1, &tx_ids[0], &proof));

    // Rechazar replay de la misma altura
    assert!(lc.verify_and_advance_2chain(&header1, &header2, &qc2).is_err());
}

#[test]
fn test_aud_a01_epoch_boundary_timeout_certificate_verifies_with_previous_high_qc() {
    use rots_consensus_types::{TimeoutCertificate, TimeoutVote};
    let kp_old = MlDsa87KeyPair::generate().unwrap();
    let v_old = ValidatorInfo {
        validator_id: hash512(kp_old.public_key().as_bytes()),
        public_key: kp_old.public_key().as_bytes().to_vec(),
        weight: 10,
    };
    let committee_old = ValidatorSet::new(vec![v_old.clone()]).unwrap();

    let kp_new = MlDsa87KeyPair::generate().unwrap();
    let v_new = ValidatorInfo {
        validator_id: hash512(kp_new.public_key().as_bytes()),
        public_key: kp_new.public_key().as_bytes().to_vec(),
        weight: 10,
    };
    let committee_new = ValidatorSet::new(vec![v_new.clone()]).unwrap();

    // QC en vista 10 firmado por el comité saliente
    let block_old_hash = hash512(b"epoch_boundary_block_v10");
    let vote_digest = Vote::compute_digest(&block_old_hash, ViewNumber::new(10), BlockHeight::new(10));
    let vote_sig = kp_old.sign(vote_digest.as_bytes()).unwrap();
    let qc_old = QuorumCertificate {
        block_hash: block_old_hash,
        view: ViewNumber::new(10),
        height: BlockHeight::new(10),
        signatures: vec![(v_old.validator_id, vote_sig.to_bytes())],
    };

    // Motor rotado al comité nuevo en vista 11 con highest_qc del comité saliente
    let mut engine = BftEngine::new(committee_old, kp_new.clone());
    engine.pacemaker.advance_to(ViewNumber::new(11));
    engine.state.highest_qc = qc_old.clone();
    engine.update_validator_set(committee_new);

    // TimeoutCertificate en vista 11: firmas del comité nuevo + high_qc del comité saliente
    let tv_digest = TimeoutVote::compute_digest(ViewNumber::new(11), ViewNumber::new(10));
    let tv_sig = kp_new.sign(tv_digest.as_bytes()).unwrap();
    let tc = TimeoutCertificate {
        view: ViewNumber::new(11),
        high_qc: Some(qc_old),
        signatures: vec![(v_new.validator_id, ViewNumber::new(10), tv_sig.to_bytes())],
    };

    engine
        .handle_timeout_certificate(&tc)
        .expect("AUD-A01: TC en frontera de época debe verificarse aceptando high_qc del comité saliente");
    assert_eq!(engine.pacemaker.current_view(), ViewNumber::new(12));
    assert!(
        engine.previous_validator_set.is_some(),
        "previous_validator_set no debe expirar mientras high_qc siga perteneciendo al comité saliente"
    );

    // Un TC con firma adulterada debe seguir siendo rechazado
    let mut forged_tc = tc.clone();
    forged_tc.signatures[0].2[0] ^= 0xFF;
    assert!(engine.handle_timeout_certificate(&forged_tc).is_err());
}

#[test]
fn test_aud_a02_crlist_with_invalid_utxo_tx_and_aud_b01_non_member_rejected() {
    use rots_types::Amount;
    let kp_leader = MlDsa87KeyPair::generate().unwrap();
    let v_leader = ValidatorInfo {
        validator_id: hash512(kp_leader.public_key().as_bytes()),
        public_key: kp_leader.public_key().as_bytes().to_vec(),
        weight: 10,
    };
    let val_set = ValidatorSet::new(vec![v_leader.clone()]).unwrap();
    let mut engine = BftEngine::new(val_set.clone(), kp_leader.clone());

    // Construir una TX que referencia un UTXO inexistente (ej. ya gastado en bloque previo o crList envenenada)
    let ghost_op = rots_tx::OutPoint::new(hash512(b"already_spent_tx"), 0);
    let invalid_tx = rots_tx::Transaction::new(
        1,
        vec![rots_tx::TxInput::new(
            ghost_op,
            vec![1u8; 32],
            kp_leader.public_key().as_bytes().to_vec(),
        )],
        vec![rots_tx::TxOutput::new(
            Amount::from_allianz(1_000),
            v_leader.validator_id,
        )],
        BlockHeight::new(0),
    )
    .unwrap();

    let mut crlist = InclusionList::default();
    crlist.required_transactions.push(invalid_tx);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cb = CoinbaseBuilder::build(
        BlockHeight::new(1),
        Amount::from_tokens(50).unwrap(),
        v_leader.validator_id,
        b"aud_a02_cb",
    )
    .unwrap();
    let root = MerkleTree512::from_leaves(&[cb.tx_id()]).unwrap().root();
    let mut header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: root,
        state_root: Hash512::ZERO,
        timestamp: now,
        proposer: v_leader.validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: Hash512::ZERO,
    };
    header.proposer_signature = kp_leader
        .sign(header.proposal_sign_digest().as_bytes())
        .unwrap()
        .to_bytes();
    let block = Block::new(header, vec![cb]).unwrap();

    let empty_utxo = rots_utxo::UtxoSet::new();

    // Sin UtxoSet falla por InclusionListViolation; con UtxoSet la TX inválida se excusa y la propuesta es válida
    assert!(engine.prevalidate_proposal(&block, &crlist, 2_000_000).is_err());
    engine
        .prevalidate_proposal_with_utxo(&block, &crlist, 2_000_000, Some(&empty_utxo))
        .expect("AUD-A02: Con UtxoSet la TX inválida en crList debe excusarse");

    // AUD-B01: Un nodo que NO pertenece al validator_set debe ser rechazado antes de firmar/mutar SafetyRules
    let kp_outsider = MlDsa87KeyPair::generate().unwrap();
    let mut outsider_engine = BftEngine::new(val_set, kp_outsider);
    let err = outsider_engine.handle_proposal_with_utxo(&block, &crlist, 2_000_000, Some(&empty_utxo));
    assert!(
        matches!(err, Err(BftError::SafetyRuleViolation(_))),
        "AUD-B01: Nodo fuera del comité no debe firmar ni mutar SafetyRules"
    );
    assert_eq!(outsider_engine.safety.last_voted_view, None);

    // El miembro activo sí vota correctamente con UtxoSet
    let vote = engine
        .handle_proposal_with_utxo(&block, &crlist, 2_000_000, Some(&empty_utxo))
        .expect("Miembro activo debe votar por propuesta válida");
    assert_eq!(vote.voter, v_leader.validator_id);
}

#[test]
fn test_aud9_a02_future_view_votes_and_timeouts_rejected() {
    use rots_consensus_types::TimeoutVote;
    let kp = MlDsa87KeyPair::generate().unwrap();
    let v_info = ValidatorInfo::from_public_key(kp.public_key().as_bytes().to_vec(), 100);
    let val_set = ValidatorSet::new(vec![v_info.clone()]).unwrap();
    let mut engine = BftEngine::new(val_set, kp.clone());

    // Vista actual del pacemaker es 1; una vista futura +5000 excede MAX_FUTURE_VIEW_WINDOW (64)
    let far_view = ViewNumber::new(5_000);
    let bh = rots_crypto_hash::hash512(b"future_block_aud9_a02");
    let vote_digest = Vote::compute_digest(&bh, far_view, BlockHeight::new(5_000));
    let vote_sig = kp.sign(vote_digest.as_bytes()).unwrap();
    let far_vote = Vote {
        block_hash: bh,
        view: far_view,
        height: BlockHeight::new(5_000),
        voter: v_info.validator_id,
        signature: vote_sig.to_bytes(),
    };
    assert!(
        engine.handle_vote(far_vote).is_err(),
        "AUD9-A02: Votos de vistas futuras lejanas deben rechazarse antes de almacenar en ConsensusState"
    );
    assert!(engine.state.votes.is_empty());
    assert!(engine.state.voted_in_view.is_empty());

    let tv_digest = TimeoutVote::compute_digest(far_view, ViewNumber::GENESIS);
    let tv_sig = kp.sign(tv_digest.as_bytes()).unwrap();
    let far_tv = TimeoutVote {
        view: far_view,
        voter_id: v_info.validator_id,
        high_qc_view: ViewNumber::GENESIS,
        signature: tv_sig.to_bytes(),
    };
    assert!(
        engine.handle_timeout_vote(far_tv).is_err(),
        "AUD9-A02: TimeoutVotes de vistas futuras lejanas deben rechazarse antes de almacenar"
    );
    assert!(engine.state.timeout_votes.is_empty());
}

#[test]
fn test_aud9_a07_prune_preserves_uncommitted_ancestors_of_highest_qc() {
    use rots_consensus_bft::ConsensusState;
    let kp = MlDsa87KeyPair::generate().unwrap();
    let v_info = ValidatorInfo::from_public_key(kp.public_key().as_bytes().to_vec(), 100);
    let mut state = ConsensusState::new_with_window(5, 100);

    // Construir una cadena no comprometida de 3 bloques con saltos de vista (> 2 * window_views = 10)
    // B1 (v=1) -> B2 (v=10) -> B3 (v=25, highest_qc)
    let make_blk = |parent: Hash512, h: u64, v: u64, tag: &[u8]| {
        let cb = CoinbaseBuilder::build(
            BlockHeight::new(h),
            rots_types::Amount::from_tokens(1).unwrap(),
            v_info.validator_id,
            tag,
        )
        .unwrap();
        let root = MerkleTree512::from_leaves(&[cb.tx_id()]).unwrap().root();
        let header = BlockHeader {
            parent_hash: parent,
            height: BlockHeight::new(h),
            view: ViewNumber::new(v),
            tx_merkle_root: root,
            state_root: Hash512::ZERO,
            timestamp: 1_700_000_000 + h,
            proposer: v_info.validator_id,
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: Vec::new(),
            outgoing_receipts_root: Hash512::ZERO,
        };
        Block::new(header, vec![cb]).unwrap()
    };

    let b1 = make_blk(Hash512::ZERO, 1, 1, b"b1_a07");
    let h1 = b1.block_hash();
    let b2 = make_blk(h1, 2, 10, b"b2_a07");
    let h2 = b2.block_hash();
    let b3 = make_blk(h2, 3, 25, b"b3_a07");
    let h3 = b3.block_hash();

    state.add_block(b1);
    state.add_block(b2);
    state.add_block(b3);
    state.highest_qc = QuorumCertificate {
        block_hash: h3,
        view: ViewNumber::new(25),
        height: BlockHeight::new(3),
        signatures: vec![],
    };

    // prune() con window=5 (orphan_cutoff = 25 - 10 = 15) DEBE preservar B1(v=1), B2(v=10) y B3(v=25)
    state.prune();
    assert!(state.blocks.contains_key(&h1), "AUD9-A07: Ancestro no comprometido B1 no debe podarse");
    assert!(state.blocks.contains_key(&h2), "AUD9-A07: Ancestro no comprometido B2 no debe podarse");
    assert!(state.blocks.contains_key(&h3), "AUD9-A07: Bloque highest_qc B3 no debe podarse");
}

#[test]
fn test_aud9_m02_bind_storage_monotonic_merge() {
    use rots_consensus_bft::SafetyRules;

    let dir = std::env::temp_dir().join(format!(
        "rots_aud9_m02_safety_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // Persistir estado antiguo en disco (view 3)
    let mut disk_rules = SafetyRules::load_or_create(&dir).unwrap();
    let qc3 = QuorumCertificate {
        block_hash: rots_crypto_hash::hash512(b"qc_v3"),
        view: ViewNumber::new(3),
        height: BlockHeight::new(3),
        signatures: vec![],
    };
    disk_rules.record_vote_and_lock(ViewNumber::new(3), &qc3).unwrap();

    // Instancia en RAM ya avanzada a view 10 y locked_qc view 8
    let mut ram_rules = SafetyRules::new();
    let qc8 = QuorumCertificate {
        block_hash: rots_crypto_hash::hash512(b"qc_v8"),
        view: ViewNumber::new(8),
        height: BlockHeight::new(8),
        signatures: vec![],
    };
    ram_rules.record_vote_and_lock(ViewNumber::new(10), &qc8).unwrap();

    // bind_storage NO debe retroceder RAM a view 3, sino preservar view 10 / qc8 y actualizar disco
    ram_rules.bind_storage(&dir).unwrap();
    assert_eq!(ram_rules.last_voted_view, Some(ViewNumber::new(10)));
    assert_eq!(ram_rules.locked_qc.view, ViewNumber::new(8));

    // Recargar desde disco confirma que disco también avanzó monótonamente
    let reloaded = SafetyRules::load_or_create(&dir).unwrap();
    assert_eq!(reloaded.last_voted_view, Some(ViewNumber::new(10)));
    assert_eq!(reloaded.locked_qc.view, ViewNumber::new(8));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_aud10_a02_prune_preserves_active_view_beyond_future_window() {
    use rots_consensus_types::{TimeoutVote, Vote};

    let kp = MlDsa87KeyPair::generate().unwrap();
    let v0 = ValidatorInfo::from_public_key(kp.public_key().as_bytes().to_vec(), 100);
    let val_set = ValidatorSet::new(vec![v0.clone()]).unwrap();
    let committee_root = val_set.merkle_root();

    let mut engine = BftEngine::new(val_set, kp);
    // highest_qc permanece en vista 0 (génesis), mientras pacemaker avanza > 64 vistas adelante
    let active_view = ViewNumber::new(100);
    assert!(
        active_view.as_u64()
            > engine.state.highest_qc.view.as_u64()
                + rots_consensus_bft::state::MAX_FUTURE_VIEW_WINDOW
    );
    engine.pacemaker.advance_to(active_view);

    let block_hash = hash512(b"aud10_a02_active_block");
    let vote_key = (committee_root, block_hash, active_view, BlockHeight::new(1));
    engine.state.votes.insert(
        vote_key,
        vec![Vote {
            block_hash,
            view: active_view,
            height: BlockHeight::new(1),
            voter: v0.validator_id,
            signature: vec![1u8; 4],
        }],
    );
    engine.state.voted_in_view.insert(
        (committee_root, active_view, v0.validator_id),
        (block_hash, BlockHeight::new(1), vec![1u8; 4]),
    );
    engine.state.timeout_votes.insert(
        (committee_root, active_view),
        vec![TimeoutVote {
            view: active_view,
            voter_id: v0.validator_id,
            high_qc_view: ViewNumber::GENESIS,
            signature: vec![2u8; 4],
        }],
    );
    engine
        .state
        .certified_timeout_views
        .insert(active_view.as_u64());

    engine.prune_consensus_state();

    assert!(
        engine.state.votes.contains_key(&vote_key),
        "AUD10-A02: votos de la vista activa no deben podarse"
    );
    assert!(
        engine
            .state
            .voted_in_view
            .contains_key(&(committee_root, active_view, v0.validator_id)),
        "AUD10-A02: voted_in_view de la vista activa no debe podarse"
    );
    assert!(
        engine
            .state
            .timeout_votes
            .contains_key(&(committee_root, active_view)),
        "AUD10-A02: timeout_votes de la vista activa no deben podarse"
    );
    assert!(
        engine
            .state
            .certified_timeout_views
            .contains(&active_view.as_u64()),
        "AUD10-A02: certified_timeout_views de la vista activa no debe podarse"
    );
}

#[test]
fn test_aud10_m01_overlapping_committees_form_qc_and_tc_with_previous_set() {
    use rots_consensus_types::{TimeoutVote, Vote};

    let kp1 = MlDsa87KeyPair::generate().unwrap();
    let kp2 = MlDsa87KeyPair::generate().unwrap();
    let kp3 = MlDsa87KeyPair::generate().unwrap();
    let kp4 = MlDsa87KeyPair::generate().unwrap();
    let kp5 = MlDsa87KeyPair::generate().unwrap();

    let v1 = ValidatorInfo::from_public_key(kp1.public_key().as_bytes().to_vec(), 1);
    let v2 = ValidatorInfo::from_public_key(kp2.public_key().as_bytes().to_vec(), 1);
    let v3 = ValidatorInfo::from_public_key(kp3.public_key().as_bytes().to_vec(), 1);
    let v4 = ValidatorInfo::from_public_key(kp4.public_key().as_bytes().to_vec(), 1);
    let v5 = ValidatorInfo::from_public_key(kp5.public_key().as_bytes().to_vec(), 1);

    // Comité previo: {V1, V2, V3, V4}, Comité nuevo: {V1, V2, V3, V5}
    let prev_set = ValidatorSet::new(vec![v1.clone(), v2.clone(), v3.clone(), v4.clone()]).unwrap();
    let new_set = ValidatorSet::new(vec![v1.clone(), v2.clone(), v3, v5]).unwrap();

    let mut engine = BftEngine::new(prev_set.clone(), kp1.clone());
    engine.update_validator_set(new_set);

    // 1. Formación de QC con {V1, V2, V4} durante la ventana de gracia
    let view = engine.pacemaker.current_view();
    let height = BlockHeight::new(1);
    let block_hash = hash512(b"aud10_m01_overlap_block");
    let vote_digest = Vote::compute_digest(&block_hash, view, height);

    let vote1 = Vote {
        block_hash,
        view,
        height,
        voter: v1.validator_id,
        signature: kp1.sign(vote_digest.as_bytes()).unwrap().to_bytes(),
    };
    let vote2 = Vote {
        block_hash,
        view,
        height,
        voter: v2.validator_id,
        signature: kp2.sign(vote_digest.as_bytes()).unwrap().to_bytes(),
    };
    let vote4 = Vote {
        block_hash,
        view,
        height,
        voter: v4.validator_id,
        signature: kp4.sign(vote_digest.as_bytes()).unwrap().to_bytes(),
    };

    assert!(engine.handle_vote(vote1).unwrap().is_none());
    assert!(engine.handle_vote(vote2).unwrap().is_none());
    let qc = engine
        .handle_vote(vote4)
        .unwrap()
        .expect("AUD10-M01: {V1,V2,V4} debe formar QC con el comité previo durante la ventana de gracia");
    assert_eq!(qc.block_hash, block_hash);
    assert!(qc.verify(&prev_set).is_ok());

    // 2. Formación de TC con {V1, V2, V4} durante la ventana de gracia
    let tc_view = engine.pacemaker.current_view();
    let tv_digest = TimeoutVote::compute_digest(tc_view, ViewNumber::GENESIS);

    let tv1 = TimeoutVote {
        view: tc_view,
        voter_id: v1.validator_id,
        high_qc_view: ViewNumber::GENESIS,
        signature: kp1.sign(tv_digest.as_bytes()).unwrap().to_bytes(),
    };
    let tv2 = TimeoutVote {
        view: tc_view,
        voter_id: v2.validator_id,
        high_qc_view: ViewNumber::GENESIS,
        signature: kp2.sign(tv_digest.as_bytes()).unwrap().to_bytes(),
    };
    let tv4 = TimeoutVote {
        view: tc_view,
        voter_id: v4.validator_id,
        high_qc_view: ViewNumber::GENESIS,
        signature: kp4.sign(tv_digest.as_bytes()).unwrap().to_bytes(),
    };

    assert!(engine.handle_timeout_vote(tv1).unwrap().is_none());
    assert!(engine.handle_timeout_vote(tv2).unwrap().is_none());
    let tc = engine
        .handle_timeout_vote(tv4)
        .unwrap()
        .expect("AUD10-M01: {V1,V2,V4} debe formar TC con el comité previo durante la ventana de gracia");
    assert_eq!(tc.view, tc_view);
    assert!(tc.verify(&prev_set).is_ok());
}

#[test]
fn test_aud11_a02_process_commit_preserves_active_view_after_partition() {
    let kp = MlDsa87KeyPair::generate().unwrap();
    let v0 = ValidatorInfo::from_public_key(kp.public_key().as_bytes().to_vec(), 1);
    let val_set = ValidatorSet::new(vec![v0.clone()]).unwrap();
    let committee_root = val_set.merkle_root();

    let mut engine = BftEngine::new(val_set, kp.clone());

    let cb1 = CoinbaseBuilder::build(
        BlockHeight::new(1),
        rots_types::Amount::from_tokens(50).unwrap(),
        v0.validator_id,
        b"aud11_a02_b1",
    )
    .unwrap();
    let root1 = MerkleTree512::from_leaves(&[cb1.tx_id()]).unwrap().root();
    let mut h1 = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: root1,
        state_root: Hash512::ZERO,
        timestamp: 1_700_000_001,
        proposer: v0.validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: Vec::new(),
        outgoing_receipts_root: Hash512::ZERO,
    };
    h1.proposer_signature = kp
        .sign(h1.proposal_sign_digest().as_bytes())
        .unwrap()
        .to_bytes();
    let b1 = Block::new(h1.clone(), vec![cb1]).unwrap();
    let b1_hash = b1.block_hash();
    let v1_digest = Vote::compute_digest(&b1_hash, ViewNumber::new(1), BlockHeight::new(1));
    let qc1 = QuorumCertificate {
        block_hash: b1_hash,
        view: ViewNumber::new(1),
        height: BlockHeight::new(1),
        signatures: vec![(
            v0.validator_id,
            kp.sign(v1_digest.as_bytes()).unwrap().to_bytes(),
        )],
    };

    let cb2 = CoinbaseBuilder::build(
        BlockHeight::new(2),
        rots_types::Amount::from_tokens(50).unwrap(),
        v0.validator_id,
        b"aud11_a02_b2",
    )
    .unwrap();
    let root2 = MerkleTree512::from_leaves(&[cb2.tx_id()]).unwrap().root();
    let mut h2 = BlockHeader {
        parent_hash: b1_hash,
        height: BlockHeight::new(2),
        view: ViewNumber::new(2),
        tx_merkle_root: root2,
        state_root: Hash512::ZERO,
        timestamp: 1_700_000_002,
        proposer: v0.validator_id,
        justify_qc: qc1,
        proposer_signature: Vec::new(),
        outgoing_receipts_root: Hash512::ZERO,
    };
    h2.proposer_signature = kp
        .sign(h2.proposal_sign_digest().as_bytes())
        .unwrap()
        .to_bytes();
    let b2 = Block::new(h2, vec![cb2]).unwrap();
    let b2_hash = b2.block_hash();
    let v2_digest = Vote::compute_digest(&b2_hash, ViewNumber::new(2), BlockHeight::new(2));
    let qc2 = QuorumCertificate {
        block_hash: b2_hash,
        view: ViewNumber::new(2),
        height: BlockHeight::new(2),
        signatures: vec![(
            v0.validator_id,
            kp.sign(v2_digest.as_bytes()).unwrap().to_bytes(),
        )],
    };

    engine.state.add_block(b1);
    engine.state.add_block(b2);

    // Simular avance del Pacemaker tras partición (vista 100, > window_views = 64 sobre qc2.view = 2)
    let active_view = ViewNumber::new(100);
    engine.pacemaker.advance_to(active_view);

    let active_block_hash = hash512(b"aud11_a02_active_v100");
    let active_height = BlockHeight::new(10);
    let vote_key = (committee_root, active_block_hash, active_view, active_height);
    let active_vote = Vote {
        block_hash: active_block_hash,
        view: active_view,
        height: active_height,
        voter: v0.validator_id,
        signature: vec![0xAA; 8],
    };
    engine.state.votes.insert(vote_key, vec![active_vote]);
    engine.state.voted_in_view.insert(
        (committee_root, active_view, v0.validator_id),
        (active_block_hash, active_height, vec![0xAA; 8]),
    );
    engine.state.timeout_votes.insert(
        (committee_root, active_view),
        vec![rots_consensus_types::TimeoutVote {
            view: active_view,
            voter_id: v0.validator_id,
            high_qc_view: ViewNumber::new(2),
            signature: vec![0xBB; 8],
        }],
    );

    let committed = engine
        .state
        .process_commit_at_view(&qc2, engine.pacemaker.current_view());
    assert_eq!(committed, Some(b1_hash));
    assert!(
        engine.state.votes.contains_key(&vote_key),
        "AUD11-A02: votos de la vista activa 100 no deben podarse al commitear vista 2"
    );
    assert!(
        engine
            .state
            .voted_in_view
            .contains_key(&(committee_root, active_view, v0.validator_id)),
        "AUD11-A02: voted_in_view de la vista activa 100 no debe podarse al commitear vista 2"
    );
    assert!(
        engine
            .state
            .timeout_votes
            .contains_key(&(committee_root, active_view)),
        "AUD11-A02: timeout_votes de la vista activa 100 no deben podarse al commitear vista 2"
    );
}

#[test]
fn test_aud12_m01_prev_committee_does_not_accumulate_after_current_emitted() {
    let mut kps = Vec::new();
    let mut infos = Vec::new();
    for _ in 0..4 {
        let kp = MlDsa87KeyPair::generate().unwrap();
        let info = ValidatorInfo {
            validator_id: hash512(kp.public_key().as_bytes()),
            public_key: kp.public_key().as_bytes().to_vec(),
            weight: 100,
        };
        kps.push(kp);
        infos.push(info);
    }
    let prev_committee = ValidatorSet::new(infos[0..3].to_vec()).unwrap();
    let curr_committee = ValidatorSet::new(infos[1..4].to_vec()).unwrap();
    let curr_root = curr_committee.merkle_root();
    let prev_root = prev_committee.merkle_root();

    let mut engine = BftEngine::new(prev_committee, kps[1].clone());
    engine.update_validator_set(curr_committee);

    let target_view = ViewNumber::new(1);
    let target_height = BlockHeight::new(1);
    let block_hash = hash512(b"aud12_m01_block");

    // Simular que el comité actual ya emitió el QC para (block_hash, target_view, target_height).
    engine
        .state
        .emitted_qcs
        .insert((curr_root, block_hash, target_view, target_height));

    // Voto del validador saliente (kps[0]) no debe acumularse en prev_set.
    let v_digest = Vote::compute_digest(&block_hash, target_view, target_height);
    let prev_vote = Vote {
        block_hash,
        view: target_view,
        height: target_height,
        voter: infos[0].validator_id,
        signature: kps[0].sign(v_digest.as_bytes()).unwrap().to_bytes(),
    };
    let qc_res = engine.handle_vote(prev_vote);
    assert!(qc_res.is_ok());
    assert!(qc_res.unwrap().is_none());
    assert!(
        !engine
            .state
            .votes
            .contains_key(&(prev_root, block_hash, target_view, target_height)),
        "AUD12-M01: no debe acumular votos en prev_set cuando el comité actual ya emitió el QC"
    );

    // Simular que la vista ya tiene un TimeoutCertificate.
    engine
        .state
        .certified_timeout_views
        .insert(target_view.as_u64());
    let tv_digest = rots_consensus_types::TimeoutVote::compute_digest(target_view, ViewNumber::new(0));
    let prev_tv = rots_consensus_types::TimeoutVote {
        view: target_view,
        voter_id: infos[0].validator_id,
        high_qc_view: ViewNumber::new(0),
        signature: kps[0].sign(tv_digest.as_bytes()).unwrap().to_bytes(),
    };
    let tc_res = engine.handle_timeout_vote(prev_tv);
    assert!(tc_res.is_ok());
    assert!(tc_res.unwrap().is_none());
    assert!(
        !engine.state.timeout_votes.contains_key(&(prev_root, target_view)),
        "AUD12-M01: no debe acumular timeout_votes en prev_set cuando la vista ya está certificada"
    );
}
