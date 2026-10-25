use rots_consensus_bft::{BftEngine, BftError};
use rots_consensus_types::{ValidatorInfo, ValidatorSet};
use rots_crypto_hash::hash512;
use rots_crypto_pqc::MlDsa87KeyPair;
use rots_mempool::{InclusionList, Mempool, MempoolConfig};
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
    engine2.handle_vote(engine1.state.votes[&(block1_hash, qc1.view)][0].clone()).unwrap();
    engine2.handle_vote(engine1.state.votes[&(block1_hash, qc1.view)][1].clone()).unwrap();
    engine2.handle_vote(engine1.state.votes[&(block1_hash, qc1.view)][2].clone()).unwrap();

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
        state.votes.insert((h, ViewNumber::new(v)), vec![vote]);
    }

    assert_eq!(state.blocks.len(), 5);
    assert_eq!(state.votes.len(), 5);

    // 2. Insertar 5 bloques comprometidos (h0, h1, h2, h3, h4)
    for i in 0..5 {
        let fake_hash = hash512(format!("committed_{}", i).as_bytes());
        state.committed_blocks.insert(fake_hash);
        state.committed_order.push_back(fake_hash);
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
    let h_old0 = hash512(b"committed_0");
    let h_old1 = hash512(b"committed_1");
    let h_recent4 = hash512(b"committed_4");
    assert!(!state.committed_blocks.contains(&h_old0), "Commit 0 debe estar purgado");
    assert!(!state.committed_blocks.contains(&h_old1), "Commit 1 debe estar purgado");
    assert!(state.committed_blocks.contains(&h_recent4), "Commit 4 debe conservarse");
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
    let val_set_falcon = ValidatorSet::new(vec![val_info_falcon]).unwrap();
    let mut engine_falcon = BftEngine::new(val_set_falcon, falcon_kp);
    assert_eq!(engine_falcon.my_id, hash512(engine_falcon.my_public_key()));

    // Crear bloque propuesto para vista 1
    let coinbase = CoinbaseBuilder::build(
        BlockHeight::new(1),
        Amount::from_tokens(50).unwrap(),
        engine_falcon.my_id,
        b"falcon_block",
    )
    .unwrap();
    let tx_ids = vec![coinbase.tx_id()];
    let tree = MerkleTree512::from_leaves(&tx_ids).unwrap();

    let header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: tree.root(),
        state_root: Hash512::ZERO,
        timestamp: 1000,
        proposer: engine_falcon.my_id,
        justify_qc: QuorumCertificate::genesis(),
    };
    let block = Block::new(header, vec![coinbase]).unwrap();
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
    let val_set_hybrid = ValidatorSet::new(vec![val_info_hybrid]).unwrap();
    let mut engine_hybrid = BftEngine::new(val_set_hybrid, hybrid_kp);
    assert_eq!(engine_hybrid.my_id, hash512(engine_hybrid.my_public_key()));

    let coinbase_hybrid = CoinbaseBuilder::build(
        BlockHeight::new(1),
        Amount::from_tokens(50).unwrap(),
        engine_hybrid.my_id,
        b"hybrid_block",
    )
    .unwrap();
    let tx_ids_h = vec![coinbase_hybrid.tx_id()];
    let tree_h = MerkleTree512::from_leaves(&tx_ids_h).unwrap();

    let header_hybrid = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: tree_h.root(),
        state_root: Hash512::ZERO,
        timestamp: 1000,
        proposer: engine_hybrid.my_id,
        justify_qc: QuorumCertificate::genesis(),
    };
    let block_hybrid = Block::new(header_hybrid, vec![coinbase_hybrid]).unwrap();

    // engine_hybrid emite un voto firmado con el esquema híbrido dual
    let vote_hybrid = engine_hybrid
        .handle_proposal(&block_hybrid, &crlist, 2_000_000)
        .expect("Procesamiento de propuesta con esquema Híbrido");
    assert_eq!(vote_hybrid.voter, engine_hybrid.my_id);
    assert!(vote_hybrid.verify(&engine_hybrid.validator_set).is_ok());
}
