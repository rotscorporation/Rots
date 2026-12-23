//! Suite Adversarial de Extremo a Extremo — Verificación de Remediaciones de Auditoría de Producción ROTS 2.
//!
//! Valida de manera integrada y sin mocks que las vulnerabilidades P0/P1/P2 detectadas en la auditoría
//! están cerradas de extremo a extremo sobre criptografía, consenso BFT, storage/WAL, staking,
//! mempool cifrada, DKG por umbral, red P2P y servidor JSON-RPC.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use rand_core::OsRng;
use rots_consensus_bft::BftEngine;
use rots_consensus_types::{
    Block, BlockHeader, QuorumCertificate, ValidatorInfo, ValidatorSet, ViewNumber, Vote,
};
use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
use rots_crypto_pqc::kem::{
    compute_pqc_commitment, derive_stealth_amount_cipher_key, derive_stealth_key_tag,
    derive_stealth_one_time_key_from_tag, derive_stealth_rho, encaps_stealth,
    encrypt_stealth_payload,
};
use rots_crypto_pqc::MlDsa87KeyPair;
use rots_crypto_threshold::{
    DecryptionCombiner, DecryptionShare, DkgParticipant, ThresholdEncryptor,
};
use rots_crypto_zk::{
    ExcessSignature, PedersenCommitment, PqcNullifier, RangeProof, Scalar, StarkQcProof,
};
use rots_mempool::{
    EncryptedMempoolEntry, EncryptedTxPayload, InclusionList, Mempool, MempoolConfig,
    OutpointOwnershipProof,
};
use rots_monetary::constants::TOTAL_BLOCKS_CANONICAL;
use rots_network::{NetworkEvent, NetworkHandle, PeerBook};
use rots_node::cluster::consensus_worker::ConsensusWorker;
use rots_node::cluster::genesis::ClusterGenesis;
use rots_node::cluster::network_handler::NetworkEventHandler;
use rots_rpc::{HttpProcessor, RpcContext, RpcHttpConfig};
use rots_staking::{EpochSchedule, EquivocationProof, StakeStatus, StakingError, StakingPool};
use rots_storage::{Database, UtxoStore};
use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{UtxoEntry, UtxoSet};
use rots_wallet::PqcStealthWallet;

fn make_four_validators() -> (ValidatorSet, Vec<MlDsa87KeyPair>) {
    let mut kps = Vec::with_capacity(4);
    let mut infos = Vec::with_capacity(4);
    for _ in 0..4 {
        let kp = MlDsa87KeyPair::generate().unwrap();
        infos.push(ValidatorInfo {
            validator_id: hash512(kp.public_key().as_bytes()),
            public_key: kp.public_key().as_bytes().to_vec(),
            weight: 10,
        });
        kps.push(kp);
    }
    let val_set = ValidatorSet::new(infos).unwrap();
    (val_set, kps)
}

fn make_coinbase(height: u64, recipient: Hash512) -> Transaction {
    Transaction::new_coinbase(
        Transaction::CURRENT_VERSION,
        TxInput::new_coinbase(&height.to_le_bytes()),
        vec![TxOutput::new(Amount::from_tokens(1).unwrap(), recipient)],
        BlockHeight::new(height),
    )
    .unwrap()
}

/// Vector 1 (C-01): Un atacante externo que conoce un compromiso confidencial en el árbol acumulador
/// NO puede robar la salida confidencial PQC de la víctima firmando con su propia clave ML-DSA-87.
#[test]
fn test_adv_01_c01_confidential_stealth_theft_blocked_by_tx_verifier() {
    let victim = PqcStealthWallet::generate().unwrap();
    let victim_addr = victim.stealth_address().unwrap();
    let attacker_kp = MlDsa87KeyPair::generate().unwrap();

    // 1. Pago legítimo a la víctima (500 ROTS)
    let amount: u128 = 500_000_000_000_000;
    let enc = encaps_stealth(&victim_addr.kem_public_key).unwrap();
    let victim_key_tag = derive_stealth_key_tag(&enc.shared_secret, 0);
    let victim_otk = derive_stealth_one_time_key_from_tag(
        &victim_key_tag,
        &victim_addr.spend_public_key,
        0,
    );
    let rho = derive_stealth_rho(&enc.shared_secret, 0);
    let pqc_comm = compute_pqc_commitment(amount, &victim_otk, &rho);
    let cipher_key = derive_stealth_amount_cipher_key(&enc.shared_secret, 0);
    let enc_payload = encrypt_stealth_payload(&cipher_key, amount, &rho, 0);

    let r_in = Scalar::from_bytes_mod_order(*rho);
    let in_ped = PedersenCommitment::commit(amount, &r_in);
    let in_rp = RangeProof::prove_u128(amount, &r_in, &mut OsRng).unwrap();
    let victim_output = TxOutput::new_pqc_dual_binding(
        enc.ciphertext.to_vec(),
        pqc_comm,
        enc_payload.clone(),
        victim_otk,
        in_ped,
        in_rp,
    );

    // Insertar compromiso y su propietario `victim_otk` en el UtxoSet real
    let mut utxo_set = UtxoSet::new();
    utxo_set.insert(
        OutPoint::new(hash512(b"victim_funding_tx"), 0),
        UtxoEntry::new_regular(victim_output, BlockHeight::new(1)),
    );
    let leaf_idx = utxo_set.commitment_tree_mut().append(pqc_comm).unwrap();
    utxo_set.append_leaf_commitment_with_owner(in_ped, victim_otk);
    let anchor = utxo_set.commitment_tree().root();
    let merkle_branch = utxo_set
        .commitment_tree()
        .prove_membership(leaf_idx)
        .unwrap();

    // 2. El atacante intenta gastar la hoja con su propia clave ML-DSA-87 y un key_tag forjado
    let forged_nullifier = PqcNullifier::compute(
        attacker_kp.secret_key().as_bytes(),
        &pqc_comm,
        &[0xAAu8; 32],
    );
    let forged_key_tag = [0xBBu8; 32];
    let thief_input = TxInput::new_pqc_confidential_stealth(
        anchor,
        forged_nullifier,
        merkle_branch,
        vec![],
        attacker_kp.public_key().as_bytes().to_vec(),
        forged_key_tag,
        0,
    );

    let r_out = Scalar::from_bytes_mod_order([0xCCu8; 32]);
    let out_ped = PedersenCommitment::commit(amount, &r_out);
    let out_rp = RangeProof::prove_u128(amount, &r_out, &mut OsRng).unwrap();
    let thief_dest = hash512(attacker_kp.public_key().as_bytes());
    let thief_out = TxOutput::new_pqc_dual_binding(
        enc.ciphertext.to_vec(),
        compute_pqc_commitment(amount, &thief_dest, &[0xCCu8; 32]),
        enc_payload,
        thief_dest,
        out_ped,
        out_rp,
    );

    let mut theft_tx = Transaction::new(
        Transaction::CURRENT_VERSION,
        vec![thief_input],
        vec![thief_out],
        BlockHeight::GENESIS,
    )
    .unwrap();
    let sh0 = theft_tx.sighash(0).unwrap();
    theft_tx.excess_signature = Some(
        ExcessSignature::sign_balance(
            &[in_ped],
            &[out_ped],
            0,
            &[amount],
            &[r_in],
            &[amount],
            &[r_out],
            sh0.as_bytes(),
        )
        .unwrap(),
    );
    let sig = attacker_kp.sign(sh0.as_bytes()).unwrap();
    theft_tx.inputs[0].signature = sig.as_bytes().to_vec();

    // 3. El validador de UtxoSet rechaza tajantemente porque H(forged_key_tag || attacker_pk || 0) != victim_otk
    let res = utxo_set.validate_transaction(&theft_tx, BlockHeight::new(2));
    assert!(
        res.is_err(),
        "C-01: El intento de robo con clave del atacante y key_tag forjado debe ser rechazado"
    );
}

/// Vector 2 (BFT P0): Propuesta sin `proposer_signature` válida o con salto de vista a `u64::MAX`
/// sin `TimeoutCertificate` debe ser rechazada por el motor BFT.
#[test]
fn test_adv_02_bft_forged_proposal_signature_and_view_jump_u64_max_rejected() {
    let (val_set, kps) = make_four_validators();
    let mut engine = BftEngine::new(val_set.clone(), kps[0].clone());
    let empty_crlist = InclusionList::new(vec![]);

    let leader_v1 = &val_set.validators()[1 % val_set.len()];
    let non_leader_kp = kps
        .iter()
        .find(|k| hash512(k.public_key().as_bytes()) != leader_v1.validator_id)
        .unwrap();

    // Caso A: Propuesta en vista 1 firmada por un no-líder (suplantación)
    let cb1 = make_coinbase(1, leader_v1.validator_id);
    let root1 = MerkleTree512::from_leaves(&[cb1.tx_id()]).unwrap().root();
    let mut forged_header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: root1,
        state_root: Hash512::ZERO,
        timestamp: 1_700_000_001,
        proposer: leader_v1.validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: vec![],
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let bad_sig = non_leader_kp
        .sign(forged_header.proposal_sign_digest().as_bytes())
        .unwrap();
    forged_header.proposer_signature = bad_sig.as_bytes().to_vec();
    let forged_block = Block::new(forged_header, vec![cb1]).unwrap();

    assert!(
        engine
            .handle_proposal(&forged_block, &empty_crlist, 4 * 1024 * 1024)
            .is_err(),
        "BFT debe rechazar propuesta firmada por una clave distinta a la del líder"
    );

    // Caso B: Propuesta con salto arbitrario a u64::MAX sin TimeoutCertificate (Liveness Kill)
    let leader_max = &val_set.validators()[(u64::MAX % val_set.len() as u64) as usize];
    let leader_max_kp = kps
        .iter()
        .find(|k| hash512(k.public_key().as_bytes()) == leader_max.validator_id)
        .unwrap();
    let cb_max = make_coinbase(1, leader_max.validator_id);
    let root_max = MerkleTree512::from_leaves(&[cb_max.tx_id()])
        .unwrap()
        .root();
    let mut jump_header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(u64::MAX),
        tx_merkle_root: root_max,
        state_root: Hash512::ZERO,
        timestamp: 1_700_000_002,
        proposer: leader_max.validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: vec![],
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let valid_leader_sig = leader_max_kp
        .sign(jump_header.proposal_sign_digest().as_bytes())
        .unwrap();
    jump_header.proposer_signature = valid_leader_sig.as_bytes().to_vec();
    let jump_block = Block::new(jump_header, vec![cb_max]).unwrap();

    assert!(
        engine
            .handle_proposal(&jump_block, &empty_crlist, 4 * 1024 * 1024)
            .is_err(),
        "BFT debe rechazar salto a ViewNumber::MAX sin TimeoutCertificate válido"
    );
    assert_eq!(
        engine.pacemaker.current_view(),
        ViewNumber::new(1),
        "La vista local no debe haberse corrompido por la propuesta maliciosa"
    );
}

/// Vector 3 (C-02): `StateSnapshotReceived` sin cabecera/QC o con QC forjado debe ser rechazado
/// por `NetworkEventHandler`, preservando intacto el estado UTXO local.
#[tokio::test]
async fn test_adv_03_c02_state_snapshot_without_or_with_forged_qc_rejected() {
    let dir = std::env::temp_dir().join(format!("rots_adv_03_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let db = Database::open(&dir).unwrap();
    ClusterGenesis::init_database(&db).unwrap();
    let (val_set, kps) = make_four_validators();

    let utxo_initial = db.load_utxo_snapshot().unwrap();
    let initial_root = utxo_initial.state_root();
    let db_arc = Arc::new(Mutex::new(db));
    let utxo_arc = Arc::new(Mutex::new(utxo_initial));
    let mempool_arc = Arc::new(Mutex::new(Mempool::new(MempoolConfig::default())));

    let engine = BftEngine::new(val_set.clone(), kps[0].clone());
    let worker = Arc::new(Mutex::new(ConsensusWorker::new(
        engine,
        Arc::clone(&db_arc),
        Arc::clone(&utxo_arc),
        Arc::clone(&mempool_arc),
        BlockHeight::new(TOTAL_BLOCKS_CANONICAL),
    )));

    // Construir un snapshot malicioso que regala 1_000_000 ROTS al atacante
    let mut poisoned_utxo = UtxoSet::new();
    poisoned_utxo.insert(
        OutPoint::new(hash512(b"poison_tx"), 0),
        UtxoEntry::new_regular(
            TxOutput::new(Amount::from_tokens(1_000_000).unwrap(), hash512(b"attacker")),
            BlockHeight::new(50),
        ),
    );
    let poisoned_root = poisoned_utxo.state_root();
    let poisoned_bytes = UtxoStore::encode_snapshot_bytes(&poisoned_utxo, 50).unwrap();

    let (cmd_tx, _cmd_rx) = tokio::sync::mpsc::channel(16);
    let net_handle = NetworkHandle::new(cmd_tx);
    let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 9000);

    // Intento 1: Snapshot sin header ni QC
    NetworkEventHandler::handle_event(
        NetworkEvent::StateSnapshotReceived {
            height: BlockHeight::new(50),
            state_root: poisoned_root,
            snapshot_bytes: poisoned_bytes.clone(),
            header: None,
            quorum_cert: None,
            child_header: None,
            child_qc: None,
            from: peer_addr,
        },
        &worker,
        &net_handle,
    )
    .await;

    assert_eq!(
        utxo_arc.lock().unwrap().state_root(),
        initial_root,
        "C-02: Snapshot sin QC no debe sobreescribir el UTXO set"
    );

    // Intento 2: Snapshot con header y QC forjado (solo 1 firma < quórum 3/4)
    let fake_header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(50),
        view: ViewNumber::new(50),
        tx_merkle_root: Hash512::ZERO,
        state_root: poisoned_root,
        timestamp: 1_700_000_500,
        proposer: val_set.validators()[0].validator_id,
        justify_qc: QuorumCertificate::genesis(),
        proposer_signature: vec![],
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let fake_hash = fake_header.block_hash();
    let vote_digest = Vote::compute_digest(&fake_hash, ViewNumber::new(50), BlockHeight::new(50));
    let sig0 = kps[0].sign(vote_digest.as_bytes()).unwrap();
    let fake_qc = QuorumCertificate {
        view: ViewNumber::new(50),
        block_hash: fake_hash,
        height: BlockHeight::new(50),
        signatures: vec![(val_set.validators()[0].validator_id, sig0.as_bytes().to_vec())],
    };

    NetworkEventHandler::handle_event(
        NetworkEvent::StateSnapshotReceived {
            height: BlockHeight::new(50),
            state_root: poisoned_root,
            snapshot_bytes: poisoned_bytes,
            header: Some(Box::new(fake_header)),
            quorum_cert: Some(fake_qc),
            child_header: None,
            child_qc: None,
            from: peer_addr,
        },
        &worker,
        &net_handle,
    )
    .await;

    assert_eq!(
        utxo_arc.lock().unwrap().state_root(),
        initial_root,
        "C-02: Snapshot con QC sin quórum válido no debe aplicarse"
    );
    assert_eq!(
        worker.lock().unwrap().last_committed_height,
        BlockHeight::GENESIS
    );

    drop(worker);
    drop(db_arc);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Vector 4 (STARK QC): `StarkQcProof::verify_strict` rechaza umbral manipulado,
/// `signatures_commitment` alterado o `validator_set_root` diferente.
#[test]
fn test_adv_04_stark_qc_proof_rejects_tampered_threshold_and_signatures_commitment() {
    let qc_digest = hash512(b"qc_digest_block_99");
    let val_root = hash512(b"validator_set_root_epoch_1");
    let sigs_comm = hash512(b"ml_dsa_87_signatures_merkle");
    let weights = [10u64, 15u64, 10u64]; // total = 35
    let threshold = 30u64;
    let bitfield = vec![0b0000_0111u8];

    let proof = StarkQcProof::prove_with_signatures_commitment(
        qc_digest,
        val_root,
        sigs_comm,
        &weights,
        threshold,
        bitfield,
    )
    .expect("Generación STARK QC válida");

    let expected_wc = rots_crypto_zk::stark::qc_stark::compute_weights_poseidon_commitment(&weights);
    assert!(proof
        .verify_strict(&qc_digest, &val_root, threshold, &sigs_comm, &expected_wc)
        .is_ok());

    assert!(proof
        .verify_strict(&qc_digest, &val_root, threshold + 1, &sigs_comm, &expected_wc)
        .is_err());

    let forged_sigs = hash512(b"forged_signatures");
    assert!(proof
        .verify_strict(&qc_digest, &val_root, threshold, &forged_sigs, &expected_wc)
        .is_err());

    let forged_root = hash512(b"evil_committee");
    assert!(proof
        .verify_strict(&qc_digest, &forged_root, threshold, &sigs_comm, &expected_wc)
        .is_err());
}

/// Vector 5 (Mempool Cifrada): `received_timestamp = u64::MAX` no puede vaciar la mempool
/// y se rechazan `decryption_shares` pre-inyectadas o `size_bytes` falsificados.
#[test]
fn test_adv_05_mempool_encrypted_timestamp_u64_max_and_preinjected_shares_blocked() {
    let mut pool = Mempool::new(MempoolConfig::default());

    // Generar un ThresholdKeySet válido mediante DKG autenticado (n=3, t=2)
    let sid = hash512(b"adv-05-dkg-session");
    let signers: Vec<MlDsa87KeyPair> = (0..3).map(|_| MlDsa87KeyPair::generate().unwrap()).collect();
    let pks: std::collections::BTreeMap<u32, Vec<u8>> = signers
        .iter()
        .enumerate()
        .map(|(i, kp)| ((i + 1) as u32, kp.public_key().as_bytes().to_vec()))
        .collect();
    let participants: Vec<DkgParticipant> = (1..=3u32)
        .map(|id| DkgParticipant::new_with_session(id, 2, 3, sid, &mut OsRng).unwrap())
        .collect();
    let r1: Vec<_> = participants
        .iter()
        .enumerate()
        .map(|(i, p)| {
            p.signed_round1_contribution(|m| Ok::<_, String>(signers[i].sign(m).unwrap().as_bytes().to_vec()))
                .unwrap()
        })
        .collect();
    let r2: Vec<_> = participants
        .iter()
        .enumerate()
        .map(|(i, p)| {
            p.create_round2_packages_signed(&r1, &pks, &mut OsRng, |m| {
                Ok::<_, String>(signers[i].sign(m).unwrap().as_bytes().to_vec())
            })
            .unwrap()
        })
        .collect();
    let incoming_p1: Vec<_> = r2
        .iter()
        .map(|pkgs| pkgs.iter().find(|p| p.to_participant == 1).unwrap().clone())
        .collect();
    let (key_set, share_p1) = participants[0].finalize_authenticated(&r1, &incoming_p1, &pks).unwrap();

    let ct1 = ThresholdEncryptor::encrypt(&key_set, b"tx_legit_bytes", &mut OsRng).unwrap();
    let ct2 = ThresholdEncryptor::encrypt(&key_set, b"tx_attacker_ts_max", &mut OsRng).unwrap();
    let ct3 = ThresholdEncryptor::encrypt(&key_set, b"tx_preinjected_share", &mut OsRng).unwrap();
    let ct4 = ThresholdEncryptor::encrypt(&key_set, b"tx_bad_size", &mut OsRng).unwrap();

    let mut utxo = UtxoSet::new();
    let signer_kp = MlDsa87KeyPair::generate().unwrap();
    let signer_pk = signer_kp.public_key().as_bytes().to_vec();
    let signer_addr = hash512(&signer_pk);

    let make_signed_entry = |utxo: &mut UtxoSet,
                             tag: &[u8],
                             ct: rots_crypto_threshold::ThresholdCiphertext,
                             ts: u64|
     -> EncryptedMempoolEntry {
        let op = OutPoint::new(hash512(tag), 0);
        utxo.insert(
            op,
            UtxoEntry::new_regular(
                TxOutput::new(Amount::from_tokens(10).unwrap(), signer_addr),
                BlockHeight::new(1),
            ),
        );
        let entry = EncryptedMempoolEntry::new(
            EncryptedTxPayload::Classic(ct),
            Amount::from_tokens(1).unwrap(),
            vec![op],
            ts,
        );
        let sig = signer_kp.sign(entry.blind_id.as_bytes()).unwrap();
        entry.with_ownership_proofs(vec![OutpointOwnershipProof::new(
            op,
            signer_pk.clone(),
            sig.as_bytes().to_vec(),
        )])
    };

    let legit = make_signed_entry(&mut utxo, b"utxo_legit", ct1, 100);
    let legit_id = legit.blind_id;
    pool.insert_encrypted_at_height(legit, &utxo, BlockHeight::new(200), 100)
        .expect("Inserción legítima en t=100");

    // Intento 1: Atacante envía entrada con received_timestamp = u64::MAX
    let max_ts_entry = make_signed_entry(&mut utxo, b"utxo_max_ts", ct2, u64::MAX);
    pool.insert_encrypted_at_height(max_ts_entry, &utxo, BlockHeight::new(200), 105)
        .expect("Inserción sanitizada con reloj local en t=105");
    assert!(
        pool.get_encrypted(&legit_id).is_some(),
        "Una tx con timestamp=u64::MAX jamás debe purgar entradas legítimas de la mempool"
    );

    // Intento 2: Rechazar decryption_shares pre-inyectadas desde red
    let share_for_ct3 = DecryptionShare::generate(&share_p1.kem_share, &ct3).unwrap();
    let mut preinjected = make_signed_entry(&mut utxo, b"utxo_preinjected", ct3, 106);
    preinjected
        .decryption_shares
        .insert(share_for_ct3.participant_id, share_for_ct3);
    assert!(
        pool.insert_encrypted_at_height(preinjected, &utxo, BlockHeight::new(200), 106).is_err(),
        "La mempool debe rechazar entradas cifradas con decryption_shares pre-inyectadas"
    );

    // Intento 3: Rechazar size_bytes falsificado
    let mut bad_size = make_signed_entry(&mut utxo, b"utxo_bad_size", ct4, 107);
    bad_size.size_bytes = 1; // Falso
    assert!(pool.insert_encrypted_at_height(bad_size, &utxo, BlockHeight::new(200), 107).is_err());
}

/// Vector 6 (Staking): `slash_equivocation` expulsa inmediatamente al infractor del comité activo
/// y `remove_candidate` bloquea el bypass de re-registro para validadores `Slashed`.
#[test]
fn test_adv_06_staking_slashed_ban_cannot_be_bypassed_and_expelled_from_committee() {
    let (val_set, kps) = make_four_validators();
    let mut pool = StakingPool::new(val_set.clone(), EpochSchedule::new(100));
    assert_eq!(pool.active_committee().len(), 4);

    // El validador 0 firma dos votos contradictorios en la misma vista (equivocación)
    let offender_id = val_set.validators()[0].validator_id;
    let view = ViewNumber::new(7);
    let h_a = hash512(b"block_a");
    let h_b = hash512(b"block_b");
    let d_a = Vote::compute_digest(&h_a, view, BlockHeight::new(7));
    let d_b = Vote::compute_digest(&h_b, view, BlockHeight::new(7));
    let vote_a = Vote {
        block_hash: h_a,
        view,
        height: BlockHeight::new(7),
        voter: offender_id,
        signature: kps[0].sign(d_a.as_bytes()).unwrap().as_bytes().to_vec(),
    };
    let vote_b = Vote {
        block_hash: h_b,
        view,
        height: BlockHeight::new(7),
        voter: offender_id,
        signature: kps[0].sign(d_b.as_bytes()).unwrap().as_bytes().to_vec(),
    };

    let proof = EquivocationProof::new(vote_a, vote_b, &val_set).unwrap();
    let slashed_amount = pool.slash_equivocation(&proof).unwrap();
    assert!(!slashed_amount.is_zero());

    assert!(
        !pool
            .active_committee()
            .validators()
            .iter()
            .any(|v| v.validator_id == offender_id),
        "El infractor debe ser expulsado inmediatamente de active_committee tras el slashing"
    );
    assert_eq!(
        pool.get_candidate(&offender_id).unwrap().status,
        StakeStatus::Slashed
    );

    assert!(
        matches!(
            pool.remove_candidate(&offender_id),
            Err(StakingError::CandidateSlashed(_))
        ),
        "remove_candidate debe rechazar validadores Slashed para impedir bypass de ban"
    );
}

/// Vector 7 (Storage/WAL): Una cola corrupta en `utxo.wal` se trunca físicamente al reabrir
/// sin perder los bloques válidos previos ni duplicar los ya incluidos en el snapshot.
#[test]
fn test_adv_07_utxo_wal_corrupt_tail_physically_truncated_and_no_double_replay() {
    let dir = std::env::temp_dir().join(format!("rots_adv_07_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let op1 = OutPoint::new(hash512(b"wal_tx_1"), 0);
    let entry1 = UtxoEntry::new_regular(
        TxOutput::new(Amount::from_tokens(50).unwrap(), hash512(b"alice")),
        BlockHeight::new(1),
    );
    let bob_addr = hash512(b"bob");
    let cb2 = make_coinbase(2, bob_addr);
    let cb2_txid = cb2.tx_id();
    let root2 = MerkleTree512::from_leaves(&[cb2_txid]).unwrap().root();
    let block2 = Block::new(
        BlockHeader {
            parent_hash: Hash512::ZERO,
            height: BlockHeight::new(2),
            view: ViewNumber::new(2),
            tx_merkle_root: root2,
            state_root: Hash512::ZERO,
            timestamp: 1_700_000_002,
            proposer: bob_addr,
            justify_qc: QuorumCertificate::genesis(),
            proposer_signature: vec![1u8; 64],
            outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
        },
        vec![cb2],
    )
    .unwrap();

    let store = UtxoStore::new(&dir);
    let mut set = UtxoSet::new();
    set.insert(op1, entry1);
    store.save_snapshot_at_height(&set, 1).unwrap();
    store.append_block_wal(&block2).unwrap();

    // Simular corte eléctrico que dejó 37 bytes de basura al final del WAL
    let wal_path = dir.join("state").join("utxo.wal");
    let valid_wal_len = std::fs::metadata(&wal_path).unwrap().len();
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(&[0xDEu8; 37]).unwrap();
        f.sync_all().unwrap();
    }
    assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), valid_wal_len + 37);

    // Al cargar snapshot + replay WAL, debe truncar físicamente los 37 bytes corruptos
    // y recuperar op1 + coinbase del bloque 2 sin duplicar bloques <= snapshot_height.
    let (mut recovered, snap_h) = store.load_snapshot_with_height().unwrap();
    assert_eq!(snap_h, 1);
    let replayed = store
        .replay_wal_into_since(
            &mut recovered,
            BlockHeight::new(TOTAL_BLOCKS_CANONICAL),
            snap_h,
        )
        .unwrap();
    assert_eq!(replayed, 1);
    assert!(recovered.contains(&op1));
    assert!(recovered.contains(&OutPoint::new(cb2_txid, 0)));
    assert_eq!(recovered.len(), 2);

    assert_eq!(
        std::fs::metadata(&wal_path).unwrap().len(),
        valid_wal_len,
        "La cola corrupta del WAL debe haberse truncado físicamente a su último registro válido"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Vector 8 (DKG Real + AEAD Umbral): Protocolo DKG de 2 rondas detecta paquetes manipulados
/// y, con participantes honestos, cifra y descifra verificando integridad del `committee_hash`.
#[test]
fn test_adv_08_threshold_dkg_detects_malicious_dealer_and_completes_honest_decrypt() {
    let n = 4usize;
    let t = 3usize;
    let sid = hash512(b"adv-08-dkg-session");
    let signers: Vec<MlDsa87KeyPair> = (0..n).map(|_| MlDsa87KeyPair::generate().unwrap()).collect();
    let pks: std::collections::BTreeMap<u32, Vec<u8>> = signers
        .iter()
        .enumerate()
        .map(|(i, kp)| ((i + 1) as u32, kp.public_key().as_bytes().to_vec()))
        .collect();
    let participants: Vec<DkgParticipant> = (1..=n as u32)
        .map(|id| DkgParticipant::new_with_session(id, t, n, sid, &mut OsRng).unwrap())
        .collect();
    let round1: Vec<_> = participants
        .iter()
        .enumerate()
        .map(|(i, p)| {
            p.signed_round1_contribution(|m| Ok::<_, String>(signers[i].sign(m).unwrap().as_bytes().to_vec()))
                .unwrap()
        })
        .collect();

    let all_r2: Vec<_> = participants
        .iter()
        .enumerate()
        .map(|(i, p)| {
            p.create_round2_packages_signed(&round1, &pks, &mut OsRng, |m| {
                Ok::<_, String>(signers[i].sign(m).unwrap().as_bytes().to_vec())
            })
            .unwrap()
        })
        .collect();

    // Prueba adversarial A: paquete de Ronda 2 adulterado en tránsito debe ser rechazado
    let mut tampered_for_p1: Vec<_> = all_r2
        .iter()
        .map(|pkgs| pkgs.iter().find(|pkg| pkg.to_participant == 1).unwrap().clone())
        .collect();
    tampered_for_p1[1].encrypted_share[0] ^= 0xFF;
    assert!(
        participants[0].finalize_authenticated(&round1, &tampered_for_p1, &pks).is_err(),
        "DKG debe rechazar un paquete de Ronda 2 corrompido o de dealer malicioso"
    );

    // Prueba B: ejecución honesta completa sin dealer confiable
    let mut keysets = Vec::new();
    let mut priv_shares = Vec::new();
    for (idx, p) in participants.iter().enumerate() {
        let target_id = (idx + 1) as u32;
        let incoming: Vec<_> = all_r2
            .iter()
            .map(|pkgs| {
                pkgs.iter()
                    .find(|pkg| pkg.to_participant == target_id)
                    .unwrap()
                    .clone()
            })
            .collect();
        let (ks, dshare) = p.finalize_authenticated(&round1, &incoming, &pks).unwrap();
        keysets.push(ks);
        priv_shares.push(dshare);
    }

    for ks in &keysets[1..] {
        assert_eq!(ks.committee_hash, keysets[0].committee_hash);
    }

    // Cifrado AEAD + descifrado con t=3 cuotas
    let plaintext = b"TRANSACCION_CONFIDENCIAL_ROTS_DKG_REAL";
    let ct = ThresholdEncryptor::encrypt(&keysets[0], plaintext, &mut OsRng).unwrap();
    let dec_shares: Vec<_> = priv_shares[..t]
        .iter()
        .map(|s| DecryptionShare::generate(&s.kem_share, &ct).unwrap())
        .collect();
    let recovered = DecryptionCombiner::combine_and_decrypt(&keysets[0], &ct, &dec_shares).unwrap();
    assert_eq!(recovered.as_slice(), plaintext);

    // Adulteración de `committee_hash` en ciphertext debe ser detectada por AEAD/combiner
    let mut tampered_ct = ct.clone();
    tampered_ct.committee_hash = hash512(b"other_committee");
    assert!(DecryptionCombiner::combine_and_decrypt(&keysets[0], &tampered_ct, &dec_shares).is_err());
}

/// Vector 9 (Red P2P Anti-Evasión de Ban): Banear una IP externa en un puerto efímero bloquea
/// automáticamente cualquier nuevo intento de conexión desde otro puerto de la misma IP.
#[test]
fn test_adv_09_peer_book_ip_ban_blocks_ephemeral_port_reconnection() {
    let mut book = PeerBook::new();
    let attacker_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    let conn1 = SocketAddr::new(attacker_ip, 40001);
    let conn2 = SocketAddr::new(attacker_ip, 55555);

    book.ban(conn1, "Spam P2P malicioso".into());
    assert!(book.is_banned(&conn1));
    assert!(
        book.is_banned(&conn2),
        "El ban por IpAddr debe bloquear reconexiones del atacante desde otros puertos efímeros"
    );
}

/// Vector 10 (RPC Hardening): `RpcHttpConfig` exige Bearer token en tiempo constante,
/// omite `Access-Control-Allow-Origin: *` por defecto y añade `X-Content-Type-Options: nosniff`.
#[test]
fn test_adv_10_rpc_bearer_auth_and_no_wildcard_cors_by_default() {
    let dir = std::env::temp_dir().join(format!("rots_adv_10_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let db = Database::open(&dir).unwrap();
    ClusterGenesis::init_database(&db).unwrap();
    let utxo = db.load_utxo_snapshot().unwrap();
    let (val_set, _) = make_four_validators();
    let staking_pool = StakingPool::new(val_set, EpochSchedule::new(100));
    let ctx = RpcContext::new(
        "rots-mainnet".into(),
        Arc::new(Mutex::new(db)),
        Arc::new(Mutex::new(utxo)),
        Arc::new(Mutex::new(Mempool::new(MempoolConfig::default()))),
        Arc::new(Mutex::new(staking_pool)),
        None,
    );

    let cfg = RpcHttpConfig {
        auth_token: Some("secreto_rpc_produccion_2026".into()),
        cors_allowed_origin: None,
        ..Default::default()
    };

    let body = r#"{"jsonrpc":"2.0","method":"rots_getChainInfo","params":[],"id":1}"#;

    let req_no_auth = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:8545\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let resp_no_auth = HttpProcessor::process_http_request_with_config(&req_no_auth, &ctx, &cfg);
    assert!(resp_no_auth.starts_with("HTTP/1.1 401 Unauthorized"));
    assert!(!resp_no_auth.contains("Access-Control-Allow-Origin: *"));
    assert!(resp_no_auth.contains("X-Content-Type-Options: nosniff"));

    let req_bad_auth = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:8545\r\nContent-Type: application/json\r\nAuthorization: Bearer clave_falsa\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let resp_bad_auth = HttpProcessor::process_http_request_with_config(&req_bad_auth, &ctx, &cfg);
    assert!(resp_bad_auth.starts_with("HTTP/1.1 401 Unauthorized"));

    let req_ok = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:8545\r\nContent-Type: application/json\r\nAuthorization: Bearer secreto_rpc_produccion_2026\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let resp_ok = HttpProcessor::process_http_request_with_config(&req_ok, &ctx, &cfg);
    assert!(resp_ok.starts_with("HTTP/1.1 200 OK"));
    assert!(!resp_ok.contains("Access-Control-Allow-Origin: *"));
    assert!(resp_ok.contains("X-Content-Type-Options: nosniff"));

    drop(ctx);
    let _ = std::fs::remove_dir_all(&dir);
}
