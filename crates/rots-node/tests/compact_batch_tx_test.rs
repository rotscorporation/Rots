use rand_core::OsRng;
use rots_consensus_types::{BlockHeader, QuorumCertificate, ViewNumber};
use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
use rots_crypto_zk::XmssKeyPair;
use rots_monetary::BlockRewardCalculator;
use rots_storage::StorageCodec;
use rots_tx::{
    CoinbaseBuilder, CompactBatchTx, CompactInputRef, CompactRecipient, OutPoint, Transaction,
    TxInput, TxOutput,
};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{BlockApplicator, UtxoEntry, UtxoSet};

#[test]
fn test_compact_batch_tx_roundtrip_two_nodes_identical_state_root() {
    let mut rng = OsRng;
    let mut kp_alice = XmssKeyPair::generate(4, &mut rng).unwrap();
    let kp_bob = XmssKeyPair::generate(4, &mut rng).unwrap();
    let alice_pk = kp_alice.public_key().to_bytes();
    let bob_pk = kp_bob.public_key().to_bytes();
    let alice_addr = hash512(&alice_pk);
    let bob_addr = hash512(&bob_pk);

    // Inicializar 2 nodos independientes con el mismo estado previo (UTXOs + AccountIndexRegistry)
    let mut node_a = UtxoSet::new();
    let mut outpoints = Vec::new();
    for i in 0..4u16 {
        let tx_hash = hash512(&format!("compact_seed_{i}").into_bytes());
        let op = OutPoint::new(tx_hash, 0);
        let entry = UtxoEntry::new_regular(
            TxOutput::new(Amount::from_allianz(100), alice_addr),
            BlockHeight::new(1),
        );
        node_a.insert(op, entry);
        node_a
            .account_index_mut()
            .register_utxo(CompactInputRef::new(1, i + 1, 0), op);
        outpoints.push(op);
    }
    node_a.account_index_mut().register_xmss_pubkey(&alice_pk).unwrap();
    node_a.account_index_mut().register_xmss_pubkey(&bob_pk).unwrap();

    let mut node_b = node_a.clone();
    assert_eq!(node_a.state_root(), node_b.state_root());

    // Construir 4 transacciones XMSS (2 con cambio al emisor, 2 sin cambio)
    let mut mempool_txs = Vec::new();
    for (idx, op) in outpoints.iter().enumerate() {
        let outputs = if idx % 2 == 0 {
            vec![
                TxOutput::new(Amount::from_allianz(60), bob_addr),
                TxOutput::new(Amount::from_allianz(39), alice_addr),
            ]
        } else {
            vec![TxOutput::new(Amount::from_allianz(99), bob_addr)]
        };
        let mut tx = Transaction::new(
            1,
            vec![TxInput::new(*op, Vec::new(), alice_pk.to_vec())],
            outputs,
            BlockHeight::new(0),
        )
        .unwrap();
        let sh = tx.sighash(0).unwrap();
        let sig = kp_alice.sign(&sh.as_bytes()[..32]).unwrap();
        tx.inputs[0].signature = sig.to_bytes();
        mempool_txs.push(tx);
    }

    // Agregar firmas XMSS en 1 sola prueba STARK (`BatchSignatureProof`)
    let (stripped_txs, proof_opt) =
        BlockApplicator::aggregate_xmss_block_transactions(mempool_txs).unwrap();
    let proof = proof_opt.expect("BatchSignatureProof");

    // Comprimir cada TX agregada a `CompactBatchTx` usando el estado de Node A
    let mut compact_txs = Vec::with_capacity(stripped_txs.len());
    for tx in &stripped_txs {
        let ctx = BlockApplicator::compress_to_compact_batch_tx(tx, &node_a).unwrap();
        let resolved = BlockApplicator::resolve_compact_batch_tx(&ctx, &node_a).unwrap();
        assert_eq!(resolved, *tx, "Roundtrip CompactBatchTx <-> Transaction debe ser exacto");
        assert_eq!(resolved.tx_id(), tx.tx_id());
        assert_eq!(resolved.sighash(0).unwrap(), tx.sighash(0).unwrap());
        compact_txs.push(ctx);
    }

    let height = BlockHeight::new(2);
    let total_blocks = BlockHeight::new(100_000);
    let subsidy = BlockRewardCalculator::block_reward(height, total_blocks).unwrap();
    let total_reward = subsidy.checked_add(Amount::from_allianz(4)).unwrap();
    let coinbase = CoinbaseBuilder::build(height, total_reward, alice_addr, b"cbt1").unwrap();

    let mut leaves: Vec<Hash512> = vec![coinbase.tx_id()];
    leaves.extend(stripped_txs.iter().map(|t| t.tx_id()));
    let merkle_root = MerkleTree512::from_leaves(&leaves).unwrap().root();
    let header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height,
        view: ViewNumber::new(1),
        tx_merkle_root: merkle_root,
        state_root: Hash512::ZERO,
        timestamp: 1_800_000_000,
        proposer: alice_addr,
        justify_qc: QuorumCertificate {
            block_hash: Hash512::ZERO,
            view: ViewNumber::new(0),
            height: BlockHeight::new(0),
            signatures: Vec::new(),
        },
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };

    // Serializar y deserializar bloque compacto `CBT1`
    let encoded_cbt =
        StorageCodec::encode_compact_batch_block(&header, &coinbase, &compact_txs, Some(&proof));
    let (dec_header, dec_cb, dec_compact_txs, dec_proof) =
        StorageCodec::decode_compact_batch_block(&encoded_cbt).unwrap();
    assert_eq!(dec_header, header);
    assert_eq!(dec_cb, coinbase);
    assert_eq!(dec_compact_txs, compact_txs);
    assert!(dec_proof.is_some());

    // Nodo A aplica las transacciones completas; Nodo B aplica el bloque compacto CBT1
    let fees_a = BlockApplicator::apply_block_full(
        &mut node_a,
        &coinbase,
        &stripped_txs,
        height,
        total_blocks,
        Amount::ZERO,
        Some(&proof),
    )
    .expect("Nodo A apply_block_full");

    let fees_b = BlockApplicator::apply_compact_batch_block(
        &mut node_b,
        &dec_cb,
        &dec_compact_txs,
        height,
        total_blocks,
        Amount::ZERO,
        dec_proof.as_ref(),
    )
    .expect("Nodo B apply_compact_batch_block");

    assert_eq!(fees_a, fees_b);
    assert_eq!(
        node_a.state_root(),
        node_b.state_root(),
        "state_root de Nodo A (full) y Nodo B (compact CBT1) DEBEN ser idénticos"
    );
}

#[test]
fn test_compact_batch_tx_4mib_block_capacity_benchmark() {
    // Medir capacidad real de un bloque de 4 MiB lleno con CompactBatchTx (reservando 600 KiB para STARK + header)
    let block_limit: usize = 4 * 1024 * 1024;
    let stark_and_header_budget: usize = 600 * 1024;
    let tx_payload_budget = block_limit - stark_and_header_budget;

    // Construir una CompactBatchTx realista con valores típicos (cuentas en rango ~1M, montos de ~100 ROTS)
    let sample = CompactBatchTx {
        input_ref: CompactInputRef::new(500_000, 1234, 0),
        sender_account_id: 420_000,
        leaf_index: 1024,
        msg_nonce: 512,
        recipient: CompactRecipient::AccountId(987_654),
        amount: Amount::from_allianz(50).as_atomic(),
        fee: Amount::from_allianz(1).as_atomic(),
        has_change: true,
        lock_time: 0,
    };
    let encoded_one = sample.to_bytes();
    let (decoded_one, consumed) = CompactBatchTx::from_bytes(&encoded_one).unwrap();
    assert_eq!(decoded_one, sample);
    assert_eq!(consumed, encoded_one.len());

    // En bloque CBT1 cada TX ocupa `2 bytes (len u16) + encoded_one.len()`
    let bytes_per_tx = 2 + encoded_one.len();
    let txs_per_block = tx_payload_budget / bytes_per_tx;
    let tps_10s = txs_per_block as f64 / 10.0;
    println!(
        "[Pilar 4 CompactBatchTx] Tamaño por TX: {bytes_per_tx} B (payload={}) | Capacidad en 4 MiB (con 600 KiB STARK): {txs_per_block} TX/bloque = {tps_10s:.1} TPS",
        encoded_one.len()
    );
    assert!(
        bytes_per_tx <= 85,
        "CompactBatchTx excede 85 B: {bytes_per_tx} B"
    );
    assert!(
        txs_per_block >= 30_000,
        "Capacidad esperada >= 30.000 TX/bloque, obtenida: {txs_per_block}"
    );
}
