use rand_core::OsRng;
use rots_consensus_types::{
    hash_batch_sig_proof, Block, BlockHeader, QuorumCertificate, ViewNumber,
};
use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
use rots_crypto_zk::XmssKeyPair;
use rots_monetary::constants::TOTAL_BLOCKS_CANONICAL;
use rots_monetary::BlockRewardCalculator;
use rots_storage::StorageCodec;
use rots_tx::{CoinbaseBuilder, OutPoint, Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{BlockApplicator, UtxoEntry, UtxoSet};

#[test]
fn test_xmss_batch_stark_block_roundtrip_and_rejection() {
    let mut rng = OsRng;
    let mut kp_alice = XmssKeyPair::generate(4, &mut rng).unwrap();
    let mut kp_bob = XmssKeyPair::generate(4, &mut rng).unwrap();
    let alice_pk_bytes = kp_alice.public_key().to_bytes().to_vec();
    let bob_pk_bytes = kp_bob.public_key().to_bytes().to_vec();
    let alice_addr = hash512(&alice_pk_bytes);
    let bob_addr = hash512(&bob_pk_bytes);
    let receiver_addr = hash512(b"receptor_final_rots");

    // 1. Poblar UTXO inicial con 2 fondos para Alice y 2 para Bob
    let mut utxo_node_a = UtxoSet::new();
    let mut initial_outpoints = Vec::new();
    for i in 0..4u32 {
        let op = OutPoint::new(hash512(&i.to_le_bytes()), i);
        let owner = if i % 2 == 0 { alice_addr } else { bob_addr };
        utxo_node_a.insert(
            op,
            UtxoEntry::new_regular(
                TxOutput::new(Amount::from_allianz(1_000_000), owner),
                BlockHeight::new(0),
            ),
        );
        initial_outpoints.push(op);
    }
    let mut utxo_node_b = utxo_node_a.clone();

    // 2. Construir y firmar 4 transacciones con Poseidon2-XMSS
    let height = BlockHeight::new(1);
    let total_blocks = BlockHeight::new(TOTAL_BLOCKS_CANONICAL);
    let fee_each = 10_000u128;
    let mut mempool_txs = Vec::new();

    for (i, &op) in initial_outpoints.iter().enumerate() {
        let is_alice = i % 2 == 0;
        let pk_bytes = if is_alice {
            alice_pk_bytes.clone()
        } else {
            bob_pk_bytes.clone()
        };
        let mut tx = Transaction::new(
            Transaction::CURRENT_VERSION,
            vec![TxInput::new(op, Vec::new(), pk_bytes)],
            vec![TxOutput::new(
                Amount::from_allianz(1_000_000 - fee_each),
                receiver_addr,
            )],
            BlockHeight::new(0),
        )
        .unwrap();

        let sighash = tx.sighash(0).unwrap();
        let sig = if is_alice {
            kp_alice.sign(&sighash.as_bytes()[..32]).unwrap()
        } else {
            kp_bob.sign(&sighash.as_bytes()[..32]).unwrap()
        };
        tx.inputs[0].signature = sig.to_bytes();

        // Validar individualmente como en la mempool (debe aceptar Poseidon2-XMSS!)
        let fee = utxo_node_a.validate_transaction(&tx, height).unwrap();
        assert_eq!(fee.as_allianz(), fee_each);
        mempool_txs.push(tx);
    }

    let raw_sigs_total_bytes: usize = mempool_txs
        .iter()
        .map(|t| t.inputs[0].signature.len())
        .sum();
    assert!(raw_sigs_total_bytes > 8_000);

    // 3. Agregar todas las firmas XMSS en 1 sola prueba STARK (`BatchSignatureProof`)
    let (stripped_txs, proof_opt) =
        BlockApplicator::aggregate_xmss_block_transactions(mempool_txs).unwrap();
    let proof = proof_opt.expect("Debe generar BatchSignatureProof");

    // Verificar que cada firma en el bloque ahora ocupa exactamente 12 bytes (marcador XMSS leanSig)
    for tx in &stripped_txs {
        assert_eq!(tx.inputs[0].signature.len(), 12);
    }

    // 4. Armar Coinbase + Block::new_full + serializar/deserializar con StorageCodec (tag BSG1)
    let subsidy = BlockRewardCalculator::block_reward(height, total_blocks).unwrap();
    let total_reward = subsidy
        .checked_add(Amount::from_allianz(fee_each * 4))
        .unwrap();
    let coinbase = CoinbaseBuilder::build(height, total_reward, alice_addr, b"batch_test").unwrap();

    let mut all_txs = Vec::with_capacity(1 + stripped_txs.len());
    all_txs.push(coinbase);
    all_txs.extend(stripped_txs);

    let mut leaves: Vec<Hash512> = all_txs.iter().map(|t| t.tx_id()).collect();
    leaves.push(hash_batch_sig_proof(&proof));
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

    let block = Block::new_full(header, all_txs, Vec::new(), Some(proof)).unwrap();
    assert!(block.verify_merkle_root());

    let encoded = StorageCodec::encode_block(&block);
    let decoded = StorageCodec::decode_block(&encoded).expect("decode_block con BSG1");
    assert_eq!(block, decoded);
    assert!(decoded.batch_sig_proof.is_some());

    // 5. Aplicar el bloque sin testigos individuales en el Nodo B usando solo el BatchSignatureProof
    let total_fees = BlockApplicator::apply_block_full(
        &mut utxo_node_b,
        decoded.coinbase(),
        decoded.regular_transactions(),
        height,
        total_blocks,
        Amount::ZERO,
        decoded.batch_sig_proof.as_ref(),
    )
    .expect("Nodo B debe aceptar el bloque agregado STARK");
    assert_eq!(total_fees.as_allianz(), fee_each * 4);

    // 6. Seguridad: intentar aplicar las mismas TXs sin el BatchSignatureProof DEBE fallar
    let mut utxo_node_c = utxo_node_a.clone();
    assert!(BlockApplicator::apply_block_full(
        &mut utxo_node_c,
        decoded.coinbase(),
        decoded.regular_transactions(),
        height,
        total_blocks,
        Amount::ZERO,
        None,
    )
    .is_err());
}
