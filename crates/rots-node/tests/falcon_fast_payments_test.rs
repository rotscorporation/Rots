use rand_core::OsRng;
use rots_consensus_types::{Block, BlockHeader, QuorumCertificate, ViewNumber};
use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
use rots_storage::StorageCodec;
use rots_tx::{CoinbaseBuilder, OutPoint, Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{BlockApplicator, UtxoEntry, UtxoSet};
use rots_wallet::keystore::KeystoreFile;
use rots_wallet::mnemonic::MnemonicPhrase;
use rots_wallet::scheme::PqcScheme;

#[test]
fn test_falcon1024_wallet_tx_utxo_and_block_pk_dedup() {
    let mut rng = OsRng;

    // 1. Crear billetera Falcon-1024 desde frase semilla de 33 palabras y verificar restauración determinista
    let mnemonic = MnemonicPhrase::generate(&mut rng);
    let (ks1, alice) =
        KeystoreFile::create_from_mnemonic(PqcScheme::Falcon1024, &mnemonic, "", "pass1234", &mut rng)
            .expect("crear keystore Falcon-1024");
    let (ks2, _) =
        KeystoreFile::create_from_mnemonic(PqcScheme::Falcon1024, &mnemonic, "", "pass1234", &mut rng)
            .expect("restaurar keystore Falcon-1024");
    assert_eq!(ks1.address(), ks2.address());
    assert_eq!(ks1.public_key(), ks2.public_key());
    assert_eq!(alice.scheme(), PqcScheme::Falcon1024);

    let (_, bob) =
        KeystoreFile::create(PqcScheme::Falcon1024, "pass1234", &mut rng).expect("crear bob Falcon-1024");

    // 2. Poblar UtxoSet con 20 UTXOs para Alice
    let mut utxo_set = UtxoSet::new();
    let n_txs = 20usize;
    let mut outpoints = Vec::with_capacity(n_txs);
    for i in 0..n_txs {
        let tx_hash = hash512(&format!("falcon_seed_{i}").into_bytes());
        let op = OutPoint::new(tx_hash, 0);
        let out = TxOutput::new(Amount::from_allianz(100), alice.address());
        utxo_set.insert(op, UtxoEntry::new_regular(out, BlockHeight::new(1)));
        outpoints.push(op);
    }

    // 3. Construir y firmar 20 TXs Falcon-1024 desde Alice -> Bob
    let mut txs = Vec::with_capacity(n_txs);
    for op in &outpoints {
        let mut tx = Transaction::new(
            1,
            vec![TxInput::new(*op, Vec::new(), alice.public_key().to_vec())],
            vec![TxOutput::new(Amount::from_allianz(99), bob.address())],
            BlockHeight::new(0),
        )
        .expect("crear TX Falcon-1024");
        let sh = tx.sighash(0).unwrap();
        let sig = alice.sign_message(sh.as_bytes()).expect("firmar Falcon-1024");
        assert!(alice.verify_signature(sh.as_bytes(), &sig));
        tx.inputs[0].signature = sig;
        txs.push(tx);
    }

    // 4. Armar bloque y verificar deduplicación de clave pública en StorageCodec
    let raw_tx_sum: usize = txs.iter().map(|t| t.to_bytes_with_witness().len()).sum();
    let avg_no_dedup = raw_tx_sum as f64 / n_txs as f64;

    let coinbase = CoinbaseBuilder::build(
        BlockHeight::new(2),
        Amount::from_allianz(20),
        alice.address(),
        b"falcon_test",
    )
    .unwrap();
    let mut all_txs = Vec::with_capacity(1 + txs.len());
    all_txs.push(coinbase);
    all_txs.extend(txs.clone());

    let leaves: Vec<Hash512> = all_txs.iter().map(|t| t.tx_id()).collect();
    let merkle_root = MerkleTree512::from_leaves(&leaves).unwrap().root();
    let header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(2),
        view: ViewNumber::new(1),
        tx_merkle_root: merkle_root,
        state_root: Hash512::ZERO,
        timestamp: 1_700_000_000,
        proposer: alice.address(),
        justify_qc: QuorumCertificate {
            block_hash: Hash512::ZERO,
            view: ViewNumber::new(0),
            height: BlockHeight::new(0),
            signatures: Vec::new(),
        },
        proposer_signature: Vec::new(),
        outgoing_receipts_root: rots_crypto_hash::Hash512::ZERO,
    };
    let block = Block::new(header, all_txs).expect("bloque Falcon-1024 válido");

    let encoded = StorageCodec::encode_block(&block);
    let decoded = StorageCodec::decode_block(&encoded).expect("decodificar bloque deduplicado");
    assert_eq!(decoded.transactions.len(), 1 + n_txs);
    assert_eq!(decoded.transactions, block.transactions);

    // Calcular ahorro por deduplicación de PK
    let header_overhead = StorageCodec::encode_header(&block.header).len() + 256;
    let avg_with_dedup = (encoded.len().saturating_sub(header_overhead)) as f64 / n_txs as f64;
    assert!(
        avg_with_dedup < avg_no_dedup * 0.55,
        "La deduplicación de PK debe reducir ~45%+: sin={avg_no_dedup:.0} B, con={avg_with_dedup:.0} B"
    );

    // 5. Verificar todas las TXs Falcon-1024 decodificadas contra UtxoSet
    let height = BlockHeight::new(10);
    for tx in &decoded.transactions[1..] {
        utxo_set
            .apply_transaction(tx, height)
            .expect("TX Falcon-1024 debe validar y aplicarse en UtxoSet");
    }

    // 6. Proyección exacta de capacidad en bloque de 4 MiB (10 s/bloque)
    let block_limit = 4 * 1024 * 1024usize;
    let txs_per_block_unique = (block_limit / (avg_no_dedup as usize)) as f64;
    let txs_per_block_dedup = (block_limit / (avg_with_dedup as usize)) as f64;
    println!(
        "[Pilar 1 Falcon-1024] TX sin dedup: {avg_no_dedup:.0} B ({txs_per_block_unique:.0} TX/blk = {:.1} TPS) | con dedup PK: {avg_with_dedup:.0} B ({txs_per_block_dedup:.0} TX/blk = {:.1} TPS)",
        txs_per_block_unique / 10.0,
        txs_per_block_dedup / 10.0
    );
    assert!(txs_per_block_unique >= 1_100.0);
    assert!(txs_per_block_dedup >= 2_200.0);
    let _ = BlockApplicator;
}
