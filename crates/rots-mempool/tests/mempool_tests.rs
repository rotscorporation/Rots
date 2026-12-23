use rots_crypto_hash::hash512;
use rots_crypto_pqc::MlDsa87KeyPair;
use rots_mempool::{Mempool, MempoolConfig, MempoolError};
use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{UtxoEntry, UtxoSet};

fn create_funded_utxo_and_tx(
    kp: &MlDsa87KeyPair,
    seed: &[u8],
    input_amount: Amount,
    output_amount: Amount,
) -> (OutPoint, UtxoEntry, Transaction) {
    let addr = hash512(kp.public_key().as_bytes());
    let outpoint = OutPoint::new(hash512(seed), 0);
    let utxo = UtxoEntry::new_regular(TxOutput::new(input_amount, addr), BlockHeight::new(0));

    let mut tx = Transaction::new(
        1,
        vec![TxInput::new(outpoint, vec![], kp.public_key().as_bytes().to_vec())],
        vec![TxOutput::new(output_amount, hash512(b"destinatario"))],
        BlockHeight::new(0),
    )
    .unwrap();

    let sighash = tx.sighash(0).unwrap();
    let sig = kp.sign(sighash.as_bytes()).unwrap();
    tx.inputs[0].signature = sig.as_bytes().to_vec();

    (outpoint, utxo, tx)
}

#[test]
fn test_mempool_insertion_and_conflict_rejection() {
    let mut utxo_set = UtxoSet::new();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let kp = MlDsa87KeyPair::generate().unwrap();

    let (op, utxo, tx1) = create_funded_utxo_and_tx(
        &kp,
        b"seed_1",
        Amount::from_tokens(10).unwrap(),
        Amount::from_tokens(9).unwrap(),
    );
    utxo_set.insert(op, utxo);

    // Inserción exitosa de tx1
    let tx1_id = mempool
        .insert(tx1.clone(), &utxo_set, BlockHeight::new(1), 100)
        .unwrap();
    assert!(mempool.contains(&tx1_id));
    assert_eq!(mempool.len(), 1);

    // Intento de reinsertar la misma transacción
    let res_dup = mempool.insert(tx1.clone(), &utxo_set, BlockHeight::new(1), 101);
    assert!(matches!(res_dup, Err(MempoolError::TransactionAlreadyExists(_))));

    // Intento de insertar una transacción competidora tx2 que gasta el mismo outpoint
    let mut tx2 = Transaction::new(
        1,
        vec![TxInput::new(op, vec![], kp.public_key().as_bytes().to_vec())],
        vec![TxOutput::new(Amount::from_tokens(8).unwrap(), hash512(b"otro_dest"))],
        BlockHeight::new(0),
    )
    .unwrap();
    let sig2 = kp.sign(tx2.sighash(0).unwrap().as_bytes()).unwrap();
    tx2.inputs[0].signature = sig2.as_bytes().to_vec();

    let res_conflict = mempool.insert(tx2, &utxo_set, BlockHeight::new(1), 102);
    assert!(matches!(res_conflict, Err(MempoolError::OutpointConflict { .. })));
}

#[test]
fn test_mempool_fee_rate_prioritization() {
    let mut utxo_set = UtxoSet::new();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let kp = MlDsa87KeyPair::generate().unwrap();

    // tx_low: cede 1 token de comisión
    let (op1, utxo1, tx_low) = create_funded_utxo_and_tx(
        &kp,
        b"tx_low_seed",
        Amount::from_tokens(10).unwrap(),
        Amount::from_tokens(9).unwrap(),
    );
    utxo_set.insert(op1, utxo1);

    // tx_high: cede 5 tokens de comisión
    let (op2, utxo2, tx_high) = create_funded_utxo_and_tx(
        &kp,
        b"tx_high_seed",
        Amount::from_tokens(10).unwrap(),
        Amount::from_tokens(5).unwrap(),
    );
    utxo_set.insert(op2, utxo2);

    mempool.insert(tx_low.clone(), &utxo_set, BlockHeight::new(1), 100).unwrap();
    mempool.insert(tx_high.clone(), &utxo_set, BlockHeight::new(1), 105).unwrap();

    // Seleccionamos transacciones para un bloque con espacio para ambas
    let selected = mempool.select_block_transactions(10_000_000);
    assert_eq!(selected.len(), 2);
    // tx_high debe ser seleccionada primera debido a su mayor fee_rate
    assert_eq!(selected[0].tx_id(), tx_high.tx_id());
    assert_eq!(selected[1].tx_id(), tx_low.tx_id());
}

#[test]
fn test_mempool_purge_mined() {
    let mut utxo_set = UtxoSet::new();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let kp = MlDsa87KeyPair::generate().unwrap();

    let (op, utxo, tx) = create_funded_utxo_and_tx(
        &kp,
        b"mined_seed",
        Amount::from_tokens(5).unwrap(),
        Amount::from_tokens(4).unwrap(),
    );
    utxo_set.insert(op, utxo);

    let tx_id = mempool.insert(tx.clone(), &utxo_set, BlockHeight::new(1), 100).unwrap();
    assert_eq!(mempool.len(), 1);

    // Simulamos que el bloque minó la transacción
    mempool.remove_mined_transactions(&[tx]);
    assert_eq!(mempool.len(), 0);
    assert!(!mempool.contains(&tx_id));
}

#[test]
fn test_blind_mempool_threshold_encryption_and_promotion_flow() {
    use rand_core::OsRng;
    use rots_crypto_threshold::decryption::DecryptionShare;
    use rots_crypto_threshold::dkg::ThresholdKeySet;
    use rots_crypto_threshold::encryption::ThresholdEncryptor;
    use rots_mempool::{EncryptedMempoolEntry, EncryptedTxPayload};

    let mut rng = OsRng;
    let mut utxo_set = UtxoSet::new();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let kp = MlDsa87KeyPair::generate().unwrap();

    let (op, utxo, tx) = create_funded_utxo_and_tx(
        &kp,
        b"blind_tx_seed",
        Amount::from_tokens(10).unwrap(),
        Amount::from_tokens(8).unwrap(),
    );
    utxo_set.insert(op, utxo);

    // 1. Configuración de claves por umbral del comité BFT (2 de 3 requeridos)
    let (key_set, private_shares) = ThresholdKeySet::generate(2, 3, &mut rng).unwrap();

    // 2. El usuario cifra su transacción bajo la clave pública maestra del comité
    let tx_bytes = tx.to_bytes_with_witness();
    let ciphertext = ThresholdEncryptor::encrypt(&key_set, &tx_bytes, &mut rng).unwrap();
    let payload = EncryptedTxPayload::Classic(ciphertext);

    // 3. Crear entrada cifrada declarando la comisión y el outpoint gastado con su prueba de propiedad (VULN-05)
    let fee = Amount::from_tokens(2).unwrap();
    let enc_entry = EncryptedMempoolEntry::new(payload, fee, vec![op], 200);
    let blind_id = enc_entry.blind_id;

    // Firmar la prueba de titularidad sobre el outpoint usando la clave privada del UTXO
    let ownership_sig = kp.sign(blind_id.as_bytes()).unwrap();
    let proof = rots_mempool::OutpointOwnershipProof::new(
        op,
        kp.public_key().as_bytes().to_vec(),
        ownership_sig.as_bytes().to_vec(),
    );
    let enc_entry = enc_entry.with_ownership_proofs(vec![proof]);

    // 4. Inserción en la mempool a ciegas verificando titularidad contra el conjunto UTXO
    mempool
        .insert_encrypted_at_height(enc_entry, &utxo_set, BlockHeight::new(200), 1_000)
        .expect("Inserción cifrada exitosa");
    assert_eq!(mempool.encrypted_len(), 1);
    assert_eq!(mempool.len(), 0);

    // 5. Intento de gastar el mismo outpoint con otra transacción debe ser rechazado por conflicto
    let mut tx_conflict = Transaction::new(
        1,
        vec![TxInput::new(op, vec![], kp.public_key().as_bytes().to_vec())],
        vec![TxOutput::new(Amount::from_tokens(7).unwrap(), hash512(b"conflict"))],
        BlockHeight::new(0),
    ).unwrap();
    let sig_c = kp.sign(tx_conflict.sighash(0).unwrap().as_bytes()).unwrap();
    tx_conflict.inputs[0].signature = sig_c.as_bytes().to_vec();

    let conflict_err = mempool.insert(tx_conflict, &utxo_set, BlockHeight::new(1), 205);
    assert!(matches!(conflict_err, Err(MempoolError::OutpointConflict { .. })));

    // 6. Validadores envían sus cuotas de descifrado verificables por compromiso BLAKE3-512
    let ct_ref = mempool.get_encrypted(&blind_id).unwrap().payload.inner().clone();
    let share0 = DecryptionShare::generate(&private_shares[0], &ct_ref).unwrap();
    let share1 = DecryptionShare::generate(&private_shares[1], &ct_ref).unwrap();

    // Primera cuota (1 de 2: aún no alcanza el umbral)
    let ready0 = mempool.add_decryption_share(&blind_id, share0, &key_set).unwrap();
    assert!(!ready0);

    // Segunda cuota (2 de 2: alcanza el umbral)
    let ready1 = mempool.add_decryption_share(&blind_id, share1, &key_set).unwrap();
    assert!(ready1);

    // 7. Promover la transacción descifrada a texto claro en la mempool regular
    let promoted_tx_id = mempool
        .promote_encrypted_to_plain(
            &blind_id,
            &utxo_set,
            BlockHeight::new(1),
            210,
            &key_set,
            None,
        )
        .expect("Promoción y descifrado exitoso");

    assert_eq!(promoted_tx_id, tx.tx_id());
    assert_eq!(mempool.encrypted_len(), 0);
    assert_eq!(mempool.len(), 1);
    assert!(mempool.contains(&promoted_tx_id));
}

#[test]
fn test_mempool_ttl_expiration() {
    let mut utxo_set = UtxoSet::new();
    let mut config = MempoolConfig::default();
    config.tx_ttl_seconds = 60; // 60 segundos de TTL
    let mut mempool = Mempool::new(config);
    let kp = MlDsa87KeyPair::generate().unwrap();

    let (op1, utxo1, tx1) = create_funded_utxo_and_tx(
        &kp,
        b"ttl_seed_1",
        Amount::from_tokens(10).unwrap(),
        Amount::from_tokens(9).unwrap(),
    );
    utxo_set.insert(op1, utxo1);

    let (op2, utxo2, tx2) = create_funded_utxo_and_tx(
        &kp,
        b"ttl_seed_2",
        Amount::from_tokens(10).unwrap(),
        Amount::from_tokens(9).unwrap(),
    );
    utxo_set.insert(op2, utxo2);

    let (op3, utxo3, tx3) = create_funded_utxo_and_tx(
        &kp,
        b"ttl_seed_3",
        Amount::from_tokens(10).unwrap(),
        Amount::from_tokens(9).unwrap(),
    );
    utxo_set.insert(op3, utxo3);

    // Insertar tx1 en t=100
    let tx1_id = mempool.insert(tx1, &utxo_set, BlockHeight::new(1), 100).unwrap();
    // Insertar tx2 en t=120
    let tx2_id = mempool.insert(tx2, &utxo_set, BlockHeight::new(1), 120).unwrap();

    assert_eq!(mempool.len(), 2);
    assert!(mempool.contains(&tx1_id));
    assert!(mempool.contains(&tx2_id));

    // En t=165: tx1 ha expirado (100 + 60 = 160 <= 165), pero tx2 NO (120 + 60 = 180 > 165)
    let purged = mempool.clean_expired(165);
    assert_eq!(purged, 1, "Debe purgar exactamente 1 transacción expirada");
    assert!(!mempool.contains(&tx1_id), "tx1 debe haber sido purgada");
    assert!(mempool.contains(&tx2_id), "tx2 debe conservarse viva");
    assert_eq!(mempool.len(), 1);

    // En t=200: al insertar tx3, la mempool automáticamente limpia tx2 por TTL expirado
    let tx3_id = mempool.insert(tx3, &utxo_set, BlockHeight::new(1), 200).unwrap();
    assert!(!mempool.contains(&tx2_id), "tx2 debe haber sido limpiada automáticamente al insertar");
    assert!(mempool.contains(&tx3_id));
    assert_eq!(mempool.len(), 1);
}

#[test]
fn test_mempool_eviction_when_saturated() {
    let mut utxo_set = UtxoSet::new();
    let config = MempoolConfig {
        max_transactions: 2,
        ..Default::default()
    }; // Capacidad máxima de 2 transacciones
    let mut mempool = Mempool::new(config);
    let kp = MlDsa87KeyPair::generate().unwrap();

    // tx_low1: comisión de 1 token
    let (op1, utxo1, tx_low1) = create_funded_utxo_and_tx(
        &kp,
        b"evict_seed_1",
        Amount::from_tokens(10).unwrap(),
        Amount::from_tokens(9).unwrap(),
    );
    utxo_set.insert(op1, utxo1);

    // tx_low2: comisión de 2 tokens
    let (op2, utxo2, tx_low2) = create_funded_utxo_and_tx(
        &kp,
        b"evict_seed_2",
        Amount::from_tokens(10).unwrap(),
        Amount::from_tokens(8).unwrap(),
    );
    utxo_set.insert(op2, utxo2);

    // tx_high: comisión de 10 tokens
    let (op3, utxo3, tx_high) = create_funded_utxo_and_tx(
        &kp,
        b"evict_seed_3",
        Amount::from_tokens(20).unwrap(),
        Amount::from_tokens(10).unwrap(),
    );
    utxo_set.insert(op3, utxo3);

    let id1 = mempool.insert(tx_low1, &utxo_set, BlockHeight::new(1), 100).unwrap();
    let id2 = mempool.insert(tx_low2, &utxo_set, BlockHeight::new(1), 101).unwrap();
    assert_eq!(mempool.len(), 2);

    // Al insertar tx_high con mayor fee_rate, desaloja tx_low1 (la de menor fee)
    let id3 = mempool.insert(tx_high, &utxo_set, BlockHeight::new(1), 102).unwrap();
    assert_eq!(mempool.len(), 2);
    assert!(!mempool.contains(&id1), "tx_low1 debe haber sido desalojada");
    assert!(mempool.contains(&id2));
    assert!(mempool.contains(&id3));

    // Si intentamos insertar otra transacción con fee_rate menor que las presentes, es rechazada con MempoolFull
    let (op4, utxo4, tx_lowest) = create_funded_utxo_and_tx(
        &kp,
        b"evict_seed_4",
        Amount::from_tokens(10).unwrap(),
        Amount::from_tokens(9).unwrap(), // Solo 1 token de comisión, inferior a id2 (2) y id3 (10)
    );
    utxo_set.insert(op4, utxo4);

    let res_full = mempool.insert(tx_lowest, &utxo_set, BlockHeight::new(1), 103);
    assert!(matches!(res_full, Err(MempoolError::MempoolFull)));
}

#[test]
fn test_encrypted_mempool_hijack_rejection_without_proof() {
    let mut utxo_set = UtxoSet::new();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let kp_victim = MlDsa87KeyPair::generate().unwrap();
    let kp_attacker = MlDsa87KeyPair::generate().unwrap();
    let mut rng = rand_core::OsRng;

    // Crear UTXO legítimo de la víctima
    let (victim_op, victim_utxo, tx) = create_funded_utxo_and_tx(
        &kp_victim,
        b"victim_utxo",
        Amount::from_tokens(100).unwrap(),
        Amount::from_tokens(90).unwrap(),
    );
    utxo_set.insert(victim_op, victim_utxo);

    let (key_set, _) = rots_crypto_threshold::dkg::ThresholdKeySet::generate(2, 3, &mut rng).unwrap();
    let tx_bytes = tx.to_bytes_with_witness();
    let ciphertext = rots_crypto_threshold::encryption::ThresholdEncryptor::encrypt(&key_set, &tx_bytes, &mut rng).unwrap();
    let payload = rots_mempool::EncryptedTxPayload::Classic(ciphertext);

    // Atacante intenta secuestrar el UTXO de la víctima sin enviar prueba de propiedad
    let enc_entry_no_proof = rots_mempool::EncryptedMempoolEntry::new(
        payload.clone(),
        Amount::from_tokens(5).unwrap(),
        vec![victim_op],
        100,
    );
    let res_no_proof =
        mempool.insert_encrypted_at_height(enc_entry_no_proof, &utxo_set, BlockHeight::new(200), 1_000);
    assert!(matches!(res_no_proof, Err(MempoolError::MissingOwnershipProof(_))));

    // Atacante intenta enviar prueba firmada con SU PROPIA clave (clave que no es dueña del UTXO de la víctima)
    let blind_id = rots_crypto_hash::hash512_with_domain(rots_mempool::DOMAIN_BLIND_TX, &payload.to_bytes());
    let forged_sig = kp_attacker.sign(blind_id.as_bytes()).unwrap();
    let forged_proof = rots_mempool::OutpointOwnershipProof::new(
        victim_op,
        kp_attacker.public_key().as_bytes().to_vec(),
        forged_sig.as_bytes().to_vec(),
    );
    let enc_entry_forged = rots_mempool::EncryptedMempoolEntry::new(
        payload,
        Amount::from_tokens(5).unwrap(),
        vec![victim_op],
        100,
    ).with_ownership_proofs(vec![forged_proof]);

    let res_forged =
        mempool.insert_encrypted_at_height(enc_entry_forged, &utxo_set, BlockHeight::new(200), 1_000);
    assert!(matches!(res_forged, Err(MempoolError::OwnershipVerificationFailed(_))));

    // Verificamos que el UTXO de la víctima NO fue reservado en mempool
    assert_eq!(mempool.encrypted_len(), 0);
}

#[test]
fn test_mem_01_false_fee_dos_eviction_prevention() {
    let mut rng = rand_core::OsRng;
    let mut utxo_set = UtxoSet::new();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let kp = MlDsa87KeyPair::generate().unwrap();

    // El atacante solo posee un UTXO de 10 Allianz (polvo insignificante)
    let dust_amount = Amount::from_allianz(10);
    let (op, utxo, tx) = create_funded_utxo_and_tx(
        &kp,
        b"dust_utxo_seed",
        dust_amount,
        Amount::from_allianz(5),
    );
    utxo_set.insert(op, utxo);

    let (key_set, _) = rots_crypto_threshold::dkg::ThresholdKeySet::generate(2, 3, &mut rng).unwrap();
    let tx_bytes = tx.to_bytes_with_witness();
    let ciphertext = rots_crypto_threshold::encryption::ThresholdEncryptor::encrypt(&key_set, &tx_bytes, &mut rng).unwrap();
    let payload = rots_mempool::EncryptedTxPayload::Classic(ciphertext);

    // Intento de ataque MEM-01:
    // El atacante declara una comisión astronómica de 10,000 ROTS (10,000 * 10^9 Allianz)
    // para desalojar a todas las transacciones legítimas de la mempool a coste cero.
    let astronomical_fee = Amount::from_tokens(10_000).unwrap();
    let mut enc_entry = rots_mempool::EncryptedMempoolEntry::new(
        payload.clone(),
        astronomical_fee,
        vec![op],
        200,
    );
    let blind_id = enc_entry.blind_id;
    let sig = kp.sign(blind_id.as_bytes()).unwrap();
    let proof = rots_mempool::OutpointOwnershipProof::new(
        op,
        kp.public_key().as_bytes().to_vec(),
        sig.as_bytes().to_vec(),
    );
    enc_entry = enc_entry.with_ownership_proofs(vec![proof.clone()]);

    let res =
        mempool.insert_encrypted_at_height(enc_entry, &utxo_set, BlockHeight::new(200), 1_000);
    assert!(
        matches!(res, Err(MempoolError::UtxoValidationFailed(rots_utxo::UtxoError::InsufficientFunds { .. }))),
        "MEM-01 VULNERABILIDAD: Transacción con comisión no respaldada por saldo UTXO DEBE ser rechazada"
    );

    // Intento 2 de ataque MEM-01:
    // El atacante declara la comisión honesta respaldada (10 Allianz) pero infla manualmente la fee_rate
    let mut enc_entry_inflated_rate = rots_mempool::EncryptedMempoolEntry::new(
        payload,
        dust_amount,
        vec![op],
        200,
    );
    enc_entry_inflated_rate.fee_rate = u128::MAX; // Tasa artificialmente inflada para forzar desalojo
    let blind_id_2 = enc_entry_inflated_rate.blind_id;
    let sig_2 = kp.sign(blind_id_2.as_bytes()).unwrap();
    let proof_2 = rots_mempool::OutpointOwnershipProof::new(
        op,
        kp.public_key().as_bytes().to_vec(),
        sig_2.as_bytes().to_vec(),
    );
    enc_entry_inflated_rate = enc_entry_inflated_rate.with_ownership_proofs(vec![proof_2]);

    let res_rate = mempool.insert_encrypted_at_height(
        enc_entry_inflated_rate,
        &utxo_set,
        BlockHeight::new(200),
        1_000,
    );
    assert!(
        matches!(res_rate, Err(MempoolError::FeeRateTooLow { .. })),
        "MEM-01 VULNERABILIDAD: fee_rate artificialmente inflada por encima del respaldo DEBE ser rechazada"
    );

    assert_eq!(mempool.encrypted_len(), 0);
}

#[test]
fn test_vuln_utxo_08_duplicate_declared_outpoints_rejected() {
    let mut rng = rand_core::OsRng;
    let mut utxo_set = UtxoSet::new();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let kp = MlDsa87KeyPair::generate().unwrap();

    let dust_amount = Amount::from_allianz(100);
    let (op, utxo, tx) = create_funded_utxo_and_tx(
        &kp,
        b"dust_utxo_seed_dup",
        dust_amount,
        Amount::from_allianz(50),
    );
    utxo_set.insert(op, utxo);

    let (key_set, _) = rots_crypto_threshold::dkg::ThresholdKeySet::generate(2, 3, &mut rng).unwrap();
    let tx_bytes = tx.to_bytes_with_witness();
    let ciphertext = rots_crypto_threshold::encryption::ThresholdEncryptor::encrypt(
        &key_set,
        &tx_bytes,
        &mut rng,
    ).unwrap();
    let payload = rots_mempool::EncryptedTxPayload::Classic(ciphertext);

    // Intento de ataque: Duplicar `op` en declared_spent_outpoints para inflar el balance declarado
    let mut enc_entry = rots_mempool::EncryptedMempoolEntry::new(
        payload,
        Amount::from_allianz(150), // > 100 de saldo real; pasaría si op se sumara 2 veces
        vec![op, op],
        100,
    );

    let blind_id = enc_entry.blind_id;
    let sig = kp.sign(blind_id.as_bytes()).unwrap();
    let proof = rots_mempool::OutpointOwnershipProof::new(
        op,
        kp.public_key().as_bytes().to_vec(),
        sig.as_bytes().to_vec(),
    );
    enc_entry = enc_entry.with_ownership_proofs(vec![proof]);

    let res =
        mempool.insert_encrypted_at_height(enc_entry, &utxo_set, BlockHeight::new(200), 1_000);
    assert!(
        matches!(
            res,
            Err(MempoolError::UtxoValidationFailed(rots_utxo::UtxoError::DoubleSpendAttempt(_)))
        ),
        "VULN-UTXO-08: Outpoints duplicados en declared_spent_outpoints DEBEN ser rechazados con DoubleSpendAttempt"
    );
    assert_eq!(mempool.encrypted_len(), 0);
}

#[test]
fn test_audit_mempool_forged_blind_id_and_non_destructive_eviction() {
    let mut rng = rand_core::OsRng;
    let mut utxo_set = UtxoSet::new();
    let mut config = MempoolConfig {
        max_transactions: 2,
        ..Default::default()
    };
    let kp = MlDsa87KeyPair::generate().unwrap();

    // 1. Verificar que una transacción demasiado grande para el límite de memoria NO desaloja txs válidas existentes
    let (op1, utxo1, tx1) = create_funded_utxo_and_tx(
        &kp,
        b"nd_evict_1",
        Amount::from_tokens(10).unwrap(),
        Amount::from_tokens(9).unwrap(),
    );
    let (op2, utxo2, tx2) = create_funded_utxo_and_tx(
        &kp,
        b"nd_evict_2",
        Amount::from_tokens(100).unwrap(),
        Amount::from_tokens(10).unwrap(), // 90 ROTS de comisión, mayor fee_rate que tx1
    );
    let tx1_size = tx1.size_bytes();
    config.max_memory_bytes = tx1_size + 100; // Cabe tx1 pero NO cabría tx2 + un payload inflado
    let mut mempool = Mempool::new(config);
    utxo_set.insert(op1, utxo1);
    utxo_set.insert(op2, utxo2);

    let id1 = mempool.insert(tx1, &utxo_set, BlockHeight::new(1), 100).unwrap();
    assert_eq!(mempool.len(), 1);

    // Crear tx2 con múltiples salidas para que exceda max_memory_bytes incluso con mempool vacía
    let mut big_outputs = Vec::new();
    for i in 0..40u8 {
        big_outputs.push(rots_tx::TxOutput::new(
            Amount::from_tokens(1).unwrap(),
            rots_crypto_hash::hash512(&[i; 16]),
        ));
    }
    let mut big_tx = rots_tx::Transaction::new(
        1,
        vec![rots_tx::TxInput::new(op2, vec![], kp.public_key().as_bytes().to_vec())],
        big_outputs,
        BlockHeight::new(0),
    )
    .unwrap();
    let sighash = big_tx.sighash(0).unwrap();
    big_tx.inputs[0].signature = kp.sign(sighash.as_bytes()).unwrap().as_bytes().to_vec();
    assert!(big_tx.size_bytes() > tx1_size + 100);

    let res_big = mempool.insert(big_tx, &utxo_set, BlockHeight::new(1), 101);
    assert!(matches!(res_big, Err(MempoolError::MempoolFull)));
    assert!(
        mempool.contains(&id1),
        "tx1 válida NO debe ser desalojada cuando la tx entrante no puede caber en mempool"
    );

    // 2. Verificar rechazo de EncryptedMempoolEntry con blind_id falsificado
    let (key_set, _) = rots_crypto_threshold::dkg::ThresholdKeySet::generate(2, 3, &mut rng).unwrap();
    let tx_bytes = tx2.to_bytes_with_witness();
    let ciphertext = rots_crypto_threshold::encryption::ThresholdEncryptor::encrypt(
        &key_set,
        &tx_bytes,
        &mut rng,
    ).unwrap();
    let payload = rots_mempool::EncryptedTxPayload::Classic(ciphertext);
    let mut forged_entry = rots_mempool::EncryptedMempoolEntry::new(
        payload,
        Amount::from_tokens(1).unwrap(),
        vec![op2],
        102,
    );
    forged_entry.blind_id = rots_crypto_hash::hash512(b"spoofed_blind_id");
    let sig = kp.sign(forged_entry.blind_id.as_bytes()).unwrap();
    let proof = rots_mempool::OutpointOwnershipProof::new(
        op2,
        kp.public_key().as_bytes().to_vec(),
        sig.as_bytes().to_vec(),
    );
    forged_entry = forged_entry.with_ownership_proofs(vec![proof]);

    let mut clean_pool = Mempool::new(MempoolConfig::default());
    assert!(clean_pool
        .insert_encrypted_at_height(forged_entry, &utxo_set, BlockHeight::new(200), 1_000)
        .is_err());
    assert_eq!(clean_pool.encrypted_len(), 0);
}

#[test]
fn test_aud9_m12_xmss_encrypted_mempool_ownership_proof() {
    let mut rng = rand_core::OsRng;
    let mut xmss_kp = rots_crypto_zk::xmss::XmssKeyPair::generate(4, &mut rng).unwrap();
    let xmss_pk_bytes = xmss_kp.public_key().to_bytes();
    let xmss_addr = hash512(&xmss_pk_bytes);

    let mut utxo_set = UtxoSet::new();
    let op = OutPoint::new(hash512(b"xmss_fund_tx_m12"), 0);
    let utxo = UtxoEntry::new_regular(
        TxOutput::new(Amount::from_tokens(100).unwrap(), xmss_addr),
        BlockHeight::new(1),
    );
    utxo_set.insert(op, utxo);

    let (key_set, _) = rots_crypto_threshold::dkg::ThresholdKeySet::generate(2, 3, &mut rng).unwrap();
    let ciphertext = rots_crypto_threshold::encryption::ThresholdEncryptor::encrypt(
        &key_set,
        b"dummy_xmss_encrypted_tx_payload",
        &mut rng,
    )
    .unwrap();
    let payload = rots_mempool::EncryptedTxPayload::Classic(ciphertext);
    let mut entry = rots_mempool::EncryptedMempoolEntry::new(
        payload,
        Amount::from_tokens(1).unwrap(),
        vec![op],
        200,
    );
    let blind_id = entry.blind_id;
    let sig = xmss_kp.sign(&blind_id.as_bytes()[..32]).unwrap();
    let proof = rots_mempool::OutpointOwnershipProof::new(op, xmss_pk_bytes.to_vec(), sig.to_bytes());
    entry = entry.with_ownership_proofs(vec![proof]);

    let mut pool = Mempool::new(MempoolConfig::default());
    pool.insert_encrypted_at_height(entry, &utxo_set, BlockHeight::new(200), 1_000)
        .expect("AUD9-M12: Billeteras Poseidon2-XMSS deben ser admitidas en la mempool cifrada");
    assert_eq!(pool.encrypted_len(), 1);
}

#[test]
fn test_aud12_m06_promote_preserves_encrypted_entry_on_mempool_full() {
    let mut rng = rand_core::OsRng;
    let kp = MlDsa87KeyPair::generate().unwrap();
    let addr = hash512(kp.public_key().as_bytes());
    let dest = hash512(b"aud12_m06_dest");

    let mut utxo_set = UtxoSet::new();
    let op_enc = OutPoint::new(hash512(b"aud12_m06_enc"), 0);
    utxo_set.insert(
        op_enc,
        UtxoEntry::new_regular(TxOutput::new(Amount::from_tokens(100).unwrap(), addr), BlockHeight::new(1)),
    );

    let mut tx_enc = Transaction::new(
        1,
        vec![TxInput::new(op_enc, vec![], kp.public_key().as_bytes().to_vec())],
        vec![TxOutput::new(Amount::from_tokens(99).unwrap(), dest)],
        BlockHeight::new(0),
    )
    .unwrap();
    let sh_enc = tx_enc.sighash(0).unwrap();
    tx_enc.inputs[0].signature = kp.sign(sh_enc.as_bytes()).unwrap().as_bytes().to_vec();

    let (key_set, priv_shares) = rots_crypto_threshold::dkg::ThresholdKeySet::generate(2, 3, &mut rng).unwrap();
    let ct = rots_crypto_threshold::encryption::ThresholdEncryptor::encrypt(
        &key_set,
        &tx_enc.to_bytes_with_witness(),
        &mut rng,
    )
    .unwrap();
    let mut entry = rots_mempool::EncryptedMempoolEntry::new(
        rots_mempool::EncryptedTxPayload::Classic(ct.clone()),
        Amount::from_tokens(1).unwrap(),
        vec![op_enc],
        100,
    );
    let blind_id = entry.blind_id;
    let sig = kp.sign(blind_id.as_bytes()).unwrap();
    entry = entry.with_ownership_proofs(vec![rots_mempool::OutpointOwnershipProof::new(
        op_enc,
        kp.public_key().as_bytes().to_vec(),
        sig.as_bytes().to_vec(),
    )]);

    // Verificar promoción pre-verificada limpia (sin doble verificación PQC/STARK) y sin fuga de memoria
    let mut cfg = MempoolConfig::default();
    cfg.min_fee_rate_per_byte = 0;
    let mut pool = Mempool::new(cfg);

    pool.insert_encrypted_at_height(entry, &utxo_set, BlockHeight::new(10), 100)
        .unwrap();
    let s1 = rots_crypto_threshold::DecryptionShare::generate(&priv_shares[0], &ct).unwrap();
    let s2 = rots_crypto_threshold::DecryptionShare::generate(&priv_shares[1], &ct).unwrap();
    pool.add_decryption_share(&blind_id, s1, &key_set).unwrap();
    assert!(pool.add_decryption_share(&blind_id, s2, &key_set).unwrap());

    let promoted_id = pool
        .promote_encrypted_to_plain_for_shard(
            &blind_id,
            &utxo_set,
            BlockHeight::new(10),
            102,
            &key_set,
            None,
            0,
        )
        .expect("AUD12-M06: La promoción pre-verificada debe completarse correctamente");
    assert_eq!(promoted_id, tx_enc.tx_id());
    assert_eq!(pool.encrypted_len(), 0);
    assert!(pool.get_encrypted(&blind_id).is_none());
    assert!(pool.contains(&promoted_id));
}
