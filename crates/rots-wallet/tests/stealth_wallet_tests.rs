//! Pruebas de integración para la Billetera Stealth Post-Cuántica (PqcStealthWallet).

use rots_crypto_pqc::kem::{
    compute_pqc_commitment, derive_stealth_amount_cipher_key, derive_stealth_one_time_key,
    derive_stealth_rho, encaps_stealth, encrypt_stealth_payload,
};
use rots_tx::TxOutput;
use rots_types::Amount;
use rots_wallet::PqcStealthWallet;

#[test]
fn test_pqc_stealth_wallet_lifecycle_and_output_scanning() {
    // 1. Destinatario genera su billetera stealth post-cuántica
    let bob_wallet = PqcStealthWallet::generate().expect("Error al generar billetera de Bob");
    let bob_address = bob_wallet.stealth_address().expect("Error al derivar dirección stealth");

    // Otra billetera ajena (Alice)
    let alice_wallet = PqcStealthWallet::generate().expect("Error al generar billetera de Alice");

    // 2. Un remitente externo (Charlie) envía fondos a la dirección de Bob
    let enc_result = encaps_stealth(&bob_address.kem_public_key).expect("Fallo al encapsular");
    let one_time_key = derive_stealth_one_time_key(&enc_result.shared_secret, &bob_address.spend_public_key, 0);
    let rho = derive_stealth_rho(&enc_result.shared_secret, 0);

    let amount_atomic: u128 = 250_000_000_000_000; // 250,000 ROTS
    let commitment = compute_pqc_commitment(amount_atomic, &one_time_key, &rho);

    let cipher_key = derive_stealth_amount_cipher_key(&enc_result.shared_secret, 0);
    let encrypted_payload = encrypt_stealth_payload(&cipher_key, amount_atomic, &rho, 0);

    let tx_output = TxOutput::new_pqc_confidential(
        enc_result.ciphertext.to_vec(),
        commitment,
        encrypted_payload,
        one_time_key,
    );

    // 3. Bob escanea la salida: debe detectarla inmediatamente
    let bob_scanned = bob_wallet.scan_output(&tx_output, 0);
    assert!(bob_scanned.is_some(), "Bob debe detectar su salida confidencial");

    let scanned_data = bob_scanned.unwrap();
    assert_eq!(scanned_data.amount, Amount::from_allianz(amount_atomic));
    assert_eq!(scanned_data.rho, *rho);
    assert_eq!(scanned_data.one_time_key, one_time_key);
    assert_eq!(scanned_data.commitment, commitment);

    // 4. Alice escanea la salida de Bob: debe retornar None (no le pertenece)
    let alice_scanned = alice_wallet.scan_output(&tx_output, 0);
    assert!(alice_scanned.is_none(), "Alice no debe poder detectar o descifrar la salida de Bob");

    // 5. Bob genera el Nullifier para gastar la salida
    let nullifier = bob_wallet.create_nullifier(&scanned_data.commitment, &scanned_data.rho);
    assert!(!nullifier.0.is_zero());

    // Nullifier repetido para la misma salida debe ser determinista
    let nullifier_again = bob_wallet.create_nullifier(&scanned_data.commitment, &scanned_data.rho);
    assert_eq!(nullifier, nullifier_again);
}

#[test]
fn test_anonymous_consolidated_ledger_balance_and_nullifier_reconciliation() {
    let wallet = PqcStealthWallet::generate().unwrap();
    let addr = wallet.stealth_address().unwrap();
    let mut ledger = rots_wallet::AnonymousConsolidatedLedger::new();

    assert_eq!(ledger.consolidated_balance(), Amount::ZERO);
    assert_eq!(ledger.unspent_count(), 0);

    // Simulamos 3 pagos entrantes de diferentes remitentes a direcciones stealth de Bob
    let mut scanned_outputs = Vec::new();
    let amounts: [u128; 3] = [
        100_000_000_000_000, // 100 ROTS
        250_000_000_000_000, // 250 ROTS
        150_000_000_000_000, // 150 ROTS
    ];

    for (idx, &amt) in amounts.iter().enumerate() {
        let enc = encaps_stealth(&addr.kem_public_key).unwrap();
        let one_time_key = derive_stealth_one_time_key(&enc.shared_secret, &addr.spend_public_key, idx as u32);
        let rho = derive_stealth_rho(&enc.shared_secret, idx as u32);
        let comm = compute_pqc_commitment(amt, &one_time_key, &rho);
        let cipher_key = derive_stealth_amount_cipher_key(&enc.shared_secret, idx as u32);
        let payload = encrypt_stealth_payload(&cipher_key, amt, &rho, idx as u32);

        let out = TxOutput::new_pqc_confidential(enc.ciphertext.to_vec(), comm, payload, one_time_key);
        let scanned = wallet.scan_output(&out, idx as u32).expect("Debe detectar salida");
        ledger.add_scanned_output_verified(scanned.clone(), &wallet);
        scanned_outputs.push(scanned);
    }

    // Saldo consolidado acumulado en O(1) = 100 + 250 + 150 = 500 ROTS
    let expected_total = Amount::from_allianz(500_000_000_000_000);
    assert_eq!(ledger.consolidated_balance(), expected_total);
    assert_eq!(ledger.unspent_count(), 3);

    // Derivar todos los Nullifiers no gastados para consulta anónima a la red
    let nullifiers = ledger.derive_unspent_nullifiers(&wallet);
    assert_eq!(nullifiers.len(), 3);

    // Supongamos que en la red se detecta que el segundo pago (250 ROTS) fue gastado
    let spent_nullifier = nullifiers[1];
    let removed = ledger.mark_nullifiers_spent(&wallet, &[spent_nullifier]);
    assert_eq!(removed, 1);

    // Saldo restante consolidado: 500 - 250 = 250 ROTS
    let expected_remaining = Amount::from_allianz(250_000_000_000_000);
    assert_eq!(ledger.consolidated_balance(), expected_remaining);
    assert_eq!(ledger.unspent_count(), 2);
}

#[test]
fn test_create_anonymous_consolidation_transaction() {
    let wallet = PqcStealthWallet::generate().unwrap();
    let addr = wallet.stealth_address().unwrap();
    let mut ledger = rots_wallet::AnonymousConsolidatedLedger::new();
    let mut tree = rots_crypto_zk::CommitmentTree::new();

    // Bob recibe 2 salidas pequeñas confidenciales (fragmentadas)
    let amounts: [u128; 2] = [
        300_000_000_000_000, // 300 ROTS
        200_000_000_000_000, // 200 ROTS
    ];

    let mut tree_indices = Vec::new();

    for (idx, &amt) in amounts.iter().enumerate() {
        let enc = encaps_stealth(&addr.kem_public_key).unwrap();
        let one_time_key = derive_stealth_one_time_key(&enc.shared_secret, &addr.spend_public_key, idx as u32);
        let rho = derive_stealth_rho(&enc.shared_secret, idx as u32);
        let comm = compute_pqc_commitment(amt, &one_time_key, &rho);
        let cipher_key = derive_stealth_amount_cipher_key(&enc.shared_secret, idx as u32);
        let payload = encrypt_stealth_payload(&cipher_key, amt, &rho, idx as u32);

        // Insertar compromiso en el árbol acumulador global
        let leaf_idx = tree.append(comm).unwrap();
        tree_indices.push(leaf_idx);

        let out = TxOutput::new_pqc_confidential(enc.ciphertext.to_vec(), comm, payload, one_time_key);
        let scanned = wallet.scan_output(&out, idx as u32).expect("Debe detectar salida");
        ledger.add_scanned_output_verified(scanned, &wallet);
    }

    assert_eq!(ledger.unspent_count(), 2);
    let initial_balance = ledger.consolidated_balance();
    assert_eq!(initial_balance, Amount::from_allianz(500_000_000_000_000));

    // Bob crea una transacción de autoconsolidación anónima:
    // Paga una comisión de 2 ROTS. El saldo consolidado neto debe ser 498 ROTS.
    let fee = Amount::from_allianz(2_000_000_000_000);
    let tx = wallet
        .create_anonymous_consolidation_tx(&mut ledger, &tree, &tree_indices, fee)
        .expect("Error al generar transacción de autoconsolidación");

    // Verificación de la transacción en la red:
    assert!(tx.is_pqc_confidential());
    assert_eq!(tx.inputs.len(), 2, "Debe tener 2 entradas confidenciales (los 2 nullifiers)");
    assert_eq!(tx.outputs.len(), 2, "Debe tener 2 salidas: la consolidada y la comisión explícita");
    assert!(tx.excess_signature.is_some(), "Debe incluir firma de exceso Schnorr");
    assert!(tx.outputs[0].commitment.is_some(), "Salida debe tener compromiso Pedersen vinculante");
    assert!(tx.outputs[0].range_proof.is_some(), "Salida debe tener prueba de rango");

    // Las firmas post-cuánticas de cada entrada no deben estar vacías
    for input in &tx.inputs {
        assert!(input.is_confidential());
        assert!(!input.signature.is_empty(), "La firma ML-DSA-87 debe estar presente");
    }

    // El ledger ahora contiene únicamente 1 salida con el saldo consolidado neto
    assert_eq!(ledger.unspent_count(), 1);
    let expected_net = Amount::from_allianz(498_000_000_000_000);
    assert_eq!(ledger.consolidated_balance(), expected_net);

    // Bob puede escanear inmediatamente la salida de su propia transacción consolidada
    let scanned_consolidated = wallet.scan_output(&tx.outputs[0], 0);
    assert!(scanned_consolidated.is_some(), "Bob debe poder escanear su salida consolidada");
    assert_eq!(scanned_consolidated.unwrap().amount, expected_net);
}

#[test]
fn test_pqc_stealth_wallet_encrypted_persistence_and_non_mutating_build() {
    use rand_core::OsRng;
    use tempfile::tempdir;

    let wallet = PqcStealthWallet::generate().unwrap();
    let orig_addr = wallet.stealth_address().unwrap();

    let dir = tempdir().unwrap();
    let stealth_path = dir.path().join("stealth.swal");
    wallet
        .save_encrypted(&stealth_path, "StealthSecret2026!", &mut OsRng)
        .expect("Persistencia cifrada de billetera stealth");

    // Contraseña incorrecta rechazada
    assert!(matches!(
        PqcStealthWallet::load_encrypted(&stealth_path, "WrongPass"),
        Err(rots_wallet::WalletError::InvalidPassword)
    ));

    // Contraseña correcta restaura idéntica dirección stealth y capacidad de escaneo
    let restored =
        PqcStealthWallet::load_encrypted(&stealth_path, "StealthSecret2026!").unwrap();
    assert_eq!(restored.stealth_address().unwrap(), orig_addr);

    // Verificar que build_anonymous_consolidation_tx NO muta el ledger antes de confirmar
    let mut ledger = rots_wallet::AnonymousConsolidatedLedger::new();
    let mut tree = rots_crypto_zk::CommitmentTree::new();
    let amt: u128 = 100_000_000_000_000;
    let enc = encaps_stealth(&orig_addr.kem_public_key).unwrap();
    let one_time_key =
        derive_stealth_one_time_key(&enc.shared_secret, &orig_addr.spend_public_key, 0);
    let rho = derive_stealth_rho(&enc.shared_secret, 0);
    let comm = compute_pqc_commitment(amt, &one_time_key, &rho);
    let cipher_key = derive_stealth_amount_cipher_key(&enc.shared_secret, 0);
    let payload = encrypt_stealth_payload(&cipher_key, amt, &rho, 0);
    let leaf_idx = tree.append(comm).unwrap();
    let out = TxOutput::new_pqc_confidential(enc.ciphertext.to_vec(), comm, payload, one_time_key);
    let scanned = restored.scan_output(&out, 0).expect("Restored wallet debe escanear");
    ledger.add_scanned_output_verified(scanned, &restored);

    let fee = Amount::from_allianz(1_000_000_000_000);
    let (_tx, spent, new_out) = restored
        .build_anonymous_consolidation_tx(&ledger, &tree, &[leaf_idx], fee)
        .unwrap();
    // Antes de confirmar, el balance local sigue intacto
    assert_eq!(ledger.consolidated_balance(), Amount::from_allianz(amt));
    assert_eq!(ledger.unspent_count(), 1);

    // Al confirmar on-chain, se aplica la transición preservando salidas no incluidas (AUD7-M03)
    let amt_extra: u128 = 25_000_000_000_000;
    let enc2 = encaps_stealth(&orig_addr.kem_public_key).unwrap();
    let otk2 = derive_stealth_one_time_key(&enc2.shared_secret, &orig_addr.spend_public_key, 1);
    let rho2 = derive_stealth_rho(&enc2.shared_secret, 1);
    let comm2 = compute_pqc_commitment(amt_extra, &otk2, &rho2);
    let ck2 = derive_stealth_amount_cipher_key(&enc2.shared_secret, 1);
    let pl2 = encrypt_stealth_payload(&ck2, amt_extra, &rho2, 1);
    let out2 = TxOutput::new_pqc_confidential(enc2.ciphertext.to_vec(), comm2, pl2, otk2);
    let scanned_extra = restored.scan_output(&out2, 1).unwrap();
    ledger.add_scanned_output_verified(scanned_extra, &restored);

    ledger.apply_confirmed_consolidation(&restored, &spent, new_out);
    assert_eq!(
        ledger.consolidated_balance(),
        Amount::from_allianz((amt - fee.as_atomic()) + amt_extra),
        "AUD7-M03: Salida recién escaneada debe preservarse tras apply_confirmed_consolidation"
    );
    assert_eq!(ledger.unspent_count(), 2);
}
