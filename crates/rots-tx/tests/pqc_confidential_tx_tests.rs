//! Pruebas para Transacciones Confidenciales Post-Cuánticas (PQC Stealth & Nullifiers).

use rots_crypto_hash::hash512;
use rots_crypto_pqc::kem::{
    compute_pqc_commitment, derive_stealth_amount_cipher_key, derive_stealth_one_time_key,
    derive_stealth_rho, encaps_stealth, encrypt_stealth_payload, PqcKemKeyPair,
};
use rots_crypto_zk::{CommitmentTree, PqcNullifier};
use rots_tx::{Transaction, TxInput, TxOutput};
use rots_types::BlockHeight;

#[test]
fn test_pqc_confidential_transaction_creation_and_sighash() {
    // 1. Destinatario genera su par de claves ML-KEM-1024
    let recipient_keypair = PqcKemKeyPair::generate().unwrap();
    let spend_pk = vec![77u8; 1952]; // Simulación de clave pública ML-DSA-87

    // 2. Remitente encapsula secreto compartido
    let enc_result = encaps_stealth(&recipient_keypair.public_key_bytes()).unwrap();
    let one_time_key = derive_stealth_one_time_key(&enc_result.shared_secret, &spend_pk, 0);
    let rho = derive_stealth_rho(&enc_result.shared_secret, 0);

    let amount: u128 = 5_000_000_000_000; // 5,000 ROTS
    let pqc_commitment = compute_pqc_commitment(amount, &one_time_key, &rho);

    let cipher_key = derive_stealth_amount_cipher_key(&enc_result.shared_secret, 0);
    let encrypted_payload = encrypt_stealth_payload(&cipher_key, amount, &rho, 0);

    // 3. Crear árbol acumulador de compromisos e insertar una salida previa para gastar
    let mut tree = CommitmentTree::new();
    let previous_commitment = hash512(b"prev_confidential_output");
    tree.append(previous_commitment).unwrap();
    let anchor_root = tree.root();
    let merkle_branch = tree.prove_membership(0).unwrap();

    // 4. Calcular Nullifier de la entrada
    let sk_spend = [55u8; 32];
    let prev_rho = [12u8; 32];
    let nullifier = PqcNullifier::compute(&sk_spend, &previous_commitment, &prev_rho);

    // 5. Construir entrada confidencial post-cuántica
    let input = TxInput::new_pqc_confidential(
        anchor_root,
        nullifier,
        merkle_branch,
        vec![1u8; 256], // Firma temporal antes de sighash
        vec![2u8; 64],  // Clave pública autorizada
    );
    assert!(input.is_confidential());

    // 6. Construir salida confidencial post-cuántica
    let output = TxOutput::new_pqc_confidential(
        enc_result.ciphertext.to_vec(),
        pqc_commitment,
        encrypted_payload,
        one_time_key,
    );
    assert!(output.is_pqc_confidential());

    // 7. Crear transacción completa
    let tx = Transaction::new(1, vec![input], vec![output], BlockHeight::new(0))
        .expect("Error al construir transacción confidencial PQC");

    assert!(tx.is_pqc_confidential());
    assert!(!tx.is_coinbase());

    // 8. Cálculo de sighash determinista
    let sighash = tx.sighash(0).expect("Error al calcular sighash");
    assert!(!sighash.is_zero());

    // Modificar el Nullifier debe alterar completamente el sighash (no-maleabilidad)
    let mut modified_inputs = tx.inputs.clone();
    modified_inputs[0].nullifier = Some(PqcNullifier::compute(&[56u8; 32], &previous_commitment, &prev_rho));
    let modified_tx = Transaction::new(1, modified_inputs, tx.outputs.clone(), BlockHeight::new(0)).unwrap();

    let modified_sighash = modified_tx.sighash(0).unwrap();
    assert_ne!(sighash, modified_sighash);
}
