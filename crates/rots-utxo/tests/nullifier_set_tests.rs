//! Pruebas para NullifierSet y verificación de insumos confidenciales post-cuánticos.

use rots_crypto_hash::hash512;
use rots_crypto_pqc::mldsa::MlDsa87KeyPair;
use rots_crypto_zk::{CommitmentTree, PqcNullifier};
use rots_tx::{Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{NullifierSet, TxVerifier, UtxoError};

#[test]
fn test_nullifier_set_double_spend_prevention() {
    let mut nullifier_set = NullifierSet::new();
    assert!(nullifier_set.is_empty());
    assert_eq!(nullifier_set.len(), 0);

    let n1 = PqcNullifier::from_bytes([1u8; 64]);
    let n2 = PqcNullifier::from_bytes([2u8; 64]);

    assert!(!nullifier_set.is_spent(&n1));

    // Primer gasto debe ser exitoso
    nullifier_set.mark_spent(n1).expect("Error al marcar como gastado");
    assert!(nullifier_set.is_spent(&n1));
    assert_eq!(nullifier_set.len(), 1);

    // Segundo intento con el mismo Nullifier debe ser rechazado como Doble Gasto
    let err = nullifier_set.mark_spent(n1).unwrap_err();
    assert_eq!(err, UtxoError::NullifierAlreadySpent(n1));

    // Nullifier diferente puede gastarse
    nullifier_set.mark_spent(n2).unwrap();
    assert_eq!(nullifier_set.len(), 2);

    // Cálculo de raíz determinista
    let root = nullifier_set.compute_root();
    assert!(!root.is_zero());
    assert_eq!(root, nullifier_set.compute_root());

    // Rollback
    assert!(nullifier_set.unmark_spent(&n1));
    assert!(!nullifier_set.is_spent(&n1));
    assert_eq!(nullifier_set.len(), 1);
}

#[test]
fn test_verify_pqc_confidential_input_lifecycle() {
    let mut tree = CommitmentTree::new();
    let mut nullifier_set = NullifierSet::new();

    // 1. Insertamos un compromiso en el acumulador
    let c = hash512(b"sample_commitment");
    tree.append(c).unwrap();
    let anchor_root = tree.root();
    let merkle_branch = tree.prove_membership(0).unwrap();

    // 2. Claves post-cuánticas del firmante (ML-DSA-87)
    let keypair = MlDsa87KeyPair::generate().unwrap();
    let pk_bytes = keypair.public_key().as_bytes().to_vec();

    let nullifier = PqcNullifier::from_bytes([88u8; 64]);

    // 3. Crear entrada sin firma aún
    let input = TxInput::new_pqc_confidential(
        anchor_root,
        nullifier,
        merkle_branch.clone(),
        Vec::new(),
        pk_bytes.clone(),
    );

    let output = TxOutput::new(Amount::from_allianz(100), hash512(b"recipient"));

    let mut tx = Transaction::new(1, vec![input], vec![output], BlockHeight::new(0)).unwrap();

    // 4. Firmar el sighash
    let sighash = tx.sighash(0).unwrap();
    let signature = keypair.sign(sighash.as_bytes()).unwrap();
    tx.inputs[0].signature = signature.as_bytes().to_vec();

    // 5. Verificación debe ser exitosa para el propietario legítimo
    let mut spent_leaves = std::collections::HashSet::new();
    let owner = hash512(&pk_bytes);
    TxVerifier::verify_pqc_confidential_input(&tx, 0, &tx.inputs[0], &tree, &nullifier_set, &spent_leaves, owner)
        .expect("Verificación de entrada confidencial PQC debe pasar");

    // 5b. C-01: Un atacante con distinta clave pública NO puede gastar una hoja ajena
    let wrong_owner = hash512(b"other_owner");
    assert_eq!(
        TxVerifier::verify_pqc_confidential_input(&tx, 0, &tx.inputs[0], &tree, &nullifier_set, &spent_leaves, wrong_owner),
        Err(UtxoError::PublicKeyHashMismatch)
    );

    // 6. Marcar el nullifier como gastado
    nullifier_set.mark_spent(nullifier).unwrap();

    // 7. Intentar verificar de nuevo debe fallar por doble gasto
    let err = TxVerifier::verify_pqc_confidential_input(&tx, 0, &tx.inputs[0], &tree, &nullifier_set, &spent_leaves, owner)
        .unwrap_err();
    assert_eq!(err, UtxoError::NullifierAlreadySpent(nullifier));

    // 8. Marcar la hoja como gastada y verificar fallo por hoja gastada
    spent_leaves.insert(0);
    let clean_nullifiers = NullifierSet::new();
    let err_leaf = TxVerifier::verify_pqc_confidential_input(&tx, 0, &tx.inputs[0], &tree, &clean_nullifiers, &spent_leaves, owner)
        .unwrap_err();
    assert!(format!("{:?}", err_leaf).contains("ya fue gastada"));
}
