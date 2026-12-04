//! Pruebas de integración para el Árbol Acumulador Post-Cuántico y Nullifiers BLAKE3.

use rots_crypto_hash::hash512;
use rots_crypto_zk::{CommitmentTree, MerkleBranch, PqcNullifier, ACCUMULATOR_TREE_DEPTH};

#[test]
fn test_commitment_tree_empty_state_and_append() {
    let mut tree = CommitmentTree::new();
    assert_eq!(tree.len(), 0);
    assert!(tree.is_empty());

    let initial_root = tree.root();
    assert!(tree.is_valid_root(&initial_root));

    // Añadimos un primer compromiso
    let c1 = hash512(b"commitment_1");
    let idx1 = tree.append(c1).expect("Error insertando en el árbol");
    assert_eq!(idx1, 0);
    assert_eq!(tree.len(), 1);
    assert!(!tree.is_empty());

    let root_after_1 = tree.root();
    assert_ne!(initial_root, root_after_1);

    // Ambas raíces deben ser válidas en la ventana histórica
    assert!(tree.is_valid_root(&initial_root));
    assert!(tree.is_valid_root(&root_after_1));
}

#[test]
fn test_membership_proof_generation_and_verification() {
    let mut tree = CommitmentTree::new();

    let mut commitments = Vec::new();
    for i in 0..10 {
        let c = hash512(format!("leaf_data_{}", i).as_bytes());
        commitments.push(c);
        tree.append(c).unwrap();
    }

    let current_root = tree.root();

    // Verificamos que cada hoja pueda probar su pertenencia a la raíz
    for (i, c) in commitments.iter().enumerate() {
        let proof = tree.prove_membership(i as u64).expect("Fallo al generar prueba de membresía");
        assert_eq!(proof.leaf_index, i as u64);
        assert_eq!(proof.auth_path.len(), ACCUMULATOR_TREE_DEPTH);

        assert!(
            proof.verify(c, &current_root),
            "La prueba de membresía debe ser matemáticamente válida para la hoja {}",
            i
        );

        // Si intentamos verificar una hoja manipulada, debe fallar
        let fake_leaf = hash512(b"fake_uncommitted_leaf");
        assert!(!proof.verify(&fake_leaf, &current_root));

        // Si verificamos contra una raíz falsa, debe fallar
        let fake_root = hash512(b"fake_state_root");
        assert!(!proof.verify(c, &fake_root));
    }
}

#[test]
fn test_merkle_branch_serialization_roundtrip() {
    let mut tree = CommitmentTree::new();
    let c = hash512(b"leaf_sample");
    tree.append(c).unwrap();

    let branch = tree.prove_membership(0).unwrap();
    let bytes = branch.to_bytes();

    let deserialized = MerkleBranch::from_bytes(&bytes).expect("Error deserializando MerkleBranch");
    assert_eq!(branch, deserialized);
    assert!(deserialized.verify(&c, &tree.root()));
}

#[test]
fn test_merkle_branch_rejects_64bit_alias_malleability() {
    let mut tree = CommitmentTree::new();
    let c = hash512(b"leaf_sample");
    tree.append(c).unwrap();

    let branch = tree.prove_membership(0).unwrap();
    let mut bytes = branch.to_bytes();

    // Intentar manipular el índice en los bits superiores (alias de 64 bits)
    let aliased_index: u64 = 1u64 << 32;
    bytes[0..8].copy_from_slice(&aliased_index.to_le_bytes());

    let err = MerkleBranch::from_bytes(&bytes);
    assert!(err.is_err(), "MerkleBranch::from_bytes debe rechazar leaf_index >= 2^32");

    let err_new = MerkleBranch::new(aliased_index, branch.auth_path);
    assert!(err_new.is_err(), "MerkleBranch::new debe rechazar leaf_index >= 2^32");
}

#[test]
fn test_nullifier_uniqueness_and_determinism() {
    let sk_spend = [99u8; 32];
    let commitment = hash512(b"my_confidential_utxo");
    let rho = [7u8; 32];

    let n1 = PqcNullifier::compute(&sk_spend, &commitment, &rho);
    let n2 = PqcNullifier::compute(&sk_spend, &commitment, &rho);

    // Mismos inputs deben producir exactamente el mismo Nullifier (detección de doble gasto)
    assert_eq!(n1, n2);

    // Clave privada diferente produce Nullifier diferente
    let sk_other = [100u8; 32];
    let n_diff_key = PqcNullifier::compute(&sk_other, &commitment, &rho);
    assert_ne!(n1, n_diff_key);

    // Compromiso diferente produce Nullifier diferente
    let c_other = hash512(b"other_utxo");
    let n_diff_c = PqcNullifier::compute(&sk_spend, &c_other, &rho);
    assert_ne!(n1, n_diff_c);

    // Rho diferente produce Nullifier diferente
    let rho_other = [8u8; 32];
    let n_diff_rho = PqcNullifier::compute(&sk_spend, &commitment, &rho_other);
    assert_ne!(n1, n_diff_rho);
}
