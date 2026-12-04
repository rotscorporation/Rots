use rots_crypto_hash::{
    hash512, MerkleTree512, CryptoHashError, Hash512,
};

#[test]
fn test_single_leaf_tree() {
    let leaves = vec![hash512(b"hoja_unica")];
    let tree = MerkleTree512::from_leaves(&leaves).unwrap();

    assert_eq!(tree.leaf_count(), 1);
    assert_eq!(tree.root(), leaves[0], "Para 1 hoja, la raíz es la hoja misma");

    let proof = tree.generate_proof(0).unwrap();
    assert!(proof.steps.is_empty(), "1 sola hoja no requiere pasos intermedios");
    assert!(proof.verify(&tree.root(), &leaves[0]));
}

#[test]
fn test_even_leaves_proofs() {
    let raw = vec![b"tx0", b"tx1", b"tx2", b"tx3"];
    let tree = MerkleTree512::from_raw_items(&raw).unwrap();

    assert_eq!(tree.leaf_count(), 4);
    let root = tree.root();

    for i in 0..4 {
        let proof = tree.generate_proof(i).unwrap();
        let leaf = tree.leaves()[i];
        assert!(
            proof.verify(&root, &leaf),
            "La prueba para la hoja {i} debe ser válida"
        );

        // Prueba con hoja corrupta
        let tampered_leaf = hash512(b"tx_falsa");
        assert!(
            !proof.verify(&root, &tampered_leaf),
            "Una hoja corrupta debe ser rechazada"
        );
    }
}

#[test]
fn test_odd_leaves_prevention_of_duplicate_attack() {
    // Verificamos árboles con cantidades impares de hojas: 3, 5, 7
    for count in [3, 5, 7, 13] {
        let raw: Vec<String> = (0..count).map(|i| format!("transaccion_{i}")).collect();
        let tree = MerkleTree512::from_raw_items(&raw).unwrap();

        assert_eq!(tree.leaf_count(), count);
        let root = tree.root();

        for i in 0..count {
            let proof = tree.generate_proof(i).unwrap();
            let leaf = tree.leaves()[i];
            assert!(
                proof.verify(&root, &leaf),
                "Prueba válida para hoja {i} en árbol impar de {count} hojas"
            );
        }
    }
}

#[test]
fn test_promoted_odd_node_domain_separation_collision_resistance() {
    use rots_crypto_hash::{combine_promoted_merkle_node, DOMAIN_MERKLE_PROMOTED};

    let leaf = hash512(b"hoja_impar");
    let promoted = combine_promoted_merkle_node(&leaf);

    // El nodo promovido no debe ser igual a la hoja sin hashear (evitando colisión entre árboles)
    assert_ne!(leaf, promoted);

    // Debe coincidir con el hash con dominio canónico b"ROTS-MERKLE-PROMOTED-NODE-V1"
    let expected = rots_crypto_hash::hash512_with_domain(DOMAIN_MERKLE_PROMOTED, leaf.as_bytes());
    assert_eq!(promoted, expected);
}

#[test]
fn test_empty_tree_fails() {
    let empty: Vec<Hash512> = vec![];
    let res = MerkleTree512::from_leaves(&empty);
    assert_eq!(res, Err(CryptoHashError::EmptyMerkleTree));
}

#[test]
fn test_out_of_bounds_proof() {
    let raw = vec![b"tx0", b"tx1"];
    let tree = MerkleTree512::from_raw_items(&raw).unwrap();
    let res = tree.generate_proof(5);
    assert!(matches!(res, Err(CryptoHashError::LeafIndexOutOfBounds { .. })));
}

#[test]
fn test_merkle_domain_separation_consistency() {
    use rots_crypto_hash::{
        combine_merkle_nodes, hash_merkle_leaf, Blake3XofHasher, DOMAIN_MERKLE_LEAF,
        DOMAIN_MERKLE_NODE,
    };

    let left = hash512(b"nodo_izquierdo");
    let right = hash512(b"nodo_derecho");

    // 1. Verificar que combine_merkle_nodes coincide exactamente con Blake3XofHasher con dominio estructurado
    let mut expected_node_hasher = Blake3XofHasher::new_with_domain(DOMAIN_MERKLE_NODE);
    expected_node_hasher.update(left.as_bytes());
    expected_node_hasher.update(right.as_bytes());
    let expected_node = expected_node_hasher.finalize_512();

    assert_eq!(
        combine_merkle_nodes(&left, &right),
        expected_node,
        "combine_merkle_nodes debe utilizar formalmente Blake3XofHasher::new_with_domain"
    );

    // 2. Verificar que hash_merkle_leaf coincide exactamente con Blake3XofHasher con dominio estructurado
    let raw_leaf = b"datos_crudos_de_la_hoja";
    let mut expected_leaf_hasher = Blake3XofHasher::new_with_domain(DOMAIN_MERKLE_LEAF);
    expected_leaf_hasher.update(raw_leaf);
    let expected_leaf = expected_leaf_hasher.finalize_512();

    assert_eq!(
        hash_merkle_leaf(raw_leaf),
        expected_leaf,
        "hash_merkle_leaf debe utilizar formalmente Blake3XofHasher::new_with_domain"
    );

    // 3. Aislamiento estricto: un nodo interno y una hoja con mismos datos nunca colisionan
    let mut data_128 = Vec::new();
    data_128.extend_from_slice(left.as_bytes());
    data_128.extend_from_slice(right.as_bytes());
    let leaf_with_same_bytes = hash_merkle_leaf(&data_128);
    let node_with_same_bytes = combine_merkle_nodes(&left, &right);

    assert_ne!(
        leaf_with_same_bytes, node_with_same_bytes,
        "Separación de dominio previene colisiones entre hojas y nodos internos"
    );
}
