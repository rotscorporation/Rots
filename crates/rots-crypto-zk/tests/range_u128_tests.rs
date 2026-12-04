use rand_core::OsRng;
use rots_crypto_zk::{PedersenCommitment, RangeProof, Scalar};

#[test]
fn test_range_proof_u128_100m_rots_18_decimals() {
    let value: u128 = 100_000_000u128 * 1_000_000_000_000_000_000u128;
    let blinding = Scalar::random(&mut OsRng);
    let commitment = PedersenCommitment::commit(value, &blinding);

    let proof = RangeProof::prove_u128(value, &blinding, &mut OsRng)
        .expect("Debe generar prueba STARK 128-bit para 100M ROTS");
    assert_eq!(proof.num_bits, 128);
    assert!(proof.verify(&commitment).is_ok());

    let encoded = proof.to_bytes();
    let decoded = RangeProof::from_bytes(&encoded).expect("Deserialización STARK 128-bit válida");
    assert!(decoded.verify(&commitment).is_ok());

    let wrong_comm = PedersenCommitment::commit(value + 1, &blinding);
    assert!(decoded.verify(&wrong_comm).is_err());
}

#[test]
fn test_range_proof_parallel_batch_verify() {
    let mut items = Vec::new();
    for i in 0..6u128 {
        let val = (1_000_000_000_000_000_000u128 * (i + 1)) * 50;
        let r = Scalar::random(&mut OsRng);
        let comm = PedersenCommitment::commit(val, &r);
        let proof = RangeProof::prove_u128(val, &r, &mut OsRng).unwrap();
        items.push((proof, comm));
    }
    let refs: Vec<(&RangeProof, &PedersenCommitment)> =
        items.iter().map(|(p, c)| (p, c)).collect();
    assert!(RangeProof::batch_verify(&refs).is_ok());
}
