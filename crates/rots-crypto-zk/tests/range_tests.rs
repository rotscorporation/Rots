use rand_core::OsRng;
use rots_crypto_zk::{PedersenCommitment, RangeProof, Scalar};

#[test]
fn test_range_proof_stark_64_bits_roundtrip_and_tamper() {
    let mut rng = OsRng;
    for &val in &[0u64, 1, 42, 10_000, u64::MAX] {
        let r = Scalar::random(&mut rng);
        let comm = PedersenCommitment::commit(val, &r);
        let proof = RangeProof::prove(val, &r, 64, &mut rng).unwrap();
        assert!(proof.verify(&comm).is_ok());

        let bytes = proof.to_bytes();
        let decoded = RangeProof::from_bytes(&bytes).unwrap();
        assert!(decoded.verify(&comm).is_ok());

        let bad_comm = PedersenCommitment::commit(val.wrapping_add(1), &r);
        assert!(decoded.verify(&bad_comm).is_err());
    }
}

#[test]
fn test_range_proof_out_of_range_rejected() {
    let mut rng = OsRng;
    let r = Scalar::random(&mut rng);
    assert!(RangeProof::prove(256, &r, 8, &mut rng).is_err());
    assert!(RangeProof::prove(100, &r, 0, &mut rng).is_err());
}
