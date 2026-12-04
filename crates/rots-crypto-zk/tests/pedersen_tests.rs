use rand_core::OsRng;
use rots_crypto_zk::{PedersenCommitment, PqcDualBindingCommitment, Scalar};

#[test]
fn test_pqc_hash_commitment_binding_and_opening() {
    let mut rng = OsRng;
    let r = Scalar::random(&mut rng);
    let val = 1_000_000_000_000_000_000u128;

    let comm = PedersenCommitment::commit(val, &r);
    assert!(comm.verify_opening(val, &r));
    assert!(!comm.verify_opening(val + 1, &r));

    let bytes = comm.to_bytes();
    let decoded = PedersenCommitment::from_bytes(&bytes).unwrap();
    assert_eq!(comm, decoded);

    let dual = PqcDualBindingCommitment::commit(val, &r);
    assert!(dual.verify_opening(val, &r));
    assert!(!dual.verify_opening(val + 1, &r));
}
