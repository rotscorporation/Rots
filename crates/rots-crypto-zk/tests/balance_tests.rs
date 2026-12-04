use rand_core::OsRng;
use rots_crypto_zk::{verify_transaction_balance, ExcessSignature, PedersenCommitment, Scalar};

#[test]
fn test_stark_balance_conservation_valid_and_tampered() {
    let mut rng = OsRng;
    let r_in1 = Scalar::random(&mut rng);
    let r_in2 = Scalar::random(&mut rng);
    let r_out1 = Scalar::random(&mut rng);
    let r_out2 = Scalar::random(&mut rng);

    let c_in = vec![
        PedersenCommitment::commit(100u128, &r_in1),
        PedersenCommitment::commit(50u128, &r_in2),
    ];
    let c_out = vec![
        PedersenCommitment::commit(120u128, &r_out1),
        PedersenCommitment::commit(25u128, &r_out2),
    ];
    let fee = 5u128;
    let msg = b"sighash_tx_test";

    let sig = ExcessSignature::sign_balance(
        &c_in,
        &c_out,
        fee,
        &[100, 50],
        &[r_in1, r_in2],
        &[120, 25],
        &[r_out1, r_out2],
        msg,
    )
    .expect("Balance exacto");
    assert!(verify_transaction_balance(&c_in, &c_out, fee, &sig, msg).is_ok());

    // Serialización roundtrip
    let bytes = sig.to_bytes();
    let decoded = ExcessSignature::from_bytes(&bytes).unwrap();
    assert!(verify_transaction_balance(&c_in, &c_out, fee, &decoded, msg).is_ok());

    // Mensaje alterado o fee adulterada debe fallar
    assert!(verify_transaction_balance(&c_in, &c_out, fee + 1, &decoded, msg).is_err());
    assert!(verify_transaction_balance(&c_in, &c_out, fee, &decoded, b"wrong").is_err());

    // Desbalance inflacionario rechazado al firmar
    assert!(ExcessSignature::sign_balance(
        &c_in,
        &c_out,
        0,
        &[100, 50],
        &[r_in1, r_in2],
        &[120, 35],
        &[r_out1, r_out2],
        msg,
    )
    .is_err());
}
