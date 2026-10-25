//! Pruebas unitarias para la conservación homomórfica de saldo sin Look-Ahead ni inflación.

use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;
use rots_crypto_zk::error::ZkError;
use rots_crypto_zk::pedersen::{verify_transaction_balance, ExcessSignature, PedersenCommitment};

#[test]
fn test_confidential_transaction_balance_verification_honest() {
    let mut rng = OsRng;

    // Entradas: 60 tokens + 40 tokens = 100 tokens
    let in_v1 = 60_0000_0000u64;
    let in_r1 = Scalar::random(&mut rng);
    let in_c1 = PedersenCommitment::commit(in_v1, &in_r1);

    let in_v2 = 40_0000_0000u64;
    let in_r2 = Scalar::random(&mut rng);
    let in_c2 = PedersenCommitment::commit(in_v2, &in_r2);

    // Salidas: 70 tokens + 25 tokens = 95 tokens
    let out_v1 = 70_0000_0000u64;
    let out_r1 = Scalar::random(&mut rng);
    let out_c1 = PedersenCommitment::commit(out_v1, &out_r1);

    let out_v2 = 25_0000_0000u64;
    let out_r2 = Scalar::random(&mut rng);
    let out_c2 = PedersenCommitment::commit(out_v2, &out_r2);

    // Comisión pública: 5 tokens (100 = 70 + 25 + 5)
    let fee = 5_0000_0000u64;

    // Exceso neto de cegado: Delta_r = (r_in1 + r_in2) - (r_out1 + r_out2)
    let excess_blinding = (in_r1 + in_r2) - (out_r1 + out_r2);

    let sighash = b"ROTS_TRANSACTION_SIGHASH_TEST_DIGEST_V1";
    let excess_sig = ExcessSignature::sign(&excess_blinding, sighash, &mut rng);

    // Verificación matemática homomórfica del balance
    let result = verify_transaction_balance(
        &[in_c1, in_c2],
        &[out_c1, out_c2],
        fee,
        &excess_sig,
        sighash,
    );

    assert!(result.is_ok(), "El balance honesto debe verificarse exitosamente");
}

#[test]
fn test_inflation_attempt_fails_verification() {
    let mut rng = OsRng;

    // Entradas: 100 tokens
    let in_v = 100_0000_0000u64;
    let in_r = Scalar::random(&mut rng);
    let in_c = PedersenCommitment::commit(in_v, &in_r);

    // Atacante intenta emitir 101 tokens de salida
    let out_v = 101_0000_0000u64;
    let out_r = Scalar::random(&mut rng);
    let out_c = PedersenCommitment::commit(out_v, &out_r);

    let fee = 0u64;
    let excess_blinding = in_r - out_r;

    let sighash = b"INFLATION_ATTACK_SIGHASH";
    let excess_sig = ExcessSignature::sign(&excess_blinding, sighash, &mut rng);

    // La verificación debe fallar porque 1 token residual queda en el generador G
    let result = verify_transaction_balance(&[in_c], &[out_c], fee, &excess_sig, sighash);
    assert!(matches!(result, Err(ZkError::InvalidExcessSignature)));
}

#[test]
fn test_tampered_sighash_fails_verification() {
    let mut rng = OsRng;

    let v = 10u64;
    let in_r = Scalar::random(&mut rng);
    let out_r = Scalar::random(&mut rng);

    let in_c = PedersenCommitment::commit(v, &in_r);
    let out_c = PedersenCommitment::commit(v, &out_r);

    let excess_blinding = in_r - out_r;
    let sighash = b"LEGITIMATE_SIGHASH";
    let excess_sig = ExcessSignature::sign(&excess_blinding, sighash, &mut rng);

    let tampered_sighash = b"MODIFIED_SIGHASH";
    let result = verify_transaction_balance(&[in_c], &[out_c], 0, &excess_sig, tampered_sighash);
    assert!(matches!(result, Err(ZkError::InvalidExcessSignature)));
}

#[test]
fn test_excess_signature_batch_verification() {
    let mut rng = OsRng;

    let r1 = Scalar::random(&mut rng);
    let c1 = PedersenCommitment::commit(0, &r1);
    let sig1 = ExcessSignature::sign(&r1, b"SIGHASH-1", &mut rng);

    let r2 = Scalar::random(&mut rng);
    let c2 = PedersenCommitment::commit(0, &r2);
    let sig2 = ExcessSignature::sign(&r2, b"SIGHASH-2", &mut rng);

    let r3 = Scalar::random(&mut rng);
    let c3 = PedersenCommitment::commit(0, &r3);
    let sig3 = ExcessSignature::sign(&r3, b"SIGHASH-3", &mut rng);

    let sigs = vec![sig1.clone(), sig2.clone(), sig3.clone()];
    let comms = vec![c1, c2, c3];
    let sighashes = vec![b"SIGHASH-1".as_slice(), b"SIGHASH-2".as_slice(), b"SIGHASH-3".as_slice()];

    // Batch honesto
    assert!(ExcessSignature::verify_batch(&sigs, &comms, &sighashes).is_ok());

    // Batch vacío
    assert!(ExcessSignature::verify_batch(&[], &[], &[]).is_ok());

    // Batch con firma alterada
    let bad_sighashes = vec![b"SIGHASH-1".as_slice(), b"SIGHASH-TAMPERED".as_slice(), b"SIGHASH-3".as_slice()];
    assert!(ExcessSignature::verify_batch(&sigs, &comms, &bad_sighashes).is_err());
}
