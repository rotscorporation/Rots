use rots_crypto_zk::stark::{
    prove_air_quotient, verify_air_quotient, GoldilocksField, StarkQcProof,
};
use rots_crypto_hash::hash512;

#[test]
fn test_air_quotient_soundness_rejects_invalid_trace_and_tampering() {
    // 1. Traza booleana válida: todos los valores en {0, 1}
    let mut valid_trace = vec![GoldilocksField::ZERO; 16];
    valid_trace[0] = GoldilocksField::ONE;
    valid_trace[3] = GoldilocksField::ONE;
    valid_trace[7] = GoldilocksField::ONE;

    let mut proof = prove_air_quotient(&valid_trace, 8, 16, |_x, t| {
        t * (t - GoldilocksField::ONE)
    })
    .expect("Traza válida debe generar prueba AIR");

    assert!(verify_air_quotient(&proof, 8, 16, |_x, t| {
        t * (t - GoldilocksField::ONE)
    })
    .is_ok());

    // Serialización roundtrip
    let bytes = proof.to_bytes();
    let decoded = rots_crypto_zk::stark::AirQuotientProof::from_bytes(&bytes).unwrap();
    assert!(verify_air_quotient(&decoded, 8, 16, |_x, t| {
        t * (t - GoldilocksField::ONE)
    })
    .is_ok());

    // Manipular un valor del cociente Q(x) debe fallar la identidad C(x) = Q(x)*Z_H(x)
    proof.openings[0].q_pos = proof.openings[0].q_pos + GoldilocksField::ONE;
    assert!(verify_air_quotient(&proof, 8, 16, |_x, t| {
        t * (t - GoldilocksField::ONE)
    })
    .is_err());

    // 2. Traza inválida (valor 2 rompe b*(b-1)=0): aunque se genere Q(x) sobre el coset,
    // C(x)/Z_H(x) NO es un polinomio de grado < N, por lo que su truncado falla la identidad.
    let mut invalid_trace = vec![GoldilocksField::ZERO; 16];
    invalid_trace[1] = GoldilocksField::new(2);
    let bogus_proof = prove_air_quotient(&invalid_trace, 8, 16, |_x, t| {
        t * (t - GoldilocksField::ONE)
    })
    .unwrap();
    assert!(verify_air_quotient(&bogus_proof, 8, 16, |_x, t| {
        t * (t - GoldilocksField::ONE)
    })
    .is_err());
}

#[test]
fn test_stark_qc_proof_air_roundtrip_and_tamper() {
    let qc_digest = hash512(b"qc-digest");
    let val_root = hash512(b"val-root");
    let sig_comm = hash512(b"sig-commitment");
    let weights = vec![100u64, 250u64, 300u64, 150u64];
    let proof = StarkQcProof::prove_with_signatures_commitment(
        qc_digest,
        val_root,
        sig_comm,
        &weights,
        600,
        vec![0b0000_1111],
    )
    .expect("StarkQcProof AIR debe generarse");

    let expected_wc = rots_crypto_zk::stark::qc_stark::compute_weights_poseidon_commitment(&weights);
    assert!(proof
        .verify_strict(&qc_digest, &val_root, 600, &sig_comm, &expected_wc)
        .is_ok());
    // Un umbral externo mayor que el demostrado debe rechazarse
    assert!(proof
        .verify_strict(&qc_digest, &val_root, 700, &sig_comm, &expected_wc)
        .is_err());
    // Un compromiso de firmas distinto también debe rechazarse
    let wrong_sig_comm = hash512(b"wrong-sigs");
    assert!(proof
        .verify_strict(&qc_digest, &val_root, 600, &wrong_sig_comm, &expected_wc)
        .is_err());

    let mut tampered = StarkQcProof::from_bytes(&proof.to_bytes()).unwrap();
    tampered.total_weight += 1;
    assert!(tampered
        .verify_strict(&qc_digest, &val_root, 600, &sig_comm, &expected_wc)
        .is_err());
}
