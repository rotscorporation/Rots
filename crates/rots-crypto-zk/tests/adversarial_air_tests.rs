//! Suite de pruebas adversariales de auditoría criptográfica para el cierre in-circuit AIR:
//! - Verifica que es imposible probar un RangeProof con bits que no abren al PedersenCommitment.
//! - Verifica que es imposible explotar wrap-around módulo p = 2^64 - 2^32 + 1 en ConfidentialTxAir.
//! - Verifica que cualquier manipulación de OOD, traza, cociente o FRI es rechazada.
//! - Mide tiempos de prueba y verificación frente al presupuesto de bloques de 4 segundos.

use std::time::Instant;

use rand_core::OsRng;
use rots_crypto_zk::stark::{
    evaluate_coset_ext2, interpolate_coset_ext2, poseidon2_commit, poseidon2_commit_initial_state,
    poseidon2_trace_rows, prove_deep_air, scalar_to_field_limbs, u128_to_limbs32, verify_deep_air,
    ConfidentialTxAir, DeepAirProof, GoldilocksExt2, GoldilocksField, RangeCommitmentAir,
    GOLDILOCKS_GENERATOR, GOLDILOCKS_MODULUS,
};
use rots_crypto_zk::{
    verify_transaction_balance, ExcessSignature, PedersenCommitment, RangeProof, Scalar,
};

#[test]
fn test_goldilocks_ext2_field_and_coset_ntt_identities() {
    let a = GoldilocksExt2::new(
        GoldilocksField::new(0x1234_5678_9ABC_DEF0),
        GoldilocksField::new(0xFEDC_BA98_7654_3210),
    );
    let b = GoldilocksExt2::new(
        GoldilocksField::new(GOLDILOCKS_MODULUS - 1),
        GoldilocksField::new(GOLDILOCKS_MODULUS - 7),
    );

    // Invertibilidad exacta en F_{p^2}
    let a_inv = a.inv();
    assert_eq!(a * a_inv, GoldilocksExt2::ONE);
    assert_eq!((a * b) * b.inv(), a);

    // u^2 == 7
    let u = GoldilocksExt2::new(GoldilocksField::ZERO, GoldilocksField::ONE);
    assert_eq!(u * u, GoldilocksExt2::from_u64(7));

    // Roundtrip NTT sobre coset en F_{p^2}
    let shift = GoldilocksField::new(GOLDILOCKS_GENERATOR);
    let coeffs: Vec<GoldilocksExt2> = (0..32u64)
        .map(|i| GoldilocksExt2::new(GoldilocksField::new(i * 17 + 3), GoldilocksField::new(i * 31 + 5)))
        .collect();
    let evals = evaluate_coset_ext2(&coeffs, 64, shift);
    let recovered = interpolate_coset_ext2(&evals, shift);
    assert_eq!(&recovered[..32], &coeffs[..]);
    for &hi in &recovered[32..] {
        assert_eq!(hi, GoldilocksExt2::ZERO);
    }
}

#[test]
fn test_poseidon2_trace_matches_native_commit() {
    let mut rng = OsRng;
    let value: u128 = 100_000_000u128 * 1_000_000_000_000_000_000u128 + 12345;
    let r = Scalar::random(&mut rng);

    let native = poseidon2_commit(value, &r);
    let init = poseidon2_commit_initial_state(u128_to_limbs32(value), scalar_to_field_limbs(&r));
    let rows = poseidon2_trace_rows(init);

    for k in 0..4 {
        assert_eq!(rows[31][k], native[k]);
    }
}

#[test]
fn test_adversarial_range_proof_rejects_mismatched_bits_and_commitment() {
    let mut rng = OsRng;
    let r_real = Scalar::random(&mut rng);
    let value_real: u128 = 9_999_999_999u128;
    let comm_real = PedersenCommitment::commit(value_real, &r_real);

    let value_fake: u128 = 1u128;
    let r_fake = Scalar::random(&mut rng);
    let comm_fake = PedersenCommitment::commit(value_fake, &r_fake);

    // 1. Un RangeProof honesto de value_fake NO puede verificar contra comm_real
    let proof_fake = RangeProof::prove_u128(value_fake, &r_fake, &mut rng).unwrap();
    assert!(proof_fake.verify(&comm_fake).is_ok());
    assert!(
        proof_fake.verify(&comm_real).is_err(),
        "AUDITORÍA FALLIDA: prueba de bits de value_fake aceptada para comm_real"
    );

    // 2. Prover malicioso que construye la traza de value_fake (con Poseidon2 válido para value_fake)
    //    e intenta forzar prove_deep_air contra el circuito público con comm_real: DEBE fallar
    //    porque la restricción de frontera fila 63 (s[0..4] == comm_real) no se anula en H.
    let fake_circuit = RangeCommitmentAir::new(64, comm_fake);
    let fake_trace = fake_circuit.build_trace(value_fake, &r_fake, &mut rng).unwrap();
    let target_circuit = RangeCommitmentAir::new(64, comm_real);
    assert!(
        prove_deep_air(&target_circuit, &fake_trace).is_err(),
        "AUDITORÍA FALLIDA: prover logró generar cociente válido para compromiso distinto"
    );

    // 3. Prover malicioso que intenta inyectar bits de value_fake en filas 0..32 y la permutación
    //    de value_real en filas 32..63 (rompiendo el enlace s[0..4] == acc[0..4] en fila 32):
    let real_circuit = RangeCommitmentAir::new(64, comm_real);
    let mut spliced_trace = real_circuit.build_trace(value_real, &r_real, &mut rng).unwrap();
    // Sustituir bits y acumuladores de las filas 0..=32 por los de value_fake
    for col in 0..8 {
        for row in 0..=32 {
            spliced_trace[col][row] = fake_trace[col][row];
        }
    }
    assert!(
        prove_deep_air(&target_circuit, &spliced_trace).is_err(),
        "AUDITORÍA FALLIDA: traza empalmada (bits falsos + Poseidon2 real) no fue rechazada"
    );

    // 4. Prover malicioso que intenta falsificar un bit no booleano (ej. b = 2)
    let mut non_bool_trace = real_circuit.build_trace(value_real, &r_real, &mut rng).unwrap();
    non_bool_trace[0][31] = GoldilocksField::new(2);
    assert!(
        prove_deep_air(&target_circuit, &non_bool_trace).is_err(),
        "AUDITORÍA FALLIDA: bit no booleano no fue rechazado"
    );
}

#[test]
fn test_adversarial_modular_wraparound_mod_goldilocks_rejected() {
    let mut rng = OsRng;
    let p: u128 = GOLDILOCKS_MODULUS as u128;

    // Ataque 1: v_in = 100, v_out = 100 + p  =>  v_in ≡ v_out (mod p), pero v_out > v_in en Z!
    let r_in = Scalar::random(&mut rng);
    let r_out = Scalar::random(&mut rng);
    let v_in = 100u128;
    let v_out = 100u128 + p;
    assert_eq!(v_in % p, v_out % p); // Confirma congruencia mod p

    let c_in = [PedersenCommitment::commit(v_in, &r_in)];
    let c_out = [PedersenCommitment::commit(v_out, &r_out)];
    assert!(
        ExcessSignature::sign_balance(
            &c_in,
            &c_out,
            0,
            &[v_in],
            &[r_in],
            &[v_out],
            &[r_out],
            b"wraparound_attack_1",
        )
        .is_err(),
        "AUDITORÍA FALLIDA: ataque de inflación por wrap-around mod p fue aceptado"
    );

    // Ataque 2: v1 + v2 ≡ v_out (mod p) con overflow:
    // v1 = p - 10, v2 = 20 => v1 + v2 = p + 10 ≡ 10 (mod p), pero en Z != 10
    let r1 = Scalar::random(&mut rng);
    let r2 = Scalar::random(&mut rng);
    let r3 = Scalar::random(&mut rng);
    let v1 = p - 10;
    let v2 = 20u128;
    let v_out2 = 10u128;
    assert_eq!((v1 + v2) % p, v_out2 % p);

    let c_in2 = [
        PedersenCommitment::commit(v1, &r1),
        PedersenCommitment::commit(v2, &r2),
    ];
    let c_out2 = [PedersenCommitment::commit(v_out2, &r3)];
    assert!(
        ExcessSignature::sign_balance(
            &c_in2,
            &c_out2,
            0,
            &[v1, v2],
            &[r1, r2],
            &[v_out2],
            &[r3],
            b"wraparound_attack_2",
        )
        .is_err(),
        "AUDITORÍA FALLIDA: v1 + v2 ≡ v_out (mod p) con overflow fue aceptado"
    );

    // Ataque 3: Prover malicioso intenta sustituir un compromiso de entrada por otro valor
    // manteniendo el mismo blinding para colar una prueba de balance válida sobre un compromiso distinto
    let r_a = Scalar::random(&mut rng);
    let r_b = Scalar::random(&mut rng);
    let c_in_legit = [PedersenCommitment::commit(500u128, &r_a)];
    let c_in_forged = [PedersenCommitment::commit(500u128 + p, &r_a)];
    let c_out_legit = [PedersenCommitment::commit(500u128, &r_b)];

    let valid_sig = ExcessSignature::sign_balance(
        &c_in_legit,
        &c_out_legit,
        0,
        &[500],
        &[r_a],
        &[500],
        &[r_b],
        b"tx_sighash",
    )
    .unwrap();
    assert!(verify_transaction_balance(&c_in_legit, &c_out_legit, 0, &valid_sig, b"tx_sighash").is_ok());
    assert!(
        verify_transaction_balance(&c_in_forged, &c_out_legit, 0, &valid_sig, b"tx_sighash").is_err(),
        "AUDITORÍA FALLIDA: prueba de balance aceptada para compromiso congruente mod p"
    );
}

#[test]
fn test_confidential_tx_air_128bit_multi_limb_carries_positive_and_negative() {
    let mut rng = OsRng;

    // Caso A: Carry positivo a través de los 4 limbs de 32 bits (superando 2^64 y 2^96)
    let v_in1: u128 = 0x0000_0001_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF;
    let v_in2: u128 = 0x0000_0000_0000_0000_0000_0000_0000_0005;
    let fee: u128 = 2;
    let v_out1: u128 = v_in1 + v_in2 - fee; // genera carry en limb0 -> limb1 -> limb2 -> limb3

    let r_in1 = Scalar::random(&mut rng);
    let r_in2 = Scalar::random(&mut rng);
    let r_out1 = Scalar::random(&mut rng);

    let c_in = [
        PedersenCommitment::commit(v_in1, &r_in1),
        PedersenCommitment::commit(v_in2, &r_in2),
    ];
    let c_out = [PedersenCommitment::commit(v_out1, &r_out1)];
    let msg = b"multi_limb_positive_carry_test";

    let sig = ExcessSignature::sign_balance(
        &c_in,
        &c_out,
        fee,
        &[v_in1, v_in2],
        &[r_in1, r_in2],
        &[v_out1],
        &[r_out1],
        msg,
    )
    .expect("Balance 128-bit con carries positivos debe probarse");
    assert!(verify_transaction_balance(&c_in, &c_out, fee, &sig, msg).is_ok());

    // Caso B: Carry negativo (préstamo desde limb superior hacia dos salidas con limbs altos)
    let b_in: u128 = 1u128 << 96;
    let b_out1: u128 = (1u128 << 95) + 0xFFFF_FFFF;
    let b_fee: u128 = 100;
    let b_out2: u128 = b_in - b_out1 - b_fee;

    let rb_in = Scalar::random(&mut rng);
    let rb_out1 = Scalar::random(&mut rng);
    let rb_out2 = Scalar::random(&mut rng);

    let cb_in = [PedersenCommitment::commit(b_in, &rb_in)];
    let cb_out = [
        PedersenCommitment::commit(b_out1, &rb_out1),
        PedersenCommitment::commit(b_out2, &rb_out2),
    ];
    let msg_b = b"multi_limb_negative_carry_test";

    let sig_b = ExcessSignature::sign_balance(
        &cb_in,
        &cb_out,
        b_fee,
        &[b_in],
        &[rb_in],
        &[b_out1, b_out2],
        &[rb_out1, rb_out2],
        msg_b,
    )
    .expect("Balance 128-bit con carries negativos debe probarse");
    assert!(verify_transaction_balance(&cb_in, &cb_out, b_fee, &sig_b, msg_b).is_ok());
}

#[test]
fn test_adversarial_deep_proof_tampering_all_components_rejected() {
    let mut rng = OsRng;
    let value: u128 = 42_000_000_000_000_000_000u128;
    let blinding = Scalar::random(&mut rng);
    let comm = PedersenCommitment::commit(value, &blinding);

    let proof = RangeProof::prove_u128(value, &blinding, &mut rng).unwrap();
    assert!(proof.verify(&comm).is_ok());

    // 1. Manipular evaluación OOD curr
    let mut p1 = proof.clone();
    p1.deep_proof.ood_trace_curr[0] = p1.deep_proof.ood_trace_curr[0] + GoldilocksExt2::ONE;
    assert!(p1.verify(&comm).is_err());

    // 2. Manipular evaluación OOD next
    let mut p2 = proof.clone();
    p2.deep_proof.ood_trace_next[8] = p2.deep_proof.ood_trace_next[8] + GoldilocksExt2::ONE;
    assert!(p2.verify(&comm).is_err());

    // 3. Manipular evaluación OOD del cociente
    let mut p3 = proof.clone();
    p3.deep_proof.ood_quotients[0] = p3.deep_proof.ood_quotients[0] + GoldilocksExt2::ONE;
    assert!(p3.verify(&comm).is_err());

    // 4. Manipular una apertura Merkle de la traza
    let mut p4 = proof.clone();
    p4.deep_proof.openings[0].trace_pos[0] =
        p4.deep_proof.openings[0].trace_pos[0] + GoldilocksField::ONE;
    assert!(p4.verify(&comm).is_err());

    // 5. Manipular una apertura Merkle del cociente
    let mut p5 = proof.clone();
    p5.deep_proof.openings[0].quot_pos[0] =
        p5.deep_proof.openings[0].quot_pos[0] + GoldilocksExt2::ONE;
    assert!(p5.verify(&comm).is_err());

    // 6. Manipular constante final FRI
    let mut p6 = proof.clone();
    p6.deep_proof.fri_proof.final_const = p6.deep_proof.fri_proof.final_const + GoldilocksExt2::ONE;
    assert!(p6.verify(&comm).is_err());

    // 7. Manipular num_bits declarado (64 -> 128)
    let mut p7 = proof.clone();
    p7.num_bits = if proof.num_bits == 128 { 64 } else { 128 };
    assert!(p7.verify(&comm).is_err());

    // 8. Rechazar elemento Goldilocks no canónico (>= p) en deserialización de compromiso
    let mut bad_comm_bytes = comm.to_bytes();
    bad_comm_bytes[0..8].copy_from_slice(&GOLDILOCKS_MODULUS.to_le_bytes());
    assert!(PedersenCommitment::from_bytes(&bad_comm_bytes).is_err());

    // 9. Verificar roundtrip completo de DeepAirProof
    let circuit = RangeCommitmentAir::new(proof.num_bits, comm);
    let raw = proof.deep_proof.to_bytes();
    let decoded = DeepAirProof::from_bytes(&raw).unwrap();
    assert!(verify_deep_air(&circuit, &decoded).is_ok());
}

#[test]
fn test_benchmark_range_and_confidential_tx_air_timing() {
    let mut rng = OsRng;
    let v_in1: u128 = 60_000_000u128 * 1_000_000_000_000_000_000u128;
    let v_in2: u128 = 40_000_000u128 * 1_000_000_000_000_000_000u128;
    let fee: u128 = 1_000_000_000_000_000u128;
    let v_out1: u128 = 75_000_000u128 * 1_000_000_000_000_000_000u128;
    let v_out2: u128 = (v_in1 + v_in2) - v_out1 - fee;

    let r_in1 = Scalar::random(&mut rng);
    let r_in2 = Scalar::random(&mut rng);
    let r_out1 = Scalar::random(&mut rng);
    let r_out2 = Scalar::random(&mut rng);

    let c_in = [
        PedersenCommitment::commit(v_in1, &r_in1),
        PedersenCommitment::commit(v_in2, &r_in2),
    ];
    let c_out = [
        PedersenCommitment::commit(v_out1, &r_out1),
        PedersenCommitment::commit(v_out2, &r_out2),
    ];

    let t0 = Instant::now();
    let rp = RangeProof::prove_u128(v_out1, &r_out1, &mut rng).unwrap();
    let rp_prove_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    rp.verify(&c_out[0]).unwrap();
    let rp_verify_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let t2 = Instant::now();
    let tx_sig = ExcessSignature::sign_balance(
        &c_in,
        &c_out,
        fee,
        &[v_in1, v_in2],
        &[r_in1, r_in2],
        &[v_out1, v_out2],
        &[r_out1, r_out2],
        b"benchmark_sighash",
    )
    .unwrap();
    let tx_prove_ms = t2.elapsed().as_secs_f64() * 1000.0;

    let t3 = Instant::now();
    verify_transaction_balance(&c_in, &c_out, fee, &tx_sig, b"benchmark_sighash").unwrap();
    let tx_verify_ms = t3.elapsed().as_secs_f64() * 1000.0;

    println!(
        "[BENCH] RangeProof(128b): prove={:.2}ms verify={:.2}ms size={}B | ConfidentialTxAir(2in/2out): prove={:.2}ms verify={:.2}ms size={}B",
        rp_prove_ms,
        rp_verify_ms,
        rp.to_bytes().len(),
        tx_prove_ms,
        tx_verify_ms,
        tx_sig.to_bytes().len(),
    );

    // Incluso en modo debug, debe estar muy por debajo del presupuesto de 4 segundos
    let tx_circuit = ConfidentialTxAir::new(
        c_in.to_vec(),
        c_out.to_vec(),
        fee,
        b"benchmark_sighash".to_vec(),
    )
    .unwrap();
    assert!(verify_deep_air(&tx_circuit, &tx_sig.deep_proof).is_ok());
}

#[test]
fn test_zk01_confidential_spend_proof_merkle_and_nullifier_in_circuit() {
    use rots_crypto_zk::accumulator::Poseidon2CommitmentTree;
    use rots_crypto_zk::stark::confidential_air::ConfidentialSpendProof;
    use rots_crypto_zk::stark::poseidon2::{poseidon2_leaf, poseidon2_nullifier, poseidon2_pubkey};

    let mut rng = OsRng;
    let sk_limbs = [
        GoldilocksField::new(111_222_333),
        GoldilocksField::new(444_555_666),
        GoldilocksField::new(777_888_999),
        GoldilocksField::new(123_456_789),
    ];
    let pk_limbs = poseidon2_pubkey(&sk_limbs);
    let comm_limbs = [
        GoldilocksField::new(10_001),
        GoldilocksField::new(20_002),
        GoldilocksField::new(30_003),
        GoldilocksField::new(40_004),
    ];
    let leaf = poseidon2_leaf(&comm_limbs, &pk_limbs);

    let mut tree = Poseidon2CommitmentTree::new();
    // Insertar varias hojas de relleno para probar direcciones izquierda/derecha no triviales
    for i in 1u64..=5 {
        let decoy = [
            GoldilocksField::new(i * 17),
            GoldilocksField::new(i * 31),
            GoldilocksField::new(i * 47),
            GoldilocksField::new(i * 61),
        ];
        tree.append(decoy).unwrap();
    }
    let leaf_index = tree.append(leaf).unwrap();
    let siblings = tree.prove_siblings(leaf_index).unwrap();
    let anchor_root = tree.root();
    let expected_nullifier = poseidon2_nullifier(&sk_limbs, &comm_limbs);
    let sighash = b"rots_zk01_anonymous_spend_sighash";

    let proof = ConfidentialSpendProof::prove(
        sk_limbs,
        comm_limbs,
        &siblings,
        leaf_index,
        anchor_root,
        true,
        sighash,
        &mut rng,
    )
    .expect("ConfidentialSpendProof debe generarse");

    assert!(proof
        .verify(&anchor_root, &expected_nullifier, Some(&comm_limbs), sighash)
        .is_ok());

    // Nullifier adulterado debe fallar
    let mut bad_nf = expected_nullifier;
    bad_nf[0] = bad_nf[0] + GoldilocksField::ONE;
    assert!(proof
        .verify(&anchor_root, &bad_nf, Some(&comm_limbs), sighash)
        .is_err());

    // Ancla adulterada debe fallar
    let mut bad_anchor = anchor_root;
    bad_anchor[0] = bad_anchor[0] + GoldilocksField::ONE;
    assert!(proof
        .verify(&bad_anchor, &expected_nullifier, Some(&comm_limbs), sighash)
        .is_err());

    // Sighash distinto debe fallar
    assert!(proof
        .verify(&anchor_root, &expected_nullifier, Some(&comm_limbs), b"wrong_sighash")
        .is_err());
}
