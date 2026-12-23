use std::time::Instant;

use rand_core::OsRng;
use rots_crypto_zk::{
    wots_message_digits, wots_verify_target_sum_digits, GoldilocksField, XmssKeyPair,
    XmssPublicKey, XmssSecretState, XmssSignature, WOTS_LEN, WOTS_MAX_STEP, WOTS_TARGET_SUM,
    WOTS_W,
};

#[test]
fn test_xmss_keygen_sign_verify_and_state_persistence() {
    let mut rng = OsRng;
    let mut kp = XmssKeyPair::generate(4, &mut rng).expect("keygen H=4");
    assert_eq!(kp.public_key().max_signatures(), 16);
    assert_eq!(kp.remaining_signatures(), 16);

    let pk = kp.public_key().clone();
    let pk_bytes = pk.to_bytes();
    assert_eq!(pk_bytes.len(), XmssPublicKey::SERIALIZED_LEN);
    let pk_dec = XmssPublicKey::from_bytes(&pk_bytes).unwrap();
    assert_eq!(pk, pk_dec);

    // Firmar varias transacciones distintas y verificar roundtrip de serialización
    for i in 0..5u32 {
        let msg = format!("rots_tx_sighash_{i}");
        let sig = kp.sign(msg.as_bytes()).expect("sign");
        assert_eq!(sig.leaf_index, i);
        assert!(pk_dec.verify(msg.as_bytes(), &sig).is_ok());

        let sig_bytes = sig.to_bytes();
        let sig_dec = XmssSignature::from_bytes(&sig_bytes).unwrap();
        assert_eq!(sig, sig_dec);
        assert!(pk_dec.verify(msg.as_bytes(), &sig_dec).is_ok());
    }
    assert_eq!(kp.next_index(), 5);
    assert_eq!(kp.remaining_signatures(), 11);

    // Persistir estado secreto (53 bytes), reconstruir y continuar firmando desde el índice 5
    let state = kp.export_secret_state();
    let state_bytes = state.to_bytes();
    assert_eq!(state_bytes.len(), XmssSecretState::SERIALIZED_LEN);
    let restored_state = XmssSecretState::from_bytes(&state_bytes[..]).unwrap();
    let mut kp_restored = XmssKeyPair::from_secret_state(&restored_state).unwrap();
    assert_eq!(kp_restored.public_key(), &pk);
    assert_eq!(kp_restored.next_index(), 5);

    let sig5 = kp_restored.sign(b"tx_after_restore").unwrap();
    assert_eq!(sig5.leaf_index, 5);
    assert!(pk.verify(b"tx_after_restore", &sig5).is_ok());
}

#[test]
fn test_xmss_adversarial_tampering_and_exhaustion() {
    let mut rng = OsRng;
    let mut kp = XmssKeyPair::generate(2, &mut rng).expect("keygen H=2 (4 firmas)");
    let pk = kp.public_key().clone();

    let sig = kp.sign(b"pago_legitimo_100_rots").unwrap();
    assert!(pk.verify(b"pago_legitimo_100_rots", &sig).is_ok());

    // 1. Mensaje alterado debe fallar
    assert!(pk.verify(b"pago_legitimo_101_rots", &sig).is_err());

    // 2. Índice de hoja alterado debe fallar
    let mut bad_idx = sig.clone();
    bad_idx.leaf_index = 1;
    assert!(pk.verify(b"pago_legitimo_100_rots", &bad_idx).is_err());

    // 3. Elemento WOTS alterado debe fallar
    let mut bad_wots = sig.clone();
    bad_wots.wots_sig[0][0] = bad_wots.wots_sig[0][0] + GoldilocksField::ONE;
    assert!(pk.verify(b"pago_legitimo_100_rots", &bad_wots).is_err());

    // 4. Hermano en ruta Merkle alterado debe fallar
    let mut bad_path = sig.clone();
    bad_path.auth_path[0][0] = bad_path.auth_path[0][0] + GoldilocksField::ONE;
    assert!(pk.verify(b"pago_legitimo_100_rots", &bad_path).is_err());

    // 5. Otra clave pública distinta debe rechazar la firma
    let kp_other = XmssKeyPair::generate(2, &mut rng).unwrap();
    assert!(kp_other
        .public_key()
        .verify(b"pago_legitimo_100_rots", &sig)
        .is_err());

    // 6. Alterar `msg_nonce` debe fallar (viola Target-Sum o digest)
    let mut bad_nonce = sig.clone();
    bad_nonce.msg_nonce = bad_nonce.msg_nonce.wrapping_add(1);
    assert!(pk.verify(b"pago_legitimo_100_rots", &bad_nonce).is_err());

    // 7. Verificar rechazo directo si sum(m_i) != WOTS_TARGET_SUM
    let mut found_bad_sum = false;
    for probe in 0..100u32 {
        let (_, sum) = wots_message_digits(
            &pk.root,
            pk.pub_seed,
            sig.leaf_index,
            probe,
            b"pago_legitimo_100_rots",
        );
        if sum != WOTS_TARGET_SUM {
            assert!(wots_verify_target_sum_digits(
                &pk.root,
                pk.pub_seed,
                sig.leaf_index,
                probe,
                b"pago_legitimo_100_rots",
            )
            .is_err());
            found_bad_sum = true;
            break;
        }
    }
    assert!(found_bad_sum);

    // 8. Agotar las 3 firmas restantes y confirmar rechazo de reutilización
    assert!(kp.sign(b"tx_1").is_ok());
    assert!(kp.sign(b"tx_2").is_ok());
    assert!(kp.sign(b"tx_3").is_ok());
    assert_eq!(kp.remaining_signatures(), 0);
    assert!(kp.sign(b"tx_4_exhausted").is_err());
}

#[test]
fn test_leansig_target_sum_entropy_and_signing_speed() {
    // 1. Cálculo exacto por programación dinámica (en f64 sin overflow usando normalización por paso)
    //    del tamaño del espacio de palabras código válidas:
    //    N = #{ m in {0..W-1}^L : sum(m_i) == WOTS_TARGET_SUM }.
    let max_sum = WOTS_LEN * WOTS_MAX_STEP;
    let mut dp = vec![0.0f64; max_sum + 1];
    dp[0] = 1.0;
    // En cada paso dividimos por WOTS_W para trabajar con probabilidades exactas P(sum = s),
    // y al final log2(N) = L * log2(W) + log2(P(sum == WOTS_TARGET_SUM)).
    for _ in 0..WOTS_LEN {
        let mut next = vec![0.0f64; max_sum + 1];
        for s in 0..=max_sum {
            if dp[s] == 0.0 {
                continue;
            }
            let p_step = dp[s] / (WOTS_W as f64);
            for d in 0..=WOTS_MAX_STEP {
                if s + d <= max_sum {
                    next[s + d] += p_step;
                }
            }
        }
        dp = next;
    }
    let prob = dp[WOTS_TARGET_SUM as usize];
    let total_bits = (WOTS_LEN as f64) * (WOTS_W as f64).log2();
    let entropy_bits = total_bits + prob.log2();
    let expected_attempts = 1.0 / prob;
    println!(
        "[leanSig Target-Sum] L={WOTS_LEN}, w={WOTS_W}, S_target={WOTS_TARGET_SUM} -> entropía={entropy_bits:.2} bits | intentos promedio={expected_attempts:.1}"
    );
    assert!(
        entropy_bits >= 128.0,
        "Entropía post-cuántica insuficiente: {entropy_bits:.2} bits < 128"
    );

    // 2. Medir tiempo promedio de firma en billetera (< 5 ms en --release)
    let mut rng = OsRng;
    let mut kp = XmssKeyPair::generate(5, &mut rng).unwrap();
    let n_sigs = 16usize;
    let mut sigs = Vec::with_capacity(n_sigs);
    let t0 = Instant::now();
    for i in 0..n_sigs {
        let msg = format!("tx_speed_test_{i}");
        let sig = kp.sign(msg.as_bytes()).unwrap();
        sigs.push((msg, sig));
    }
    let avg_ms = t0.elapsed().as_secs_f64() * 1000.0 / (n_sigs as f64);
    println!("[leanSig Target-Sum] Tiempo promedio de firma: {avg_ms:.3} ms");
    for (msg, sig) in sigs {
        let (_, sum) = wots_message_digits(
            &kp.public_key().root,
            kp.public_key().pub_seed,
            sig.leaf_index,
            sig.msg_nonce,
            msg.as_bytes(),
        );
        assert_eq!(sum, WOTS_TARGET_SUM);
        assert!(kp.public_key().verify(msg.as_bytes(), &sig).is_ok());
    }
}
