//! Pruebas de integración para cifrado por umbral, pruebas DLEQ, reconstrucción y resistencia post-cuántica.

use curve25519_dalek::ristretto::CompressedRistretto;
use rand_core::OsRng;

use rots_crypto_threshold::decryption::{DecryptionCombiner, DecryptionShare};
use rots_crypto_threshold::dkg::ThresholdKeySet;
use rots_crypto_threshold::encryption::{ThresholdCiphertext, ThresholdEncryptor};
use rots_crypto_threshold::error::ThresholdError;

#[test]
fn test_threshold_encryption_and_collaborative_decryption_full_flow() {
    let mut rng = OsRng;

    // 1. Configuración de claves por umbral: 3 participantes requeridos de un total de 4
    let threshold = 3;
    let total = 4;
    let (key_set, private_shares) =
        ThresholdKeySet::generate(threshold, total, &mut rng).expect("Generación de claves exitosa");

    // 2. El usuario cifra los datos de una transacción confidencial bajo la clave pública maestra
    let original_tx_bytes = b"ROTS_CONFIDENTIAL_TRANSACTION_PAYLOAD_TRANSFER_500_TOKENS".to_vec();
    let ciphertext =
        ThresholdEncryptor::encrypt(&key_set.master_public_key, &original_tx_bytes, &mut rng);

    // 3. Serialización y deserialización del texto cifrado (comportamiento en cable/disco)
    let serialized_ct = ciphertext.to_bytes();
    let parsed_ct = ThresholdCiphertext::from_bytes(&serialized_ct).expect("Deserialización exitosa");
    assert_eq!(ciphertext, parsed_ct);

    // 4. Cada validador del comité BFT genera su cuota de descifrado con prueba DLEQ
    let compressed_r = CompressedRistretto(ciphertext.ephemeral_pubkey);
    let ephemeral_point = compressed_r.decompress().expect("Punto efímero válido");

    let mut shares = Vec::with_capacity(total);
    for priv_share in &private_shares {
        let dec_share = DecryptionShare::create(priv_share, &ephemeral_point, &mut rng);

        // Verificar la prueba DLEQ individual
        let pub_share = key_set
            .get_public_share(priv_share.participant_id)
            .expect("Clave pública de cuota");
        assert!(dec_share.verify(&pub_share, &ephemeral_point).is_ok());

        shares.push(dec_share);
    }

    // 5. Reconstrucción con exactamente el umbral (3 de las 4 cuotas)
    let subset_3_shares = vec![shares[0].clone(), shares[1].clone(), shares[2].clone()];
    let decrypted = DecryptionCombiner::combine_and_decrypt(&key_set, &ciphertext, &subset_3_shares)
        .expect("Descifrado exitoso con 3 cuotas");
    assert_eq!(decrypted, original_tx_bytes);

    // 6. Reconstrucción con un subconjunto distinto de 3 cuotas (participantes 2, 3 y 4)
    let subset_other_3 = vec![shares[1].clone(), shares[2].clone(), shares[3].clone()];
    let decrypted_other =
        DecryptionCombiner::combine_and_decrypt(&key_set, &ciphertext, &subset_other_3)
            .expect("Descifrado exitoso con subconjunto alternativo");
    assert_eq!(decrypted_other, original_tx_bytes);

    // 7. Fallo cuando la cantidad de cuotas es menor al umbral (ej. solo 2 cuotas disponibles)
    let subset_2_shares = vec![shares[0].clone(), shares[1].clone()];
    let err_insufficient =
        DecryptionCombiner::combine_and_decrypt(&key_set, &ciphertext, &subset_2_shares);
    assert!(matches!(
        err_insufficient,
        Err(ThresholdError::InsufficientShares { available: 2, required: 3 })
    ));
}

#[test]
fn test_corrupted_ciphertext_or_tag_tampering_rejected() {
    let mut rng = OsRng;
    let (key_set, private_shares) = ThresholdKeySet::generate(2, 3, &mut rng).unwrap();

    let original = b"SUPER_SECRET_ORDER".to_vec();
    let mut ciphertext = ThresholdEncryptor::encrypt(&key_set.master_public_key, &original, &mut rng);

    // Corromper el texto cifrado
    if let Some(byte) = ciphertext.ciphertext.get_mut(0) {
        *byte ^= 0xFF;
    }

    let compressed_r = CompressedRistretto(ciphertext.ephemeral_pubkey);
    let ephemeral_point = compressed_r.decompress().unwrap();

    let shares = vec![
        DecryptionShare::create(&private_shares[0], &ephemeral_point, &mut rng),
        DecryptionShare::create(&private_shares[1], &ephemeral_point, &mut rng),
    ];

    let result = DecryptionCombiner::combine_and_decrypt(&key_set, &ciphertext, &shares);
    assert!(matches!(result, Err(ThresholdError::AuthenticationTagMismatch)));
}

#[test]
fn test_invalid_dleq_proof_detected_and_rejected() {
    let mut rng = OsRng;
    let (key_set, private_shares) = ThresholdKeySet::generate(2, 3, &mut rng).unwrap();

    let original = b"ORDER".to_vec();
    let ciphertext = ThresholdEncryptor::encrypt(&key_set.master_public_key, &original, &mut rng);

    let compressed_r = CompressedRistretto(ciphertext.ephemeral_pubkey);
    let ephemeral_point = compressed_r.decompress().unwrap();

    let mut bad_share = DecryptionShare::create(&private_shares[0], &ephemeral_point, &mut rng);

    // Corromper la prueba DLEQ
    bad_share.proof.response += curve25519_dalek::scalar::Scalar::ONE;

    let pub_share = key_set.get_public_share(private_shares[0].participant_id).unwrap();
    let verify_res = bad_share.verify(&pub_share, &ephemeral_point);

    assert!(matches!(verify_res, Err(ThresholdError::InvalidDleqProof { .. })));
}

#[test]
fn test_pqc_hybrid_threshold_encryption_and_decryption_flow() {
    use fips203::ml_kem_1024;
    use fips203::traits::KeyGen;
    use rots_crypto_threshold::{
        PqcHybridDecryptionCombiner, PqcHybridThresholdCiphertext, PqcHybridThresholdEncryptor,
    };

    let mut rng = OsRng;

    // 1. Configuración de claves clásicas de umbral (3 de 4)
    let (key_set, private_shares) = ThresholdKeySet::generate(3, 4, &mut rng).unwrap();

    // 2. Par de claves post-cuánticas ML-KEM-1024 del comité (NIST FIPS 203)
    let (pqc_ek, pqc_dk) = ml_kem_1024::KG::try_keygen_with_rng(&mut rng).unwrap();

    // 3. Cifrado híbrido de la transacción
    let plaintext = b"POST_QUANTUM_RESISTANT_MEMPOOL_TX_DATA_NO_SHOR_VULNERABILITY".to_vec();
    let hybrid_ct = PqcHybridThresholdEncryptor::encrypt(
        &key_set.master_public_key,
        &pqc_ek,
        &plaintext,
        &mut rng,
    )
    .expect("Cifrado híbrido exitoso");

    // 4. Serialización y deserialización binaria
    let raw_bytes = hybrid_ct.to_bytes();
    let recovered_ct =
        PqcHybridThresholdCiphertext::from_bytes(&raw_bytes).expect("Deserialización exitosa");
    assert_eq!(hybrid_ct, recovered_ct);

    // 5. Los validadores generan cuotas parciales sobre el punto efímero clásico R
    let compressed_r = CompressedRistretto(hybrid_ct.ephemeral_pubkey);
    let ephemeral_point = compressed_r.decompress().unwrap();

    let shares = vec![
        DecryptionShare::create(&private_shares[0], &ephemeral_point, &mut rng),
        DecryptionShare::create(&private_shares[1], &ephemeral_point, &mut rng),
        DecryptionShare::create(&private_shares[2], &ephemeral_point, &mut rng),
    ];

    // 6. Combinación de cuotas y descifrado híbrido con ML-KEM-1024
    let decrypted = PqcHybridDecryptionCombiner::combine_and_decrypt(
        &key_set,
        &recovered_ct,
        &shares,
        &pqc_dk,
    )
    .expect("Descifrado híbrido exitoso");

    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_pqc_hybrid_quantum_adversary_shor_resistance() {
    use fips203::ml_kem_1024;
    use fips203::traits::KeyGen;
    use rots_crypto_threshold::PqcHybridThresholdEncryptor;

    let mut rng = OsRng;
    let (key_set, private_shares) = ThresholdKeySet::generate(2, 3, &mut rng).unwrap();
    let (pqc_ek, _honest_dk) = ml_kem_1024::KG::try_keygen_with_rng(&mut rng).unwrap();

    let plaintext = b"CONFIDENTIAL_PAYLOAD".to_vec();
    let hybrid_ct = PqcHybridThresholdEncryptor::encrypt(
        &key_set.master_public_key,
        &pqc_ek,
        &plaintext,
        &mut rng,
    )
    .unwrap();

    // Simulamos un atacante cuántico que ejecuta el algoritmo de Shor y rompe el logaritmo
    // discreto de Ristretto255, recuperando perfectamente el secreto compartido clásico:
    let compressed_r = CompressedRistretto(hybrid_ct.ephemeral_pubkey);
    let ephemeral_point = compressed_r.decompress().unwrap();
    let id0 = private_shares[0].participant_id;
    let id1 = private_shares[1].participant_id;
    let ids = [id0, id1];
    let l0 = rots_crypto_threshold::lagrange_coefficient(id0, &ids);
    let l1 = rots_crypto_threshold::lagrange_coefficient(id1, &ids);
    let secret_a0 = l0 * private_shares[0].secret_scalar + l1 * private_shares[1].secret_scalar;
    let recovered_classic_secret = secret_a0 * ephemeral_point;

    // Sin embargo, el atacante cuántico NO posee la clave privada ML-KEM-1024
    let (_attacker_ek, attacker_dk) = ml_kem_1024::KG::try_keygen_with_rng(&mut rng).unwrap();

    // El atacante intenta descifrar con el secreto clásico roto por Shor pero con la clave PQC incorrecta
    let decrypt_attempt = PqcHybridThresholdEncryptor::decrypt(
        &hybrid_ct,
        &recovered_classic_secret,
        &attacker_dk,
    );

    // DEBE fallar irrevocablemente la verificación MAC o descifrado: la seguridad post-cuántica se mantiene intacta
    assert!(
        decrypt_attempt.is_err(),
        "Un atacante cuántico con Shor no puede descifrar sin romper ML-KEM-1024"
    );
}
