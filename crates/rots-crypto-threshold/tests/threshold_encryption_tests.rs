use rand_core::OsRng;
use rots_crypto_threshold::{
    lagrange_coefficient, DecryptionCombiner, DecryptionShare, FieldElement, ThresholdEncryptor,
    ThresholdError, ThresholdKeySet,
};

#[test]
fn test_lagrange_coefficient_rejects_duplicate_or_zero() {
    assert!(matches!(
        lagrange_coefficient(0, &[1, 2]),
        Err(ThresholdError::InvalidParticipantId(0))
    ));
    assert!(matches!(
        lagrange_coefficient(1, &[1, 1]),
        Err(ThresholdError::LagrangeInterpolationZeroDenominator)
    ));
}

#[test]
fn test_pqc_mlkem_shamir_threshold_encrypt_and_decrypt() {
    let (ks, priv_shares) = ThresholdKeySet::generate(3, 5, &mut OsRng).unwrap();
    let msg = b"Transaccion confidencial anti-MEV sin curvas elipticas";

    let ct = ThresholdEncryptor::encrypt(&ks, msg, &mut OsRng).unwrap();

    // Con solo 2 cuotas (< 3) debe fallar
    let s1 = DecryptionShare::generate(&priv_shares[0], &ct).unwrap();
    let s2 = DecryptionShare::generate(&priv_shares[2], &ct).unwrap();
    assert!(matches!(
        DecryptionCombiner::combine_and_decrypt(&ks, &ct, &[s1.clone(), s2.clone()]),
        Err(ThresholdError::InsufficientShares { available: 2, required: 3 })
    ));

    // Con 3 cuotas válidas debe descifrar exactamente
    let s3 = DecryptionShare::generate(&priv_shares[4], &ct).unwrap();
    let decrypted = DecryptionCombiner::combine_and_decrypt(&ks, &ct, &[s1.clone(), s2.clone(), s3]).unwrap();
    assert_eq!(decrypted, msg);

    // Una cuota adulterada debe ser rechazada
    let mut bad_s3 = DecryptionShare::generate(&priv_shares[3], &ct).unwrap();
    bad_s3.share_value = bad_s3.share_value + FieldElement::ONE;
    assert!(!bad_s3.verify(&ct));
    assert!(matches!(
        DecryptionCombiner::combine_and_decrypt(&ks, &ct, &[s1.clone(), s2.clone(), bad_s3]),
        Err(ThresholdError::InsufficientShares { available: 2, required: 3 })
    ));

    // Roundtrip de serialización ThresholdCiphertext y DecryptionShare
    let ct_rt = rots_crypto_threshold::ThresholdCiphertext::from_bytes(&ct.to_bytes()).unwrap();
    assert_eq!(ct_rt, ct);
    let s1_rt = DecryptionShare::from_bytes(&s1.to_bytes()).unwrap();
    assert_eq!(s1_rt, s1);

    // AAD: adulterar un compromiso o cuota encapsulada debe invalidar el MAC AEAD
    let mut ct_tampered_meta = ct.clone();
    ct_tampered_meta.encapsulated_shares[1].kem_ciphertext[0] ^= 0x01;
    let s3_ok = DecryptionShare::generate(&priv_shares[4], &ct).unwrap();
    assert!(matches!(
        DecryptionCombiner::combine_and_decrypt(&ks, &ct_tampered_meta, &[s1.clone(), s2.clone(), s3_ok.clone()]),
        Err(ThresholdError::AuthenticationTagMismatch)
    ));

    // Committee hash distinto debe ser rechazado
    let (other_ks, _) = ThresholdKeySet::generate(3, 5, &mut OsRng).unwrap();
    assert!(matches!(
        DecryptionCombiner::combine_and_decrypt(&other_ks, &ct, &[s1, s2, s3_ok]),
        Err(ThresholdError::AuthenticationTagMismatch)
    ));
}

#[test]
fn test_aud9_a04_invalid_share_cannot_censor_valid_share_same_participant() {
    let (ks, priv_shares) = ThresholdKeySet::generate(3, 5, &mut OsRng).unwrap();
    let msg = b"Transaccion anti-censura AUD9-A04";
    let ct = ThresholdEncryptor::encrypt(&ks, msg, &mut OsRng).unwrap();

    let s1 = DecryptionShare::generate(&priv_shares[0], &ct).unwrap();
    let s2 = DecryptionShare::generate(&priv_shares[1], &ct).unwrap();
    let s3 = DecryptionShare::generate(&priv_shares[2], &ct).unwrap();
    let s4 = DecryptionShare::generate(&priv_shares[3], &ct).unwrap();

    // Cuota corrupta que suplanta el participant_id de s3 colocada ANTES de s3 en el slice
    let mut poisoned_s3 = s3.clone();
    poisoned_s3.share_value = poisoned_s3.share_value + FieldElement::ONE;
    assert!(!poisoned_s3.verify(&ct));

    // Tanto combine_and_decrypt como combine_and_decrypt_canonical_quorum deben aceptar s3 válida
    let dec1 = DecryptionCombiner::combine_and_decrypt(
        &ks,
        &ct,
        &[poisoned_s3.clone(), s1.clone(), s2.clone(), s3.clone()],
    )
    .expect("AUD9-A04: Una cuota inválida previa no debe censurar la cuota válida del mismo participante");
    assert_eq!(dec1, msg);

    let dec2 = DecryptionCombiner::combine_and_decrypt_canonical_quorum(
        &ks,
        &ct,
        &[poisoned_s3, s1, s2, s3, s4],
    )
    .expect("AUD9-A04: El quórum canónico no debe ser censurado por cuota inválida previa");
    assert_eq!(dec2, msg);
}

#[test]
fn test_aud12_b06_ciphertext_rejects_mismatched_participant_id_sets() {
    let (ks, _) = ThresholdKeySet::generate(3, 5, &mut OsRng).unwrap();
    let mut ct = ThresholdEncryptor::encrypt(&ks, b"aud12_b06_payload", &mut OsRng).unwrap();

    // Eliminar un elemento de share_commitments para romper la igualdad con encapsulated_shares
    ct.share_commitments.pop();
    let bytes = ct.to_bytes();
    let err = rots_crypto_threshold::ThresholdCiphertext::from_bytes(&bytes)
        .expect_err("AUD12-B06: Debe rechazar conjuntos de participant_id inconsistentes");
    assert!(matches!(err, ThresholdError::Serialization(_)));
}
